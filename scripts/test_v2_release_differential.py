"""Compare the admitted XT386 executable with x86 silicon and its checked decoder."""

import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from hashlib import sha256
import json
from pathlib import Path
import platform
import random
import struct
import subprocess
import time

from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_CS, UC_X86_REG_IP
from v2_code_map import code_symbols
from v2_harness import run


FLAGS = 0x08d5
LOGIC_FLAGS = FLAGS & ~0x10
ORACLE_FORMS = (
    ('add', '00c8', '01c8', FLAGS),
    ('or', '08c8', '09c8', LOGIC_FLAGS),
    ('adc', '10c8', '11c8', FLAGS),
    ('sbb', '18c8', '19c8', FLAGS),
    ('and', '20c8', '21c8', LOGIC_FLAGS),
    ('sub', '28c8', '29c8', FLAGS),
    ('xor', '30c8', '31c8', LOGIC_FLAGS),
    ('cmp', '38c8', '39c8', FLAGS),
    ('test', '84c8', '85c8', LOGIC_FLAGS),
    ('inc', 'fec0', 'ffc0', FLAGS),
    ('dec', 'fec8', 'ffc8', FLAGS),
    ('neg', 'f6d8', 'f7d8', FLAGS),
)
OUTPUT = 0x5000
ALU_BATCH = 19
FLAT_ENTRY = 0x7c00


def immediate(value):
    return struct.pack('<I', value)


def boot_sector(program):
    if len(program) > 510:
        raise ValueError('Public test program exceeds one boot sector')
    return program.ljust(510, b'\0') + b'\x55\xaa'


class Release:
    def __init__(self, args):
        self.executable = args.exe.read_bytes()
        self.rom = args.rom.read_bytes()
        self.metadata = layout(self.executable[32:])
        self.symbols = code_symbols(args.map.read_text(encoding='ascii'), self.metadata) if args.map else {}
        self.deadline = args.deadline_epoch
        self.pins = {str(path.resolve()): sha256(path.read_bytes()).hexdigest()
                     for path in (args.exe, args.rom, args.map, args.nasm) if path is not None}

    def cold(self, sector, observer=None, *, config=None):
        remaining = self.deadline - time.time()
        if remaining <= 0:
            raise TimeoutError('Differential test reached its absolute wall guard')
        memory = owned_removable_firmware(initial(sector, self.rom, 18))
        files = {r'C:\TOOLS\GLABIOS.ROM': self.rom} if self.metadata.get('external_rom') else None
        if config is not None:
            files = {**(files or {}), 'XT386.CFG': config}
        result = run(self.executable, sector.ljust(1474560, b'\0'), initial_RAM=memory,
                     extra_files=files, host_clock=lambda: 0,
                     observer=observer, observer_points=('start',) if observer else None,
                     native_guard=20_000_000, seconds=min(remaining, 10))
        if not result['native_completed'] or result['exit_code'] != 0 or result['stop'] != 1:
            raise RuntimeError(f"Public program exit {result['exit_code']}, stop {result['stop']}, "
                               f"EIP {result['state']['EIP']:#x}: {result['stdout']!r}")
        return result


@contextmanager
def native_x86_oracles():
    """Run only the enumerated register instructions on Windows x64 silicon."""
    if platform.system() != 'Windows' or platform.machine().lower() not in ('amd64', 'x86_64'):
        raise RuntimeError('The host-silicon oracle requires Windows x64')
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.VirtualAlloc.argtypes = (wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD)
    kernel.VirtualAlloc.restype = wintypes.LPVOID
    kernel.VirtualProtect.argtypes = (wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD,
                                      ctypes.POINTER(wintypes.DWORD))
    kernel.VirtualProtect.restype = wintypes.BOOL
    kernel.VirtualFree.argtypes = (wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD)
    kernel.VirtualFree.restype = wintypes.BOOL
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.FlushInstructionCache.argtypes = (wintypes.HANDLE, wintypes.LPCVOID, ctypes.c_size_t)
    kernel.FlushInstructionCache.restype = wintypes.BOOL
    page_size = 4096
    page = kernel.VirtualAlloc(None, page_size, 0x3000, 0x04)
    if not page:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        stubs = {}
        offset = 0
        for name, op8, op32, _ in ORACLE_FORMS:
            for width, operation in ((8, op8), (16, '66' + op32), (32, op32)):
                for carry, set_carry in ((0, 'f8'), (1, 'f9')):
                    # Windows x64 arguments ECX and EDX, return EAX and RFLAGS in RAX.
                    code = bytes.fromhex('89c889d1' + set_carry + operation + '9c5a48c1e2204809d0c3')
                    ctypes.memmove(page + offset, code, len(code))
                    stubs[name, width, carry] = page + offset
                    offset += len(code)
        old = wintypes.DWORD()
        if not kernel.VirtualProtect(page, page_size, 0x20, ctypes.byref(old)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel.FlushInstructionCache(kernel.GetCurrentProcess(), page, page_size):
            raise ctypes.WinError(ctypes.get_last_error())
        function = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32)
        yield {key: function(address) for key, address in stubs.items()}
    finally:
        if not kernel.VirtualFree(page, 0, 0x8000):
            raise ctypes.WinError(ctypes.get_last_error())


def cpu_cases(prng, samples):
    for name, op8, op32, flags in ORACLE_FORMS:
        for width, operation in ((8, op8), (16, op32), (32, '66' + op32)):
            maximum = (1 << width) - 1
            edge = ((0, 0), (maximum, 1), (maximum >> 1, 1), (1, maximum),
                    (0x1234560f, 1), (0x89abc080, 1), (0, maximum))
            operands = edge + tuple((prng.getrandbits(32), prng.getrandbits(32)) for _ in range(samples))
            for carry in (0, 1):
                for left, right in operands:
                    yield (name, width, carry, left, right, operation, flags)


def cpu_batch(release, cases, oracles):
    program = bytearray(b'\xfa')
    for index, (name, width, carry, left, right, operation, flags) in enumerate(cases):
        address = OUTPUT + 6 * index
        program += b'\x66\xb8' + immediate(left) + b'\x66\xb9' + immediate(right)
        program += bytes.fromhex(('f9' if carry else 'f8') + operation)
        program += b'\x66\xa3' + struct.pack('<H', address)
        program += b'\x9c\x5a\x89\x16' + struct.pack('<H', address + 4)
    program += b'\xf4'
    ram = release.cold(boot_sector(program))['effective_RAM']
    failures = []
    for index, (name, width, carry, left, right, operation, flags) in enumerate(cases):
        actual, actual_flags = struct.unpack_from('<IH', ram, OUTPUT + 6 * index)
        expected = oracles[name, width, carry](left, right)
        want = (expected & 0xffffffff, (expected >> 32) & flags)
        got = (actual, actual_flags & flags)
        if got != want:
            failures.append(dict(form=name, width=width, carry=carry, operands=[left, right], expected=want, actual=got))
    return failures


def compare_cpu(release, sample_count, seed):
    prng = random.Random(seed)
    cases = list(cpu_cases(prng, sample_count))
    with native_x86_oracles() as silicon:
        failures = [failure for start in range(0, len(cases), ALU_BATCH)
                    for failure in cpu_batch(release, cases[start:start + ALU_BATCH], silicon)]
    return dict(cases=len(cases), failures=failures, passed=not failures)


FLAT_PROGRAM = """cpu 386
bits 16
org 7c00h
    cli
    lgdt [gdtr]
    mov eax,11h
    mov cr0,eax
    jmp dword 8:entry
bits 32
entry:
    mov ax,10h
    mov ds,ax
    mov ss,ax
    mov es,ax
    mov esp,17000h
    mov eax,{value:#x}
    mov [0x11000],eax
    std
    stc
    and eax,eax
    {instruction}
    hlt
align 8, db 0
gdt: dq 0,00cf9a000000ffffh,00cf92000000ffffh
gdtr: dw 23
      dd gdt
times 510-($-$$) db 0
dw 0aa55h
"""


def routing_observer(release, checked):
    stats = dict(checked=0, fast=0)
    symbols = release.symbols
    sites = {name: symbols[name]['PC'] for name in
             ('v2_step', 'v2_complex_step.start', 'v2_tight_checked_entry', 'v2_use_checked',
              'v2_checked_step.start', 'v2_flat32_enter')}

    def observe(machine, pc, size, metadata):
        base = machine.reg_read(UC_X86_REG_CS) * 16
        data = base + metadata['data_file_offset']

        def guest_program(machine):
            ip = int.from_bytes(machine.mem_read(data + metadata['arch'] + 128, 4), 'little')
            return FLAT_ENTRY <= ip < FLAT_ENTRY + 512

        def count(which):
            def hit(machine, address, size, unused):
                if guest_program(machine):
                    stats[which] += 1
            return hit

        def redirect(target):
            def go(machine, address, size, unused):
                if guest_program(machine):
                    machine.reg_write(UC_X86_REG_IP, sites[target])
            return go

        for address, callback in ((sites['v2_checked_step.start'], count('checked')),
                                  (sites['v2_flat32_enter'], count('fast'))):
            machine.hook_add(UC_HOOK_CODE, callback, begin=base + address, end=base + address)
        if checked:
            for source, target in (('v2_step', 'v2_tight_checked_entry'),
                                   ('v2_complex_step.start', 'v2_use_checked')):
                address = base + sites[source]
                machine.hook_add(UC_HOOK_CODE, redirect(target), begin=address, end=address)

    return observe, stats


def compare_lanes(release, args):
    forms = (
        ('control-add', 0x0f, 'add dword [0x11000],1'),
        ('control-sub', 0x10, 'sub dword [0x11000],1'),
        ('control-register', 0x0f, 'inc eax'),
        ('memory-inc', 0x0f, 'inc dword [0x11000]'),
        ('memory-dec', 0x10, 'dec dword [0x11000]'),
        ('memory-neg', 0x01, 'neg dword [0x11000]'),
    )
    rows = []
    for name, value, instruction in forms:
        asm = args.out / (name + '.asm')
        binary = asm.with_suffix('.bin')
        asm.write_text(FLAT_PROGRAM.format(value=value, instruction=instruction), encoding='ascii')
        subprocess.run([args.nasm, '-f', 'bin', '-o', binary, asm], check=True, timeout=10)
        sector = binary.read_bytes()
        observer, checked_hits = routing_observer(release, True)
        checked = release.cold(sector, observer)
        observer, fast_hits = routing_observer(release, False)
        fast = release.cold(sector, observer)
        differences = {key: (checked['state'][key], fast['state'][key]) for key in checked['state']
                       if checked['state'][key] != fast['state'][key]}
        other = [key for key in ('effective_RAM', 'pending', 'ISR', 'shadow', 'stop', 'exit_code')
                 if checked[key] != fast[key]]
        af_only = (set(differences) == {'EFLAGS'}
                   and differences['EFLAGS'][0] ^ differences['EFLAGS'][1] == 0x10)
        known = args.allow_known_af and name in {'memory-inc', 'memory-dec', 'memory-neg'} and af_only
        rows.append(dict(name=name, checked_hits=checked_hits, fast_hits=fast_hits, differences=differences,
                         other_differences=other, known_af=known,
                         passed=checked_hits['checked'] > 0 and checked_hits['fast'] == 0
                         and fast_hits['fast'] > 0 and not other and (not differences or known)))
    return dict(cases=rows, passed=all(row['passed'] for row in rows))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('comparison', choices=('cpu', 'lanes'))
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--map', type=Path)
    parser.add_argument('--nasm', type=Path)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.add_argument('--samples', type=int, default=25)
    parser.add_argument('--seed', type=int, default=386)
    parser.add_argument('--allow-known-af', action='store_true',
                        help='Report the identified baseline AF-only discrepancy on three exact memory cases')
    args = parser.parse_args()
    if args.comparison == 'lanes' and not (args.map and args.nasm):
        parser.error('The checked-lane comparison needs the executable map and assembler')
    if not 0 <= args.samples <= 10_000 or args.deadline_epoch <= time.time():
        parser.error('Use 0 to 10,000 samples and a future absolute guard')
    args.out.mkdir()
    release = Release(args)
    result = compare_cpu(release, args.samples, args.seed) if args.comparison == 'cpu' else compare_lanes(release, args)
    result.update(input_sha256=release.pins, deadline_epoch=args.deadline_epoch, seed=args.seed, samples=args.samples)
    (args.out / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result, indent=2))
    if not result['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
