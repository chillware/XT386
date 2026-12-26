"""Cold flat32 memory oracles after changing DS with the TLB still live."""
import argparse
import hashlib
import json
import struct
import subprocess
import time
from pathlib import Path

from unicorn import UC_HOOK_CODE

from build_v2 import layout
from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_code_map import code_symbols
from v2_harness import run


def main():
    started = time.monotonic()
    parser = argparse.ArgumentParser()
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--require-refill', action='store_true')
    args = parser.parse_args()
    args.out.mkdir(exist_ok=False)
    exe = args.exe.read_bytes()
    rom = args.rom.read_bytes()
    symbols = code_symbols(args.exe.with_name('native.map').read_text(), layout(exe[32:]))
    refill = symbols.get('v2_flat32_fill_resident.published')
    if args.require_refill:
        assert refill is not None
    report = dict(EXE_SHA256=hashlib.sha256(exe).hexdigest(), complete=False, cases=[])

    def save():
        (args.out / 'result.json').write_text(json.dumps(report, indent=2) + '\n')

    for name in ('resident_read', 'resident_dirty_write', 'first_dirty_write',
                 'crossing_read', 'nonflat_read', 'high_alias_read'):
        assert time.monotonic() - started < 75
        write = name.endswith('write')
        nonflat = name == 'nonflat_read'
        crossing = name == 'crossing_read'
        primed_dirty = name == 'resident_dirty_write'
        high_alias = name == 'high_alias_read'
        operand = '80005000h' if high_alias else '5000h'
        prep = ['cli', 'mov dword [9000h],0a003h', 'mov dword [0a014h],5003h',
                'mov dword [0a018h],6003h', 'mov dword [0a01ch],7003h',
                'mov dword [5000h],11223344h', 'mov word [5ffeh],3412h',
                'mov word [6000h],7856h', 'lgdt [table]', 'mov eax,9000h',
                'mov cr3,eax', 'mov eax,80000011h', 'mov cr0,eax', 'jmp dword 8:entry']
        if high_alias:
            prep[1:1] = ['mov dword [9800h],0b003h', 'mov dword [0b014h],5003h']
        body = ['mov ax,10h', 'mov ds,ax', 'mov es,ax', 'mov ss,ax', 'mov esp,6f00h',
                f'mov ecx,[{operand}]']
        if primed_dirty:
            body.append('mov [5000h],ecx')
        # A selector with equal hidden rights/base/limit keeps its proof.
        # Change the hidden context before restoring the flat DS selector.
        body += ['mov ax,18h', 'mov ds,ax']
        if not nonflat:
            body += ['mov ax,10h', 'mov ds,ax']
        body += ['std', 'stc', 'mov ebx,0badc0deh']
        if write:
            body.append('mov [5004h],ebx')
        else:
            address = '5ffeh' if crossing else '4ff0h' if nonflat else operand
            body.append(f'mov ebx,[{address}]')
        body.append('hlt')
        source = ('cpu 386\nbits 16\norg 7c00h\n' + '\n'.join(prep) +
                  '\nbits 32\nentry:\n' + '\n'.join(body) + '\nendpoint:\nalign 8\n'
                  'gdt: dq 0\ndb 0ffh,0ffh,0,0,0,09ah,0cfh,0\n'
                  'db 0ffh,0ffh,0,0,0,092h,0cfh,0\n'
                  'db 0ffh,0ffh,10h,0,0,092h,40h,0\n'
                  'table: dw 31\ndd gdt\ndb "REFILL32"\ndd endpoint,gdt\n'
                  'times 510-($-$$) db 0\ndw 0aa55h\n')
        asm = args.out / (name + '.asm')
        asm.write_text(source)
        sector_file = asm.with_suffix('.sector')
        assembled = subprocess.run([str(ROOT / 'tools/nasm-2.16.03/nasm.exe'), '-f', 'bin',
                                    '-o', str(sector_file), str(asm)], timeout=10, capture_output=True)
        row = dict(name=name, NASM_wait=assembled.returncode, PASS=False)
        report['cases'].append(row)
        save()
        assert assembled.returncode == 0, assembled.stderr.decode()
        sector = sector_file.read_bytes()
        endpoint, gdt = struct.unpack_from('<II', sector, sector.index(b'REFILL32') + 8)
        ebx = 0x0badc0de if write else 0x78563412 if crossing else 0x11223344
        ds = 0x18 if nonflat else 0x10
        expected = literal([0x80000000|ds, 0x11223344, 0, ebx, 0x6f00, 0, 0, 0], flags=0x403,
                           ip=endpoint, retired=len(prep) + len(body))
        expected.update(segments=[0x10, 8, 0x10, ds, 0, 0],
                        bases=[0, 0, 0, 16 if nonflat else 0, 0, 0],
                        limits=[0xffffffff] * 3 + [65535 if nonflat else 0xffffffff, 65535, 65535],
                        access=[0x93, 0x9b, 0x93, 0x93, 0x93, 0x93],
                        attributes=[0xc1] * 3 + [0x41 if nonflat else 0xc1, 1, 1],
                        tables=[[31, gdt], [0x3ff, 0]], cr0=0x80000011, cr3=0x9000)
        cold = owned_removable_firmware(initial(sector, rom, 9))
        expected_ram = bytearray(cold)
        read_pte = 0x5003 if high_alias else 0x5023
        for at, value in ((0x9000, 0xa023), (0xa014, 0x5063 if write else read_pte),
                          (0xa018, 0x6023 if crossing else 0x6003), (0xa01c, 0x7063),
                          (0x5000, 0x11223344)):
            struct.pack_into('<I', expected_ram, at, value)
        if high_alias:
            struct.pack_into('<I', expected_ram, 0x9800, 0xb023)
            struct.pack_into('<I', expected_ram, 0xb014, 0x5023)
        struct.pack_into('<2H', expected_ram, 0x5ffe, 0x3412, 0x7856)
        if write:
            struct.pack_into('<I', expected_ram, 0x5004, 0x0badc0de)
        for offset, access in ((13, 0x9b), (21, 0x93), (29, 0x93)):
            expected_ram[gdt + offset] = access
        hits = []

        def observe(machine, pc, size, unused):
            if refill is not None:
                at = 0x10100 + refill['PC']
                machine.hook_add(UC_HOOK_CODE, lambda *_: hits.append(at), begin=at, end=at)

        actual = run(exe, sector + bytes(737280 - 512), initial_RAM=cold, host_clock=lambda: 0,
                     seconds=10, native_guard=32000000, observer=observe, observer_points=('start',))
        row.update(state=actual['state'], stop=actual['stop'], runtime_exit=actual['exit_code'], refills=len(hits))
        save()
        assert actual['state'] == expected, (name, actual['state'], expected)
        assert actual['effective_RAM'] == expected_ram, name
        assert actual['scratch'] == bytes(8388608) and actual['screen'] == cold[0xb8000:0xbc000], name
        assert (actual['stop'], actual['exit_code'], actual['native_completed']) == (1, 0, True)
        assert actual['pending'] == actual['ISR'] == actual['shadow'] == 0
        assert not actual['allocations'] and not actual['handles'] and not actual['scratch_exists']
        if args.require_refill:
            assert len(hits) == int(name in ('resident_read', 'resident_dirty_write', 'high_alias_read')), (name, hits)
        row['PASS'] = True
        save()
    report['complete'] = True
    report['seconds'] = time.monotonic() - started
    save()
    print('PASS six cold flat32 scalar miss oracles')


if __name__ == '__main__':
    main()
