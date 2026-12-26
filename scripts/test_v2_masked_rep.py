"""A pending masked IRQ0 cannot interrupt a public REP MOVSB in any CPU mode."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import time

from unicorn import UC_HOOK_CODE

from build_v2 import layout
from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_code_map import code_symbols
from v2_harness import run
from v2_v86_execution_cases import BASE
from v2_v86_interrupt_cases import make as vm_make


SOURCE = bytes.fromhex('11223344')
SETUP = [
    'cli', 'mov al,1', 'out 21h,al',
    'mov dword [2000h],44332211h', 'mov dword [3000h],0cccccccch',
]


def assemble(source, sector):
    subprocess.run(
        [str(ROOT/'tools/nasm-2.16.03/nasm.exe'), '-f', 'bin', str(source), '-o', str(sector)],
        timeout=10, check=True,
    )


def boot_program(out, mode):
    if mode == 'v86':
        # SI and DI are set by the PM entry code. MOV CX,300; LOOP;
        # touch source; MOV CX,4; REP MOVSB; transfer to the test HLT.
        body = 'b92c01e2fea00020b90400'
        registers = BASE[:6]+[0x2000, 0x3000]
        _, raw, expected, _, _, _ = vm_make(
            'masked-rep', assemble, out, literal, flags=0x23202, selectors=[0]*6,
            initial_regs=registers, insn=body+'f3a4cd21', before_count=304, prep_extra=SETUP[1:],
        )
        return bytes.fromhex(raw)+b'\x55\xaa', 0x500+len(bytes.fromhex(body)), expected['EIP'], expected['retired']

    code = ['cpu 386', 'bits 16', 'org 7c00h', *SETUP]
    if mode == 'protected':
        code += [
            'lgdt [gdtr]', 'mov eax,11h', 'mov cr0,eax', 'jmp 8:kernel',
            'bits 32', 'kernel:', 'mov ax,10h', 'mov ds,ax', 'mov es,ax', 'mov ss,ax',
        ]
        cx, si, di = 'ecx', 'esi', 'edi'
    else:
        cx, si, di = 'cx', 'si', 'di'
    code += [
        f'mov {cx},300', 'wait_tick: loop wait_tick',
        'mov al,[2000h]', 'mov byte [3000h],0cch',
        f'mov {si},2000h', f'mov {di},3000h', f'mov {cx},4',
        'sti', 'nop', 'copy: rep movsb', 'cli', 'hlt', 'finish:',
        'db "MASKREP"', 'dw copy,finish',
    ]
    if mode == 'protected':
        code += [
            'gdtr: dw gdt_end-gdt-1', 'dd gdt',
            'gdt: dq 0,00409a000000ffffh,004092000000ffffh', 'gdt_end:',
        ]
    code += ['times 510-($-$$) db 0', 'dw 0aa55h']
    asm, sector = out/(mode+'.asm'), out/(mode+'.sector')
    asm.write_text('\n'.join(code)+'\n')
    assemble(asm, sector)
    raw = sector.read_bytes()
    copy, finish = struct.unpack_from('<2H', raw, raw.index(b'MASKREP')+7)
    return raw, copy, finish, 324 if mode == 'protected' else 316


def main():
    parser = argparse.ArgumentParser()
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--require-bulk', action='store_true')
    args = parser.parse_args()
    args.out.mkdir()
    start = time.monotonic()
    exe, rom = args.exe.read_bytes(), args.rom.read_bytes()
    native_map = args.exe.with_name('native.map').read_text()
    md = layout(exe[32:])
    symbols = code_symbols(native_map, md)
    data = 0x10100+md['data_file_offset']
    arch = data+md['arch']
    names = {name: int(addr, 16) for addr, name in re.findall(
        r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$', native_map, re.M)}
    record = {'complete': False, 'exe_SHA256': sha256(exe).hexdigest(),
              'rom_SHA256': sha256(rom).hexdigest(), 'cases': {}}
    receipt = args.out/'result.json'

    for mode in ('real', 'protected', 'v86'):
        sector, copy, finish, retired = boot_program(args.out, mode)
        cold = owned_removable_firmware(initial(sector, rom, 9))
        calls, states, chunks = 0, [], []

        def clock():
            nonlocal calls
            calls += 1
            return int(calls >= 3)

        def inspect(u, pc, size, bucket):
            def value(field, width=1):
                return int.from_bytes(u.mem_read(data+names['v2_'+field], width), 'little')

            if value('eip', 4) != copy:
                return
            bucket.append(dict(mask=value('pic_mask'), pending=value('clock_pending'),
                               pace=value('clock_pace', 2), shadow=value('interrupt_shadow'),
                               flags=int.from_bytes(u.mem_read(arch+132, 4), 'little'),
                               cr0=value('cr0', 4),
                               cpl=u.mem_read(arch+141, 1)[0]))

        def attach(machine, *_):
            for prefix in ('v2_complex_', 'v2_checked_'):
                for label, output in (('repeat_loop', states), ('repeat_bulk.moved', chunks)):
                    address = 0x10100+symbols[prefix+label]['PC']
                    machine.hook_add(UC_HOOK_CODE, inspect, output, begin=address, end=address)

        result = run(exe, sector+bytes(737280-512), initial_RAM=cold, host_clock=clock,
                     observer=attach, observer_points=('start',), native_guard=32000000,
                     seconds=min(15, 90-(time.monotonic()-start)))
        ram = result['effective_RAM']
        state = result['state']
        regs = state['registers']
        checks = {
            'masked_IRQ0_at_REP': bool(states) and
                (states[0]['mask'], states[0]['pending'], states[0]['pace'], states[0]['shadow']) == (1, 1, 0, 0),
            'IF_at_REP': bool(states) and bool(states[0]['flags'] & 0x200),
            'mode_at_REP': bool(states) and
                bool(states[0]['cr0'] & 1) == (mode != 'real') and
                bool(states[0]['flags'] & 0x20000) == (mode == 'v86') and
                states[0]['cpl'] == (3 if mode == 'v86' else 0),
            'copy_complete': ram[0x2000:0x2004] == SOURCE and ram[0x3000:0x3004] == SOURCE,
            'indices_and_count': (regs[1] & 0xffff, regs[6] & 0xffff, regs[7] & 0xffff) == (0, 0x2004, 0x3004),
            'pending_never_acknowledged': result['pending'] == 1 and result['ISR'] == 0 and
                'IRQCOUNT=00000000\r\n' in result['report'],
            'guest_HLT': result['stop'] == 1 and result['exit_code'] == 0 and
                state['EIP'] == finish and state['retired'] == retired,
            'cleanup': result['native_completed'] and not result['handles'] and not result['allocations']
                and result['INT24_restored'] and result['INT09_restored'],
        }
        if args.require_bulk and mode == 'real':
            checks['bulk_copy_with_pending_masked_IRQ0'] = bool(chunks)
        record['cases'][mode] = dict(checks=checks, state=state, interrupt_samples=states,
                                     bulk_copies=chunks, copied=ram[0x3000:0x3004].hex(),
                                     stop=result['stop'], pending=result['pending'], ISR=result['ISR'],
                                     sector_SHA256=sha256(sector).hexdigest(), report=result['report'])
        print(mode, checks, flush=True)
        receipt.write_text(json.dumps(record, indent=2)+'\n')
    record['complete'] = all(all(row['checks'].values()) for row in record['cases'].values())
    receipt.write_text(json.dumps(record, indent=2)+'\n')
    assert record['complete']


if __name__ == '__main__':
    main()
