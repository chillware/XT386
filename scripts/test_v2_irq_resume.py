"""Pending IRQ0 must preempt a ring-zero IRETD target with RF set."""

import argparse
from pathlib import Path
import struct

from test_v2_exception_frames import BOOT, assemble
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('exe', 'rom', 'nasm', 'out'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    args = parser.parse_args()
    args.out.mkdir()
    rom = args.rom.read_bytes()
    for flags in (0x202, 0x10202, 2, 0x4202, 0x203):
        bad_gate = flags == 0x203
        setup = f"""mov al,13h
    out 20h,al
    mov al,8
    out 21h,al
    mov al,1
    out 21h,al
    mov al,0feh
    out 21h,al
    mov ecx,400
again: loop again
    push dword {flags}
    push dword 8
    push dword fault"""
        instruction = 'sti\n    sti\n    cli' if flags == 2 else 'cli'
        source = BOOT.format(transition='iretd', instruction=instruction, setup=setup,
                             vector=13 if bad_gate else 8, divisor=0)
        source = source.replace('    mov [ss:5008h],edx', '''    pushfd
    pop dword [ss:5008h]
    mov al,20h
    out 20h,al
    iretd''')
        if bad_gate:
            source = source.replace('    out 20h,al\n    iretd', '    cli\n    hlt')
        sector = assemble(args, f'irq-{flags:x}', source)
        ticks = iter((0, 0))
        result = run(args.exe.read_bytes(), sector.ljust(1474560, b'\0'),
                     initial_RAM=owned_removable_firmware(initial(sector, rom, 18)),
                     extra_files={r'C:\TOOLS\GLABIOS.ROM': rom},
                     host_clock=lambda: next(ticks, 1), native_guard=20_000_000, seconds=10)
        assert result['native_completed'] and result['stop'] == 1, (flags, result['stdout'])
        ram = result['effective_RAM']
        if bad_gate:
            frame = struct.unpack_from('<IIII', ram, 0x8ff0)
            assert frame == (8*8 + 3, 0x7d00, 8, 0x10203), frame
            assert result['pending'] == 1 and result['ISR'] == 0
            assert 'IRQCOUNT=00000000\r\n' in result['report']
            print('PASS IRQ0 invalid gate, #GP with EXT and no false acceptance')
            continue
        assert struct.unpack_from('<I', ram, 0x5000)[0] == 0x8ff4
        saved = (0x7d02, 8, 0x202) if flags == 2 else (0x7d00, 8, flags)
        assert struct.unpack_from('<III', ram, 0x8ff4) == saved, (flags, saved)
        assert result['state']['registers'][4] == 0x9000 and result['state']['EFLAGS'] == (flags & 0x4000) | 2
        assert struct.unpack_from('<I', ram, 0x5008)[0] == 2
        assert result['pending'] == result['ISR'] == result['shadow'] == 0
        assert 'IRQCOUNT=00000001\r\n' in result['report']
        print('PASS CPL0 IRQ0, saved EIP and flags', hex(saved[0]), hex(saved[2]), 'EOI, IRETD and resumed CLI')


if __name__ == '__main__':
    main()
