"""A guest STI/HLT waits for IRQ0 and returns to the byte after HLT."""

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
    for mode in ('real', 'protected'):
        setup = """mov al,13h
    out 20h,al
    mov al,8
    out 21h,al
    mov al,1
    out 21h,al
    mov al,0feh
    out 21h,al"""
        source = BOOT.format(transition='jmp fault', instruction='sti', setup=setup, vector=8, divisor=0)
        if mode == 'real':
            source = 'cpu 386\nbits 16\norg 7c00h\ncli\n    mov word [20h],handler\n    mov word [22h],0\n    ' + setup + '''
    jmp fault
times 100h-($-$$) db 0
fault:
    sti
    hlt
handler:
    iret
times 510-($-$$) db 0
dw 0aa55h'''
        first = source.index('    hlt', source.index('fault:'))
        tail = source.index('align 8') if mode == 'protected' else source.index('times 510')
        source = source[:first] + """    hlt
    hlt
    cli
    mov bx,0beefh
    hlt
handler:
    inc byte [5000h]
    mov al,20h
    out 20h,al
    iret
""" + source[tail:]
        sector = assemble(args, mode, source)
        # Every BIOS clock sample past initialization advances one tick.
        clock = iter(range(100))
        got = run(args.exe.read_bytes(), sector.ljust(1474560, b'\0'),
                  initial_RAM=owned_removable_firmware(initial(sector, rom, 18)),
                  extra_files={r'C:\TOOLS\GLABIOS.ROM': rom},
                  host_clock=lambda: next(clock), native_guard=20_000_000, seconds=10)
        assert got['native_completed'] and got['stop'] == 1, got['stdout']
        assert got['state']['registers'][3] == 0xbeef, (mode, got['state'])
        assert got['effective_RAM'][0x5000] == 2
        assert 'IRQCOUNT=00000002\r\n' in got['report'] and not got['ISR']
        assert 'ended normally' not in got['stdout']
        fmt, sp, cs = ('<HHH', 0x7bfa, 0) if mode == 'real' else ('<III', 0x8ff4, 8)
        assert struct.unpack_from(fmt, got['effective_RAM'], sp) == (0x7d03, cs, 0x202)
        print('PASS', mode, 'two IRQ0 wakeups and exact return frames')


if __name__ == '__main__':
    main()
