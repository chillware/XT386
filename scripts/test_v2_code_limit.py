"""Code-limit faults on fetch and control transfer at CPL3."""

import argparse
from pathlib import Path
import struct

from test_v2_exception_frames import BOOT, TRANSITIONS, assemble
from test_v2_release_differential import Release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('exe', 'rom', 'nasm', 'out'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None)
    args = parser.parse_args()
    args.out.mkdir()
    release = Release(args)
    for name, code in (('jmp', 'db 66h,0e9h,1,0'), ('call', 'db 66h,0e8h,1,0')):
        source = BOOT.format(transition='jmp fault', instruction=code + '\n    hlt\n    mov dword [5000h],1234h',
                             setup='', divisor=2, vector=13)
        got = release.cold(assemble(args, 'valid-' + name, source))
        assert struct.unpack_from('<I', got['effective_RAM'], 0x5000)[0] == 0x1234
        assert got['state']['registers'][4] == (0x9000 if name == 'jmp' else 0x8ffe)
        print('PASS valid word', name, 'target and stack')
    for name, instruction, limit, ip in (
            ('jmp', 'jmp short 7d30h', 0x7d0f, 0x7d00),
            ('jmp16', 'db 66h,0e9h,2ch,0', 0x7d0f, 0x7d00),
            ('call16', 'db 66h,0e8h,2ch,0', 0x7d0f, 0x7d00),
            ('call', 'call 7d30h', 0x7d0f, 0x7d00),
            ('loop', 'loop 7d30h', 0x7d0f, 0x7d00),
            ('indirect', 'call eax', 0x7d0f, 0x7d00),
            ('ret', 'ret', 0x7d0f, 0x7d00),
            ('fetch', 'nop', 0x7d00, 0x7d01),
            ('immediate', 'mov ebx,12345678h', 0x7d02, 0x7d00)):
        source = BOOT.format(transition=TRANSITIONS['user'], instruction=instruction,
                             setup='mov dword [8800h],7d30h', divisor=2, vector=13)
        source = source.replace('00cffa000000ffffh', f'0040fa000000{limit:x}h')
        source = source.replace('handler:', 'handler:\n    mov [ss:500ch],ecx')
        got = release.cold(assemble(args, name, source))
        ram = got['effective_RAM']
        sp, _, _, ecx = struct.unpack_from('<4I', ram, 0x5000)
        frame = struct.unpack_from('<6I', ram, sp)
        assert frame == (0, ip, 27, 0x10002, 0x8800, 35), (name, frame)
        assert ecx == 2, (name, ecx)
        print('PASS', name, '#GP(0), restart EIP, ESP and ECX')


if __name__ == '__main__':
    main()
