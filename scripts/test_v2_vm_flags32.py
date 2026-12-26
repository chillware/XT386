"""V86 IOPL checks and full-width stack operations with a 16-bit stack."""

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
    for op in ('pushfd', 'popfd', 'iretd', 'roundtrip', 'limit'):
        vector = 13
        mode = TRANSITIONS['vm']
        instruction = op
        if op in ('roundtrip', 'limit'):
            mode = mode.replace('20002h', '23002h')
            if op == 'limit':
                mode = mode.replace('8800h', '0fff6h')
                instruction, vector = 'iretd', 12
            else:
                instruction = '''pushfd
    pop dword [5100h]
    push dword 40003h
    popfd
    pushfd
    pop dword [5104h]
    push dword 40042h
    push dword 0
    push dword resume
    iretd
    hlt
resume:
    pushfd
    pop dword [5108h]
    ud2'''
                vector = 6
        source = BOOT.format(transition=mode, instruction=instruction, setup='',
                             divisor=1, vector=vector)
        ram = release.cold(assemble(args, op, source))['effective_RAM']
        sp, = struct.unpack_from('<I', ram, 0x5000)
        if op == 'roundtrip':
            flags = struct.unpack_from('<III', ram, 0x5100)
            assert flags == (0x3002, 0x3003, 0x3042), flags
            assert sp == 0x8fdc and struct.unpack_from('<II', ram, sp+8) == (0x33042, 0x8800)
        else:
            frame = struct.unpack_from('<6I', ram, sp)
            assert sp == 0x8fd8 and frame == (0, 0x7d00, 0, 0x33002 if op == 'limit' else 0x30002,
                                              0xfff6 if op == 'limit' else 0x8800, 0), (op, frame)
        print('PASS', op, 'V86 flags and stack')


if __name__ == '__main__':
    main()
