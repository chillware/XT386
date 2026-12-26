"""High port denied by a short TSS I/O map in user and V86 modes."""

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
    for mode in ('user', 'vm'):
        source = BOOT.format(transition=TRANSITIONS[mode], instruction='in al,dx',
                             setup='mov word [1066h],68h\n    mov dx,9ae8h',
                             divisor=0, vector=13).replace('10000067h', '100000e8h')
        ram = release.cold(assemble(args, mode, source))['effective_RAM']
        sp, eax, edx = struct.unpack_from('<III', ram, 0x5000)
        assert (eax, edx) == (0x12345678, 0x9ae8), (mode, eax, edx)
        expected = ((0, 0x7d00, 27, 0x10002, 0x8800, 35) if mode == 'user' else
                    (0, 0x7d00, 0, 0x30002, 0x8800, 0, 0, 0, 0, 0))
        assert sp == 0x9000 - 4*len(expected)
        assert struct.unpack_from('<' + 'I'*len(expected), ram, sp) == expected, mode
        print('PASS', mode, 'short TSS bitmap #GP(0) with no port read')


if __name__ == '__main__':
    main()
