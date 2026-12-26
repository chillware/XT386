"""Exceptions raised during protected fault entry, up to double fault."""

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
    for name, mode, instruction, vector, error in (
            ('benign', 'kernel', 'ud2', 13, 6 * 8 + 2),
            ('contributory', 'vm', 'cli', 8, 0)):
        source = BOOT.format(transition=TRANSITIONS[mode], instruction=instruction,
                             divisor=1, setup='', vector=vector)
        got = release.cold(assemble(args, name, source))
        ram = got['effective_RAM']
        sp, = struct.unpack_from('<I', ram, 0x5000)
        frame = struct.unpack_from('<4I', ram, sp)
        assert sp == (0x8fd8 if mode == 'vm' else 0x8ff0), (name, sp)
        assert frame == (error, 0x7d00, 0 if mode == 'vm' else 8,
                         0x30002 if mode == 'vm' else 0x10002), (name, frame)
        assert got['GP_delivery']['depth'] == 0
        print('PASS', name, 'delivered vector', vector, 'error', error)


if __name__ == '__main__':
    main()
