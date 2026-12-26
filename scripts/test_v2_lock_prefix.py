"""Atomic operations in the single-CPU interpreter and invalid LOCK forms."""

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
    for name, instruction, value, end in (
            ('inc', 'lock inc dword [5000h]', 2, False),
            ('bts', 'lock bts dword [5000h],3', 9, False),
            ('or', 'db 0f0h,3eh\n    or word [5000h],4', 5, False),
            ('nop', 'db 0f0h,90h', 1, True),
            ('register', 'db 0f0h,0ffh,0c0h', 1, True),
            ('cmp', 'db 0f0h\n    cmp dword [5000h],1', 1, True),
            ('bt', 'db 0f0h\n    bt dword [5000h],0', 1, True)):
        source = BOOT.format(transition=TRANSITIONS['kernel'], instruction=instruction,
                             divisor=1, vector=6, setup='mov dword [5000h],1')
        source = source.replace('mov [ss:5000h],esp', 'mov [ss:5010h],esp')
        ram = release.cold(assemble(args, name, source))['effective_RAM']
        actual, = struct.unpack_from('<I', ram, 0x5000)
        sp, = struct.unpack_from('<I', ram, 0x5010)
        assert actual == value, (name, actual)
        if end:
            assert sp == 0x8ff4 and struct.unpack_from('<I', ram, sp)[0] == 0x7d00, name
        else:
            assert not sp, (name, sp)
        print('PASS', name, '#UD at LOCK' if end else 'memory destination')


if __name__ == '__main__':
    main()
