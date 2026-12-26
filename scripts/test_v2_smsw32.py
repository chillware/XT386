"""Default 32-bit SMSW reads the MSW and stores only a word in memory."""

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
    for reg in (True, False):
        name = 'reg' if reg else 'mem'
        code = ('db 0fh,1,0e0h\n    mov [5000h],eax' if reg else
                'mov eax,5000h\n    db 0fh,1,20h')
        source = BOOT.format(transition='jmp fault', instruction=code, divisor=1,
                             vector=6, setup='mov dword [5000h],0aabbccddh')
        got = release.cold(assemble(args, name, source))
        value, = struct.unpack_from('<I', got['effective_RAM'], 0x5000)
        assert value & 0xffff == 0x11 and (reg or value >> 16 == 0xaabb), hex(value)
        assert got['state']['EFLAGS'] == 2
        print('PASS', name, 'SMSW and flags')


if __name__ == '__main__':
    main()
