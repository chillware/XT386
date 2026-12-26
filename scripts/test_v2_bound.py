"""Signed BOUND endpoints, crossing memory and fault restart address."""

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
    for reg, size, lo, hi in (('ax', 'dw', -12, 7), ('eax', 'dd', -70000, 65536)):
        for x in (lo - 1, lo, hi, hi + 1):
            name = f'{reg}-{x}'
            setup = f'''mov esi,bounds
    mov edi,5ffdh
    mov ecx,8
    rep movsb
    mov eax,{x}
    push 43h
    popfd'''
            source = BOOT.format(transition='jmp fault', instruction=f'bound {reg},[5ffdh]',
                                 divisor=1, vector=5, setup=setup)
            source = source.replace('align 8,', f'bounds: {size} {lo},{hi}\nalign 8,')
            got = release.cold(assemble(args, name, source))
            ram = got['effective_RAM']
            sp, = struct.unpack_from('<I', ram, 0x5000)
            if lo <= x <= hi:
                assert not sp and got['state']['EFLAGS'] == 0x43, (name, sp)
            else:
                assert sp == 0x8ff4, (name, sp)
                assert struct.unpack_from('<III', ram, sp) == (0x7d00, 8, 0x10043)
            print('PASS', name, 'signed interval')


if __name__ == '__main__':
    main()
