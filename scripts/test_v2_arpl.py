"""ARPL checks both selector operands while preserving non-RPL bits."""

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
    for mode, dest in (('register', 'ax'), ('memory', 'word [5fffh]')):
        for old, src in ((0, 3), (2, 1), (3, 3)):
            name = f'{mode}-{old}-{src}'
            setup = f'''mov eax,{0x12345678 + old}
    mov word [5fffh],ax
    mov cx,{0x7770 + src}
    push {3 if old < src else 67}
    popfd'''
            code = f'''arpl {dest},cx
    pushfd
    pop dword [5000h]
    mov [5004h],eax'''
            source = BOOT.format(transition='jmp fault', instruction=code, setup=setup,
                                 divisor=1, vector=6)
            ram = release.cold(assemble(args, name, source))['effective_RAM']
            flags, reg = struct.unpack_from('<II', ram, 0x5000)
            mem, = struct.unpack_from('<H', ram, 0x5fff)
            assert flags == (67 if old < src else 3), (name, flags)
            assert reg == 0x12345678 + (max(old, src) if dest == 'ax' else old), (name, reg)
            assert mem == 0x5678 + (old if dest == 'ax' else max(old, src)), (name, mem)
            print('PASS', name, 'RPL, ZF, CF and destination')


if __name__ == '__main__':
    main()
