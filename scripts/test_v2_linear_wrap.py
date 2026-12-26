"""Compare modulo-4-GiB instruction and string addresses to flat aliases."""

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
    for case in ('fetch', 'movsb', 'cmpsb'):
        for wrap in (False, True):
            name = f'{case}-{int(wrap)}'
            offset = 0x10000 if wrap else 0
            transition, setup = 'jmp fault', ''
            if case == 'fetch':
                transition = TRANSITIONS['user'].replace('push fault', f'push dword fault+{offset}')
                instruction = 'nop\n    ud2'
            else:
                setup = f'''mov byte [5100h],5ah
    mov byte [5200h],{0x5a if case == 'cmpsb' else 0}
    mov esi,{0x5100+offset}
    mov edi,5200h
    mov ax,23h
    mov ds,ax'''
                instruction = case + '\n    ud2'
            source = BOOT.format(transition=transition, instruction=instruction,
                                 setup=setup, divisor=1, vector=6)
            if wrap:
                source = source.replace('00cffa000000ffffh', '0ffcffaff0000ffffh')
                source = source.replace('00cff2000000ffffh', '0ffcff2ff0000ffffh')
            ram = release.cold(assemble(args, name, source))['effective_RAM']
            sp, = struct.unpack_from('<I', ram, 0x5000)
            ip, _, flags = struct.unpack_from('<3I', ram, sp)
            assert ip == 0x7d01 + (offset if case == 'fetch' else 0), (name, ip)
            if case == 'movsb':
                assert ram[0x5200] == 0x5a
            if case == 'cmpsb':
                assert flags & 0x40
            print('PASS', name)


if __name__ == '__main__':
    main()
