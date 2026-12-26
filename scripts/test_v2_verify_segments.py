"""VERR and VERW check privilege and type independently of presence."""

import argparse
from pathlib import Path

from test_v2_exception_frames import BOOT, assemble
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
    for present in (0, 0x80):
        for rights, read, write in ((0x10, 1, 0), (0x12, 1, 1), (0x18, 0, 0), (0x1a, 1, 0),
                                    (6, 0, 0), (7, 0, 0), (14, 0, 0), (15, 0, 0)):
            for op in ('verr', 'verw'):
                expected = read if op == 'verr' else write
                for rpl in (0, 3):
                    name = f'{op}-{present | rights:02x}-{rpl}'
                    setup = f'mov ax,{0x30 | rpl}\n    push dword {0x803 if expected and not rpl else 0x843}\n    popfd'
                    source = BOOT.format(transition='jmp fault', instruction=op + ' ax',
                                         setup=setup, vector=0, divisor=0)
                    desc = f'db 0ffh,0ffh,0,0,0,{present | rights},0,0'
                    source = source.replace('gdtr: dw 47', desc + '\ngdtr: dw 55')
                    got = release.cold(assemble(args, name, source))
                    flags = 0x803 | (0x40 if expected and not rpl else 0)
                    assert got['state']['EFLAGS'] == flags, (name, got['state'])
                    assert got['state']['registers'][0] == (0x12340030 | rpl)
    print('PASS 64 VERR/VERW presence, type, privilege and preserved-flags cases')


if __name__ == '__main__':
    main()
