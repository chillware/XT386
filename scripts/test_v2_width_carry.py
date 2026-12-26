"""Compare full-width SHL and SHR with the last bit shifted out."""

import argparse
from pathlib import Path

from test_v2_release_differential import Release, boot_sector


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None, nasm=None)
    release = Release(parser.parse_args())
    for memory in (False, True):
        program = bytearray.fromhex('fabf0050fc')
        expected = []
        for width in (1, 2):
            bits = width * 8
            for opcode, last_bit in ((0x20, 1), (0x28, 1 << (bits - 1))):
                for incoming in (0, 1):
                    value = 0 if incoming else last_bit
                    if memory:
                        program.extend([0xc5 + width, 6, 0xff, 0x1f])
                    else:
                        program.append(0xb0 if width == 1 else 0xb8)
                    program.extend(value.to_bytes(width, 'little'))
                    program.append(0xf8 + incoming)
                    program.extend([0xbf + width, opcode | (6 if memory else 0xc0)])
                    if memory:
                        program.extend([0xff, 0x1f])
                    program.extend([bits, 0x9c, 0x58, 0xab])
                    expected.append(1 - incoming)
        program.append(0xf4)
        got = release.cold(boot_sector(bytes(program)))
        flags = got['effective_RAM'][0x5000:0x5010:2]
        assert [f & 1 for f in flags] == expected, (memory, flags.hex(), expected)
        assert all((f & 0xc4) == 0x44 for f in flags)
        print('PASS 8 width carry cases', 'split memory' if memory else 'register')


if __name__ == '__main__':
    main()
