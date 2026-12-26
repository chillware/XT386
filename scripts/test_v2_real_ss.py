"""Check real-mode SS faults and saved IP against a DS control."""

import argparse
from pathlib import Path
import struct

from test_v2_release_differential import Release, boot_sector


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None, nasm=None)
    release = Release(parser.parse_args())
    # Install distinct handlers for #SS and #GP that stop with their vector in AL.
    start = bytes.fromhex('fa66c7063000807c000066c7063400847c0000')
    for name, setup, ins, vector, sp in (
            ('BP', 'bdffff', '8b4600', 12, 0x7c00),
            ('override', '', '36a1ffff', 12, 0x7c00),
            ('retf', 'bcfdff', 'cb', 12, 0xfffd),
            ('iret', 'bcfbff', 'cf', 12, 0xfffb),
            ('DS', '', 'a1ffff', 13, 0x7c00)):
        prefix = start + bytes.fromhex(setup)
        program = (prefix + bytes.fromhex(ins + 'f4')).ljust(128, b'\0')
        program += bytes.fromhex('b00cf490b00df4')
        got = release.cold(boot_sector(program))
        state = got['state']
        observed = state['registers'][0] & 255
        assert observed == vector, (name, observed, vector)
        assert state['registers'][4] == sp - 6
        ip, cs, flags = struct.unpack_from('<HHH', got['effective_RAM'], sp - 6)
        assert (ip, cs, flags) == (0x7c00 + len(prefix), 0, 2), (name, ip, cs, flags)
        print('PASS', name, 'vector', vector, 'and original CS:IP')


if __name__ == '__main__':
    main()
