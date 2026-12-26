"""Exercise physical ROM and open-bus reads after real-mode guest writes."""

import argparse
from pathlib import Path
import struct

from test_v2_release_differential import Release, boot_sector


def move_table(source, target):
    def descriptor(base):
        return struct.pack('<HHBBH', 0xffff, base & 65535, base >> 16, 0x92, 0)
    return bytes(16) + descriptor(source) + descriptor(target) + bytes(16)


def move_program(source, target):
    # CLI, SI=7D00, CX=1, AH=87, INT 15, HLT
    code = bytes.fromhex('fabe007db90100b487cd15f4')
    return boot_sector(code.ljust(256, b'\0') + move_table(source, target))


def check_rejection(result, source, target):
    state = result['state']
    assert state['registers'][0] == 0x0200 and state['EFLAGS'] & 1, state
    assert state['A20'] == 1
    assert result['effective_RAM'][0x7d00:0x7d30] == move_table(source, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None, nasm=None)
    release = Release(parser.parse_args())
    errors = []
    for address in (0xfe100, 0xfefc7, 0xc8000, 0xd0000, 0xfdfff, 0xff100):
        expected = release.rom[address - 0xfe000] if address >= 0xfe000 else 255
        # Read, overwrite, RMW, read again. Keep the first value in BL.
        code = b'\xfa\xb8' + struct.pack('<H', address >> 4) + b'\x8e\xd8'
        offset = struct.pack('<H', address & 15)
        code += b'\x8a\x1e' + offset + b'\xc6\x06' + offset + bytes([expected ^ 0x55])
        code += b'\xfe\x06' + offset + b'\xa0' + offset + b'\xf4'
        result = release.cold(boot_sector(code))
        regs = result['state']['registers']
        observed = regs[3] & 255, regs[0] & 255
        if observed != (expected, expected):
            errors.append((hex(address), observed, expected))
    for target in (0xbffff, 0xd0000, 0xfe100, 0xff100):
        result = release.cold(move_program(0x5000, target))
        try:
            check_rejection(result, 0x5000, target)
        except AssertionError:
            errors.append(('BIOS87', hex(target)))
    for mb in (1, 2, 4, 8):
        limit = mb << 20
        cfg = f'RAM_MB={mb}\r\n'.encode()
        for source, target in ((limit, 0x5000), (limit - 1, 0x5000),
                               (0x5000, limit), (0x5000, limit - 1)):
            result = release.cold(move_program(source, target), config=cfg)
            check_rejection(result, source, target)
        if mb > 1:
            result = release.cold(move_program(0x7c00, limit - 2), config=cfg)
            assert result['state']['registers'][0] == 0
            assert result['effective_RAM'][limit - 2:limit] == b'\xfa\xbe'
    print('PASS BIOS87 source and target endpoints at configured RAM limits')
    assert not errors, errors
    print('PASS guest stores, RMW and BIOS87 across upper memory')


if __name__ == '__main__':
    main()
