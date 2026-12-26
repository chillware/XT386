"""Cold standalone firmware INT 68h default and guest vector ownership."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    exe, rom = args.exe.read_bytes(), args.rom.read_bytes()
    assert sha256(rom).hexdigest() == '21ad46a0bcf85261c283f9b00d5871984c0c1aabcc8a76d59d1d59bf11ec840d'
    args.out.mkdir(exist_ok=False)
    result = dict(complete=False, EXE_SHA256=sha256(exe).hexdigest(), cases=[])

    def save():
        (args.out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')

    cases = (
        ('unclaimed', 'fab8234f68d7089dcd68f4', bytes.fromhex('80ff00f0'),
         0x7c0a, 0x08d7, literal([0x4f23, 0, 0, 0, 0x7c00, 0, 0, 0], 0x08d7, 0x7c0b, 7)),
        ('guest-hook', 'fac706a001107cc706a2010000cd68f4b8efbecf', bytes.fromhex('107c0000'),
         0x7c0f, 2, literal([0xbeef, 0, 0, 0, 0x7c00, 0, 0, 0], ip=0x7c10, retired=7)),
        ('guest-null', 'fac706a0010000c706a2010000c6060000f4cd68f4', bytes(4),
         0x7c14, 2, literal([0, 0, 0, 0, 0x7bfa, 0, 0, 0], ip=1, retired=6)),
    )
    try:
        for name, opcodes, vector, return_ip, saved_flags, cpu in cases:
            sector = bytes.fromhex(opcodes).ljust(510, b'\0') + b'\x55\xaa'
            image = sector + bytes(737280 - len(sector))
            cold = owned_removable_firmware(initial(sector, rom, 9))
            expected = bytearray(cold)
            expected[0x1a0:0x1a4] = vector
            struct.pack_into('<3H', expected, 0x7bfa, return_ip, 0, saved_flags)
            if name == 'guest-null':
                expected[0] = 0xf4
            actual = run(exe, image, initial_RAM=cold, host_clock=lambda *_: 0,
                         seconds=5, native_guard=16000000)
            ram = actual['effective_RAM']
            row = dict(name=name, actual=actual['state'], expected=cpu, stop=actual['stop'],
                       vector=ram[0x1a0:0x1a4].hex(), stack=ram[0x7bfa:0x7c00].hex(),
                       RAM_equal=ram == expected)
            result['cases'].append(row)
            save()
            assert actual['state'] == cpu and actual['stop'] == 1 and row['RAM_equal'], row
            assert actual['native_completed'] and actual['exit_code'] == 0
            assert actual['scratch'] == bytes(8388608) and actual['input_unchanged']
            assert not actual['handles'] and not actual['allocations'] and not actual['scratch_exists']
            assert actual['INT09_restored'] and actual['INT24_restored']
            assert actual['pending'] == actual['ISR'] == actual['shadow'] == 0
            print('PASS', name, flush=True)
        result['complete'] = True
    finally:
        result['source_bookends'] = args.exe.read_bytes() == exe and args.rom.read_bytes() == rom
        save()


if __name__ == '__main__':
    main()
