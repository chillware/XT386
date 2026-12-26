"""Cold original firmware byte checks for the on-demand MZ trailer."""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'reference', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir()
    embedded, demand, rom = (p.read_bytes() for p in (args.reference, args.exe, args.rom))
    overlay = layout(demand[32:])['rom_overlay_offset']
    _, tail, pages = struct.unpack_from('<3H', demand)
    mz_size = (pages-1)*512+tail if tail else pages*512
    assert overlay == mz_size
    assert demand[overlay:] == rom

    # Read a word from each virtual ROM page. Do not execute guest ROM.
    opcodes = bytes.fromhex('fab800f08ed8a100e089c3a100f089c1f4')
    sector = opcodes.ljust(510, b'\0') + b'\x55\xaa'
    image = sector.ljust(1474560, b'\0')
    cold = owned_removable_firmware(initial(sector, rom, 18))
    record = dict(EXE_SHA256=hashlib.sha256(demand).hexdigest(), cases={})
    receipt = args.out / 'result.json'

    def checked(exe, **kw):
        got = run(exe, image, initial_RAM=cold, host_clock=lambda: 0,
                  seconds=10, native_guard=8000000, **kw)
        assert got['native_completed'] and got['input_unchanged']
        assert got['INT24_restored'] and got['INT09_restored']
        assert not (got['handles'] or got['allocations'] or got['scratch_exists'])
        return got

    try:
        mounted = checked(demand)
        original = checked(embedded)
        for key in ('state', 'effective_RAM', 'scratch', 'screen', 'stop', 'exit_code'):
            assert mounted[key] == original[key], key
        state = mounted['state']
        first, second = (int.from_bytes(rom[n:n+2], 'little') for n in (0, 4096))
        assert state['registers'] == [second, second, 0, first, 0x7c00, 0, 0, 0]
        assert state['EIP'] == 0x7c11 and state['retired'] == 8
        assert mounted['stop'] == 1 and mounted['exit_code'] == 0
        assert mounted['ROM_file_io'] == dict(read=8192, write=0, seek=2, commit=0)
        record['cases']['both_pages'] = dict(state=state, file_io=mounted['ROM_file_io'])
        for nth, error, partial, ip, count in (
                (1, 5, 8, 0x7c06, 3), (2, None, 11, 0x7c0b, 5)):
            got = checked(demand, file_fail=dict(name='C:\\XT386.EXE',
                          operation='read', call=nth, error=error, partial=partial))
            assert got['exit_code'] == 1 and got['stop'] == 3
            assert got['native_error'] == (error if error is not None else 0xff01)
            assert got['state']['EIP'] == ip and got['state']['retired'] == count
            assert got['state']['cr2'] == 0 and not (got['pending'] or got['ISR'] or got['shadow'])
            assert got['ROM_file_io']['read'] == (nth-1)*4096+partial
            record['cases'][f'read_failure_{nth}'] = dict(
                state=got['state'], native_error=got['native_error'], file_io=got['ROM_file_io'])

        # Read both pages, then give the native IRQ hook one boundary to
        # request the menu and a second for the main loop to service it.
        reset_code = opcodes[:-1] + bytes.fromhex('b9fc0090e2fdf4')
        reset_sector = reset_code.ljust(510, b'\0') + b'\x55\xaa'
        reset_args = dict(initial_RAM=owned_removable_firmware(initial(reset_sector, rom, 18)),
                          host_clock=lambda: 0, seconds=10, native_guard=16000000,
                          outer_irq9_packets=((1, 1, 12),), keyboard_words=(0x0433,0x1559))
        reset_image = reset_sector.ljust(1474560, b'\0')
        before, after = (run(exe, reset_image, **reset_args) for exe in (embedded, demand))
        record['cases']['guest_reset'] = {
            key: after[key] for key in ('state', 'ROM_file_io', 'outer_IRQ09_events',
                                       'outer_keyboard_remaining', 'stop', 'exit_code')
        }
        for key in ('state', 'effective_RAM', 'scratch', 'screen', 'stop', 'exit_code'):
            assert before[key] == after[key], key
        assert after['outer_IRQ09_events'] and not after['outer_keyboard_remaining']
        assert after['stop'] == 1 and after['exit_code'] == 0 and after['state']['retired'] == 513
        assert not (after['handles'] or after['allocations'] or after['scratch_exists'])
        assert after['ROM_file_io'] == dict(read=16384, write=0, seek=4, commit=0)
        record['complete'] = True
    finally:
        receipt.write_text(json.dumps(record, indent=2)+'\n')
    print('PASS on-demand firmware bytes, full equivalence and two provider failures')


if __name__ == '__main__':
    main()
