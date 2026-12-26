"""Check the real-mode BIOS shift and lock flags for native scan input."""

import argparse
from pathlib import Path
import time

from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


SCANS = (
    (0x2a, 2), (0x36, 3), (0xaa, 1),  # Release left Shift while the right is held.
    (0x3a, 1), (0x3a, 1), (0xba, 1),  # Caps typematic must toggle only once.
    (0x45, 1),                        # Num Lock remains held.
    (0x46, 1), (0xc6, 1), (0x46, 1), (0xc6, 1),
)


def check(exe, rom, deadline):
    # Enable keyboard interrupts, drain the scheduled scans, then ask the
    # BIOS's ordinary Get Shift Flags service before halting the fixture.
    code = bytes.fromhex('fbb9002090e2fdb402cd16a20005faf4')
    sector = code.ljust(510, b'\0') + b'\x55\xaa'
    cold = owned_removable_firmware(initial(sector, rom, 18))
    packets = tuple((2 * index, scan, mods) for index, (scan, mods) in enumerate(SCANS, 1))
    files = {r'C:\TOOLS\GLABIOS.ROM': rom} if layout(exe[32:]).get('external_rom') else None
    remaining = deadline - time.time()
    if remaining <= 0:
        raise TimeoutError('BIOS Shift flags fixture reached its absolute wall guard')
    got = run(exe, sector.ljust(1474560, b'\0'), initial_RAM=cold, extra_files=files,
              host_clock=lambda: 0, outer_irq9_packets=packets, outer_irq9_bios_words={},
              seconds=min(remaining, 15), native_guard=40_000_000)
    assert got['native_completed'] and got['stop'] == 1 and got['exit_code'] == 0, got['report']
    assert [event['scan'] for event in got['outer_IRQ09_events']] == [scan for scan, _ in SCANS]
    assert not got['outer_IRQ09_remaining'] and got['keyboard_event']['IRQs'] == len(SCANS)
    ram = got['effective_RAM']
    assert (ram[0x417], ram[0x418], ram[0x500]) == (0x61, 0x20, 0x61), (
        ram[0x417:0x419].hex(), ram[0x500], got['keyboard_event'])
    assert got['ISR'] == 0 and got['INT09_restored'] and got['INT24_restored'] and got['input_unchanged']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    args = parser.parse_args()
    check(args.exe.read_bytes(), args.rom.read_bytes(), args.deadline_epoch)
    print('PASS BIOS shift, lock and held-key flags')


if __name__ == '__main__':
    main()
