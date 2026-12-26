"""The outer DOS date must still see the BIOS midnight flag at exit."""

import argparse
from pathlib import Path

from test_v2_release_differential import Release, boot_sector, initial, owned_removable_firmware, run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None, nasm=None)
    release = Release(parser.parse_args())
    for pending in (0, 1, 2):
        machines = []

        def seed(machine, address, size, layout):
            machines.append(machine)
            machine.mem_write(0x470, bytes([pending]))

        release.cold(boot_sector(bytes.fromhex('fab90004e2fef4')), seed)
        assert len(machines) == 1
        observed = machines[0].mem_read(0x470, 1)[0]
        assert observed == pending, (pending, observed)
    # Synthetic BIOS reads with two midnight crossings between guest samples.
    day = 0x1800b0
    stamps = [100, 200, day - 1, 0, day - 1, 0]
    sector = boot_sector(bytes.fromhex('fab90006e2fef4'))
    files = {r'C:\TOOLS\GLABIOS.ROM': release.rom} if release.metadata.get('external_rom') else {}
    result = run(release.executable, sector.ljust(1474560, b'\0'),
                 initial_RAM=owned_removable_firmware(initial(sector, release.rom, 18)),
                 extra_files=files, host_clock=lambda: stamps.pop(0) if stamps else 300,
                 seconds=10, native_guard=20_000_000)
    assert not stamps and result['native_completed'] and result['stop'] == 1
    fields = dict(line.split('=', 1) for line in result['report'].splitlines() if '=' in line)
    for field, delta in (('TICKS', 200), ('RUN_TICKS', 100)):
        assert int(fields[field], 16) == day * 2 + delta, (field, fields[field])
    print('PASS total and guest ticks across two midnights')
    print('PASS host midnight flag and rollover count survive sampling and exit')


if __name__ == '__main__':
    main()
