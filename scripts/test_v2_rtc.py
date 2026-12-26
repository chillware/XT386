"""Read a full CMOS clock sample before and after guest midnight."""
import argparse
from pathlib import Path
from time import time
from unicorn import UC_HOOK_CODE

from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from test_v2_release_differential import Release, boot_sector
from v2_harness import run


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('exe', 'rom', 'map'):
        p.add_argument('--'+arg, type=Path, required=True)
    p.add_argument('--deadline-epoch', type=float, required=True)
    p.set_defaults(nasm=None)
    release = Release(p.parse_args())
    day = 0x1800b0
    indexes = (0, 2, 4, 6, 7, 8, 9, 12, 12)
    # Advance the external clock only. The controller never writes guest state.
    times = iter(t for t in (day//2, day-1, 0, 1) for _ in indexes)
    tick = 0
    code = bytearray.fromhex('fa bf0005')
    for i in indexes*4:
        code.extend((0xb0, 128+i, 0xe6, 0x70, 0xe4, 0x71, 0xaa))
    code.append(0xf4)
    boot = boot_sector(code)
    def observe(u, pc, size, m):
        address = 0x10100+release.symbols['v2_io_read_effect.cmos_read']['PC']
        def sample(*args):
            nonlocal tick
            tick = next(times)
        u.hook_add(UC_HOOK_CODE, sample, begin=address, end=address)

    g = run(release.executable, bytes(boot).ljust(1474560, b'\0'),
            initial_RAM=owned_removable_firmware(initial(bytes(boot), release.rom, 18)),
            extra_files={r'C:\TOOLS\GLABIOS.ROM': release.rom},
            observer=observe, observer_points=('start',), host_pit_clock=lambda *_: tick << 16,
            seconds=min(15, release.deadline-time()), native_guard=20000000)
    assert g['native_completed'] and g['stop'] == 1
    expected = bytes.fromhex('00001207010100 5000 59592307010100 5000 '
                             '00000001020100 7000 00000001020100 4000')
    actual = g['effective_RAM'][0x500:0x500+len(expected)]
    assert actual == expected, actual.hex()
    print('PASS BCD noon, 23:59:59, Sunday rollover and status C acknowledge')


if __name__ == '__main__':
    main()
