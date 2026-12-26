"""A guest graphics error returns the real host to its startup display mode."""

import argparse
from pathlib import Path
import struct
import time

from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from v2_vga_ports_fixture import VgaPorts, ibm_vga_options


def check(exe, rom, vga_rom, initial_mode, deadline):
    # BIOS mode set and readback are guest operations. UD2 raises #UD and
    # the unowned guest vector reaches XT386's ordinary error exit.
    code = bytes.fromhex('fab81200cd10b40fcd100f0b')
    sector = code.ljust(510, b'\0') + b'\x55\xaa'
    cold = owned_removable_firmware(initial(sector, rom, 18))
    files = {r'C:\TOOLS\GLABIOS.ROM': rom} if layout(exe[32:]).get('external_rom') else None
    options = ibm_vga_options(vga_rom)
    device = VgaPorts(planar=True)
    options['host_video_device'] = device
    machines = []

    def configure_dos_display(machine, *_):
        machine.mem_write(0x449, bytes((initial_mode,)))
        columns = 80 if initial_mode == 3 else 40
        machine.mem_write(0x44a, columns.to_bytes(2, 'little'))
        machines.append(machine)

    remaining = deadline - time.time()
    if remaining <= 0:
        raise TimeoutError('Graphics exit fixture reached its absolute wall guard')
    got = run(exe, sector.ljust(1474560, b'\0'), initial_RAM=cold, extra_files=files,
              host_pit_clock=lambda *_: 100 * 65_536, observer=configure_dos_display, observer_points=('start',),
              seconds=min(remaining, 15), native_guard=40_000_000, **options)
    assert got['native_completed'] and got['stop'] == 2 and got['exit_code'] != 0, got['report']
    assert got['state']['registers'][0] & 0x7f == 0x12
    assert (got['state']['segments'][1], got['state']['EIP']) == (0xf000, 0xffd0), got['state']
    return_ip, return_cs = struct.unpack_from('<HH', got['effective_RAM'], 0x7bfa)
    assert (return_cs, return_ip) == (0, 0x7c00 + len(code) - 2)
    machine, = machines
    assert (device.gc[6], device.seq[4]) == (0x0e, 2), (device.gc[6], device.seq[4], got['outer_menu_video_calls'])
    actual_mode = machine.mem_read(0x449, 1)[0]
    assert actual_mode == initial_mode, (actual_mode, initial_mode, got['outer_menu_video_calls'])
    assert got['outer_menu_video_calls'] and got['outer_menu_video_calls'][-1][0] == initial_mode
    assert 'Unsupported guest operation' in got['report'] and 'CLEANUPERR=0000\r\n' in got['report']
    assert got['INT09_restored'] and got['INT24_restored'] and got['input_unchanged']
    assert not got['handles'] and not got['allocations'] and not got['scratch_exists']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'rom', 'vga'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.add_argument('--initial-mode', type=int, choices=(1, 3), default=3)
    args = parser.parse_args()
    check(args.exe.read_bytes(), args.rom.read_bytes(), args.vga.read_bytes(), args.initial_mode, args.deadline_epoch)
    print(f'PASS graphics error restores host mode {args.initial_mode}')


if __name__ == '__main__':
    main()
