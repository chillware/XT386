"""Resume a guest with an active PIT after a long host-menu pause."""

import argparse
from pathlib import Path
import time

from build_v2 import layout
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def check(exe, rom, elapsed_ticks, start_tick, deadline):
    # Activate PIT0, let the menu hotkey poll run, and finish at a fixed marker.
    code = bytes.fromhex('fab036e64330c0e640e640b9000490e2fdb8efbef4')
    sector = code.ljust(510, b'\0') + b'\x55\xaa'
    cold = owned_removable_firmware(initial(sector, rom, 18))
    entered = False
    resumed = False
    sampled_after_resume = False

    def irq_at_boundary(machine, metadata):
        nonlocal entered
        count = 0x10100 + metadata['data_file_offset'] + metadata['arch'] + 136
        if not entered and int.from_bytes(machine.mem_read(count, 4), 'little') >= 256:
            entered = True
            return (1, 12)

    def resume_at_menu(machine, _metadata):
        nonlocal resumed
        text = bytes(machine.mem_read(0xb8000, 4000))[::2]
        if not resumed and b'1 Insert floppy' in text:
            resumed = True
            return (0x011b,)
        return ()

    def clock(_machine, _metadata):
        nonlocal sampled_after_resume
        if resumed:
            sampled_after_resume = True
        return ((start_tick + (elapsed_ticks if resumed else 0)) % 0x1800b0) * 65_536

    remaining = deadline - time.time()
    if remaining <= 0:
        raise TimeoutError('Menu pause fixture reached its absolute wall guard')
    files = {r'C:\TOOLS\GLABIOS.ROM': rom} if layout(exe[32:]).get('external_rom') else None
    got = run(exe, sector.ljust(1474560, b'\0'), initial_RAM=cold, host_pit_clock=clock,
              extra_files=files, outer_irq9_policy=irq_at_boundary, keyboard_policy=resume_at_menu,
              seconds=min(remaining, 15), native_guard=16_000_000)
    assert entered and resumed and sampled_after_resume and len(got['outer_IRQ09_events']) == 1, got['report']
    assert got['native_completed'] and got['stop'] == 1 and got['exit_code'] == 0, (
        got['stop'], got['native_error'], got['state'], got['report'])
    expected = literal([0xbeef, 0, 0, 0, 0x7c00, 0, 0, 0], flags=0x46,
                       ip=0x7c00 + len(code), retired=2057)
    assert got['state'] == expected, (got['state'], expected)
    assert (got['pending'], got['ISR'], got['shadow']) == (0, 0, 0)
    assert got['INT09_restored'] and got['INT24_restored'] and got['outer_DTA_restored']
    assert not got['handles'] and not got['allocations'] and not got['scratch_exists']
    assert got['input_unchanged']
    return got['frame_allocation']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.add_argument('--ticks', type=int, default=65_537)
    parser.add_argument('--start-tick', type=int, default=100)
    args = parser.parse_args()
    slots = check(args.exe.read_bytes(), args.rom.read_bytes(), args.ticks, args.start_tick, args.deadline_epoch)
    print(f'PASS menu pause of {args.ticks} host ticks from {args.start_tick}, allocation {slots}')


if __name__ == '__main__':
    main()
