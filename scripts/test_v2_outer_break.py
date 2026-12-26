"""Deliver outer DOS/BIOS break interrupts and check resource cleanup."""

import argparse
from pathlib import Path
import time

from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from test_v2_raw_keyboard import PORT_READER, IRQ_READER, BIOS_READER, packets
from v2_harness import run


def during_guest(exe, rom, vector, deadline, bios):
    # Normal XT make/break events. The first chord triggers the installed
    # host vector. Following letters test BIOS pairing after the ring flush.
    key = 0x46 if vector == 0x1b else 0x2e
    scans = ((0x1d, 0), (key, 4), (key | 0x80, 4), (0x9d, 4),
             (0x1e, 0), (0x9e, 0), (0x30, 0), (0xb0, 0))
    sequence = packets(scans)
    words = {6: 0x1e61, 8: 0x3062}
    if vector == 0x23:
        sequence = tuple((poll + (poll >= 4), scan, mods) for poll, scan, mods in sequence)
        words = {3: 0x2e03, 7: 0x1e61, 9: 0x3062}
    code = BIOS_READER if bios else PORT_READER.ljust(0x180, b'\0') + IRQ_READER
    sector = code.ljust(510, b'\0') + b'\x55\xaa'
    cold = owned_removable_firmware(initial(sector, rom, 9))
    files = {r'C:\TOOLS\GLABIOS.ROM': rom} if layout(exe[32:]).get('external_rom') else {}
    assert time.time() < deadline
    got = run(exe, sector.ljust(737280, b'\0'), initial_RAM=cold, host_clock=lambda: 0,
              outer_irq9_packets=sequence, outer_irq9_bios_words=words, extra_files=files,
              outer_break_signal=(vector, 3 if vector == 0x1b else 4),
              seconds=min(15, deadline - time.time()), native_guard=64000000)
    assert got['outer_break_delivered'] == vector and got['outer_break_vectors_restored']
    assert got['native_completed'] and got['stop'] == 1 and got['exit_code'] == 0, got['stop']
    assert not got['outer_IRQ09_remaining'] and got['outer_IRQ09_active'] is None
    assert got['INT09_restored'] and got['INT24_restored'] and got['input_unchanged']
    ram = got['effective_RAM']
    if bios:
        expected = '611e6230' if vector == 0x1b else '032e611e'
        assert ram[0x500:0x504].hex() == expected, ram[0x500:0x504].hex()
    else:
        assert ram[0x501:0x501 + ram[0x500]] == bytes(k for k, _ in scans), ram[0x500:0x510].hex()
    assert got['keyboard_event']['IRQs'] == len(scans), got['keyboard_event']
    head, tail = got['outer_break_ring']
    assert head == tail


def during_menu(exe, rom, vector, deadline):
    sector = PORT_READER.ljust(0x180, b'\0') + IRQ_READER
    sector = sector.ljust(510, b'\0') + b'\x55\xaa'
    cold = owned_removable_firmware(initial(sector, rom, 9))
    files = {r'C:\TOOLS\GLABIOS.ROM': rom} if layout(exe[32:]).get('external_rom') else {}
    sequence = packets(((0x1d, 0), (0x38, 4), (1, 12), (0x81, 12), (0xb8, 12), (0x9d, 4)))
    def escape(machine, _layout):
        return (0x011b,) if b'1 Insert floppy' in bytes(machine.mem_read(0xb8000, 4000))[::2] else ()
    assert time.time() < deadline
    got = run(exe, sector.ljust(737280, b'\0'), initial_RAM=cold, host_clock=lambda: 0,
              outer_irq9_packets=sequence, outer_irq9_bios_words={}, extra_files=files,
              outer_break_signal=(vector, 'menu'), keyboard_policy=escape,
              seconds=min(15, deadline - time.time()), native_guard=64000000)
    assert got['outer_break_delivered'] == vector and got['outer_break_vectors_restored']
    assert got['native_completed'] and got['stop'] == 1 and got['exit_code'] == 0
    assert got['effective_RAM'][0x500:0x505].hex() == '041d38b89d'


def check(exe, rom, vector, deadline):
    # The outer break is delivered through the installed native IVT before
    # the synthetic guest can reach its finishing marker.
    code = bytes.fromhex('fab9002090e2fdb8efbef4')
    sector = code.ljust(510, b'\0') + b'\x55\xaa'
    cold = owned_removable_firmware(initial(sector, rom, 18))
    files = {'XT386.CFG': b'RAM_MB=8\r\nCOM1=MOUSE\r\nMOUSE_HOST=INT33\r\n'}
    if layout(exe[32:]).get('external_rom'):
        files[r'C:\TOOLS\GLABIOS.ROM'] = rom
    remaining = deadline - time.time()
    if remaining <= 0:
        raise TimeoutError('Break fixture reached its absolute wall guard')
    got = run(exe, sector.ljust(1474560, b'\0'), initial_RAM=cold, host_pit_clock=lambda *_: 100 * 65_536,
              host_mouse_events=(), extra_files=files, outer_break_signal=(vector, 0),
              seconds=min(remaining, 10), native_guard=16_000_000)
    assert got['outer_break_delivered'] == vector and got['outer_break_vectors_restored'], got['report']
    assert got['native_completed'] and got['stop'] == 23 and got['exit_code'] == 1, got['report']
    assert 'CLEANUPERR=0000\r\n' in got['report'] and 'Interrupted by host break' in got['report']
    assert got['state']['registers'][0] != 0xbeef
    assert got['INT09_restored'] and got['INT24_restored'] and got['outer_DTA_restored']
    assert not got['handles'] and not got['allocations'] and not got['scratch_exists']
    assert got['input_unchanged'] and all(got['readonly_files_unchanged'].values())
    mouse = got['outer_mouse']
    assert mouse['state_saved'] and mouse['state_restored'] and not mouse['callback_registered'], mouse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.add_argument('vector', choices=('1b', '23'))
    args = parser.parse_args()
    for bios in (False, True):
        during_guest(args.exe.read_bytes(), args.rom.read_bytes(), int(args.vector, 16), args.deadline_epoch, bios)
    during_menu(args.exe.read_bytes(), args.rom.read_bytes(), int(args.vector, 16), args.deadline_epoch)
    check(args.exe.read_bytes(), args.rom.read_bytes(), int(args.vector, 16), args.deadline_epoch)
    print(f'PASS host INT {args.vector.upper()}h guest scans, BIOS words, menu and startup cleanup')


if __name__ == '__main__':
    main()
