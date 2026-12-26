"""Keep IRQ1 usable after the guest reinitializes its master PIC."""

import argparse
from pathlib import Path
import time

from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def check(exe, rom, drain, deadline):
    # Install a private vector 51h, latch the first scan with IF clear, then
    # reinitialize the master PIC and mask everything except IRQ1.
    setup = bytes.fromhex('fafcbf0005c7064401807dc70646010000b9000490e2fd'
                          'b013e620b050e621b001e621b0fde621')
    poll = bytes.fromhex('e460a2ff04') if drain else b''
    finish = bytes.fromhex('fbb9000490e2fdfaf4')
    code = setup + poll + finish
    handler = bytes.fromhex('50e460aab020e62058cf')
    sector = bytearray(code.ljust(510, b'\0') + b'\x55\xaa')
    sector[0x180:0x180 + len(handler)] = handler
    sector = bytes(sector)
    cold = owned_removable_firmware(initial(sector, rom, 18))
    files = {r'C:\TOOLS\GLABIOS.ROM': rom} if layout(exe[32:]).get('external_rom') else None
    remaining = deadline - time.time()
    if remaining <= 0:
        raise TimeoutError('PIC fixture reached its absolute wall guard')
    got = run(exe, sector.ljust(1474560, b'\0'), initial_RAM=cold, keyboard_words=(0x1e61, 0x3062),
              extra_files=files, host_clock=lambda: 0, seconds=min(remaining, 10), native_guard=16_000_000)
    assert got['native_completed'] and got['exit_code'] == 0 and got['stop'] == 1, got['report']
    expected = b'\x1e\x9e\x30\xb0' if drain else bytes(4)
    actual = got['effective_RAM'][0x4ff:0x503]
    assert actual == expected, (actual.hex(), expected.hex(), got['keyboard_event'], got['PIC8259'])
    assert got['state']['EIP'] == 0x7c00 + len(code)
    assert got['state']['registers'][7] == (0x503 if drain else 0x500)
    assert got['keyboard_event']['IRQs'] == (3 if drain else 0)
    assert got['PIC8259']['vector0'] == 0x50 and got['PIC8259']['mask0'] == 0xfd
    assert got['PIC8259']['key_hold0'] == (0 if drain else 1)
    assert got['outer_keyboard_remaining'] == ([] if drain else [0x3062])
    assert got['ISR'] == 0 and got['INT09_restored'] and got['INT24_restored'] and got['input_unchanged']
    assert not got['handles'] and not got['allocations'] and not got['scratch_exists']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.add_argument('--keep-latched', action='store_true')
    args = parser.parse_args()
    check(args.exe.read_bytes(), args.rom.read_bytes(), not args.keep_latched, args.deadline_epoch)
    print('PASS PIC reinitialization with the first scan ' + ('still latched' if args.keep_latched else 'drained'))


if __name__ == '__main__':
    main()
