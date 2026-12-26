"""A latched keyboard byte survives non-response 8042 controller writes."""

import argparse
from pathlib import Path
import time

from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def check(exe, rom, command, argument, deadline):
    # IF stays clear while the BIOS-word frontend publishes the make byte.
    prepare = bytes.fromhex('fa30c0e692b9000490e2fde464a20005')
    write = bytes((0xb0, command, 0xe6, 0x64, 0xb0, argument, 0xe6, 0x60))
    finish = bytes.fromhex('e464a20105f4')
    code = prepare + write + finish
    sector = code.ljust(510, b'\0') + b'\x55\xaa'
    cold = owned_removable_firmware(initial(sector, rom, 18))
    files = {r'C:\TOOLS\GLABIOS.ROM': rom} if layout(exe[32:]).get('external_rom') else None
    remaining = deadline - time.time()
    if remaining <= 0:
        raise TimeoutError('8042 fixture reached its absolute wall guard')
    got = run(exe, sector.ljust(1474560, b'\0'), initial_RAM=cold, keyboard_words=(0x1e61,),
              extra_files=files, host_clock=lambda: 0, seconds=min(remaining, 10), native_guard=16_000_000)
    assert got['native_completed'] and got['exit_code'] == 0 and got['stop'] == 1, (
        command, got['stop'], got['state'], got['report'])
    expected_a20 = (argument >> 1) & 1 if command == 0xd1 else 0
    assert got['state']['A20'] == expected_a20
    assert got['state']['EIP'] == 0x7c00 + len(code)
    expected_status = 0x15 if command == 0xd1 else 0x11
    assert got['effective_RAM'][0x500:0x502] == bytes((0x15, expected_status))
    keyboard = got['keyboard_event']
    assert (keyboard['phase'], keyboard['data'], keyboard['word'], keyboard['IRQs']) == (1, 0x1e, 0x1e61, 0)
    assert (got['pending'], got['ISR']) == (0, 0)
    assert got['INT09_restored'] and got['INT24_restored'] and got['input_unchanged']
    assert not got['handles'] and not got['allocations'] and not got['scratch_exists']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.add_argument('case', choices=('a20', 'command-byte'))
    args = parser.parse_args()
    command, argument = (0xd1, 0xdf) if args.case == 'a20' else (0x60, 0x10)
    check(args.exe.read_bytes(), args.rom.read_bytes(), command, argument, args.deadline_epoch)
    print(f'PASS latched 8042 input during {args.case}')


if __name__ == '__main__':
    main()
