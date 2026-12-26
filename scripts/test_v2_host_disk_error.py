"""Report actual outer DOS disk errors from an executing guest."""

import argparse
from pathlib import Path
import time

from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def check(exe, rom, error_code, deadline):
    code = bytes.fromhex('fab80102b90200bb0090cd13f4')
    sector = code.ljust(510, b'\0') + b'\x55\xaa'
    cold = owned_removable_firmware(initial(sector, rom, 9))
    cold[0x475] = 1
    cold[0x9000:0x9200] = b'\xa7' * 512
    disk = sector + b'\x5c' * 512 + bytes(1_048_576 - 1024)
    files = {'XT386.CFG': b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n', 'FIXED.IMG': disk}
    if layout(exe[32:]).get('external_rom'):
        files[r'C:\TOOLS\GLABIOS.ROM'] = rom
    failure = dict(name='FIXED.IMG', operation='read', call=2, error=error_code, partial=None)
    remaining = deadline - time.time()
    if remaining <= 0:
        raise TimeoutError('Disk error fixture reached its absolute wall guard')
    got = run(exe, bytes(737280), command_tail=b'', initial_RAM=cold, host_clock=lambda: 0,
              extra_files=files, writable_files=('FIXED.IMG',), file_fail=failure,
              seconds=min(remaining, 15), native_guard=16_000_000)
    assert got['file_failures'] == [failure], got['report']
    assert got['native_completed'] and got['stop'] == 3 and got['native_error'] == error_code, got['report']
    assert got['exit_code'] == 1 and f'DOSERR={error_code:04X}\r\n' in got['report'], got['report']
    assert f'Host DOS error {error_code:04X}h.' in got['report'], got['report']
    assert got['extra_files']['FIXED.IMG'] == disk and got['effective_RAM'][0x9000:0x9200] == b'\xa7' * 512
    assert got['INT09_restored'] and got['INT24_restored'] and got['input_unchanged']
    assert not got['handles'] and not got['allocations'] and not got['scratch_exists']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.add_argument('--error', type=int, choices=(5, 21), default=5)
    args = parser.parse_args()
    check(args.exe.read_bytes(), args.rom.read_bytes(), args.error, args.deadline_epoch)
    print(f'PASS host disk read reports DOS error {args.error:04X}h')


if __name__ == '__main__':
    main()
