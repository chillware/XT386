"""Check BIOS disk transfers using guest-visible data, flags and physical buffers."""

import argparse
from pathlib import Path
import struct
import subprocess
import time

from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_v2_release_differential import boot_sector
from v2_harness import run
from v2_v86_disk_cases import DATA
from v2_v86_execution_cases import BASE
from v2_v86_interrupt_cases import make


def request(ax=0x201, cx=2, dx=0, es=0, bx=0x5000):
    return (b'\xfa\xb8' + struct.pack('<H', es) + b'\x8e\xc0\xb8' + struct.pack('<H', ax)
            + b'\xb9' + struct.pack('<H', cx) + b'\xba' + struct.pack('<H', dx)
            + b'\xbb' + struct.pack('<H', bx) + b'\xcd\x13\xf4')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('exe', 'rom', 'nasm', 'out'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    args = parser.parse_args()
    args.out.mkdir()
    rom = args.rom.read_bytes()

    def execute(code, stop=1, fixed=False):
        assert time.time() < args.deadline_epoch
        sector = boot_sector(code)
        files = {r'C:\TOOLS\GLABIOS.ROM': rom}
        if fixed:
            files.update({'XT386.CFG': b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n',
                          'FIXED.IMG': (bytes(512) + DATA).ljust(1048576, b'\0')})
        result = run(args.exe.read_bytes(), (sector + DATA).ljust(1474560, b'\0'),
                     initial_RAM=owned_removable_firmware(initial(sector, rom, 18)),
                     extra_files=files, writable_files=('FIXED.IMG',) if fixed else (),
                     host_clock=lambda: 0, seconds=10, native_guard=20_000_000)
        assert result['native_completed'] and result['stop'] == stop, result['stdout']
        assert result['input_unchanged'] and not result['handles'] and result['INT24_restored']
        return result

    def build(source, target):
        subprocess.run([args.nasm, '-f', 'bin', '-o', target, source], check=True, timeout=8)

    regs = BASE.copy()
    regs[:5] = [0x201, 2, 0, 0x800, 0x6000]
    case = make('umb', build, args.out, literal, pg=True, vector=0x13, initial_regs=regs,
                selectors=[0xd000, 0, 0, 0, 0, 0], insn='9c0e680705cd13', after='90',
                entries={0xa014: 0x5007, 0xa340: 0x110007, 0xa3fc: 0xff007},
                handler=['mov dword [ss:esp],0fe00h', 'mov dword [ss:esp+4],0f000h', 'iretd'])
    # The monitor program ends on the fixture's explicit 0F 0B boundary.
    vm = execute(bytes.fromhex(case[1]), 5)
    assert vm['GP_delivery']['primary_vector'] == 6, vm['GP_delivery']
    assert vm['state']['EIP'] == 0x508 and vm['state']['registers'][0] == 1, vm['state']
    assert vm['effective_RAM'][0x110800:0x110a00] == DATA
    assert struct.unpack_from('<I', vm['effective_RAM'], 0xa340)[0] == 0x110067
    print('PASS V86 floppy into a UMB mapped to extended RAM')
    hma = execute(request(es=0xffff, bx=0x10))
    assert hma['effective_RAM'][0x100000:0x100200] == DATA
    assert hma['state']['registers'][0] == 1 and hma['state']['EFLAGS'] == 2
    print('PASS real-mode floppy into the HMA')

    for kwargs, status in ((dict(ax=0x200), 1), (dict(ax=0x213), 1), (dict(cx=19), 4),
                           (dict(cx=0x5001), 4), (dict(dx=0x200), 4), (dict(ax=0x202, cx=18), 4),
                           (dict(bx=0xfe01), 9)):
        got = execute(request(**kwargs))
        assert got['state']['registers'][0] == status << 8
        assert got['state']['EFLAGS'] == 3 and got['effective_RAM'][0x441] == status
        assert got['effective_RAM'][0x5000:0x5200] == bytes(512)
        reads = [row['calls'] for row in got['native_file_calls']
                 if row['name'] == 'CASE.BIN' and row['operation'] == 'read']
        assert reads == [1], reads
    print('PASS floppy BIOS invalid count, CHS, track and buffer status without transfer')

    fmt = execute(request(ax=0x512, cx=1))
    assert fmt['state']['registers'][0] == 0x312
    assert fmt['state']['EFLAGS'] == 3 and fmt['effective_RAM'][0x441] == 3
    print('PASS floppy format reports write protection')

    for offset in (0, 0xf80):
        floppy = execute(request(es=0xb800, bx=offset))
        assert floppy['screen'][offset:offset+512] == DATA
        assert floppy['state']['registers'][0] == 1 and floppy['state']['EFLAGS'] == 2
        # Exercise both directions of the hard disk transport in text VRAM.
        program = request(dx=0x80, es=0xb800, bx=offset)[:-1]
        program += request(ax=0x301, cx=3, dx=0x80, es=0xb800, bx=offset)
        fixed = execute(program, fixed=True)
        assert fixed['screen'][offset:offset+512] == DATA
        assert fixed['extra_files']['FIXED.IMG'][1024:1536] == DATA
        assert fixed['state']['registers'][0] == 1 and fixed['state']['EFLAGS'] == 2
    print('PASS floppy and fixed transfers including a split text VRAM buffer')

    for ah in (5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20):
        fixed = execute(request(ax=ah << 8, dx=0x80), fixed=True)
        status = 0 if ah in (9, 12, 13, 17, 20) else 1
        assert fixed['state']['registers'][0] == status << 8, ah
        assert fixed['state']['EFLAGS'] == 2 | status
        assert fixed['effective_RAM'][0x474] == status
        assert fixed['file_io']['FIXED.IMG']['write'] == 0
    for cx, dx in ((0x1000, 0x80), (0x40, 0x80), (1, 0x480)):
        invalid = execute(request(ax=0xc00, cx=cx, dx=dx), fixed=True)
        assert invalid['state']['registers'][0] == 0x400
        assert invalid['state']['EFLAGS'] == 3 and invalid['effective_RAM'][0x474] == 4
    print('PASS fixed disk seeks, reset, recalibration, diagnostics and unsupported commands')


if __name__ == '__main__':
    main()
