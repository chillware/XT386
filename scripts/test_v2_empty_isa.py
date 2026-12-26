"""Cold literal checks for unclaimed guest I/O and its read-only census."""
import argparse
import json
from pathlib import Path

from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_boot_census import install_empty_io_census
from v2_code_map import code_symbols
from v2_harness import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(exist_ok=False)
    exe, rom = args.exe.read_bytes(), args.rom.read_bytes()
    symbols = code_symbols(args.exe.with_name('native.map').read_text(), layout(exe[32:]))
    fixtures = {
        'empty-io': 'fa ba0f03 b80012 ec ee ec ed ef 66ed 66ef bf0090 6d be0090 6f f4',
        'low-port': 'fa ba9900 ec f4',
        'mixed-vga': 'fa baaf03 ed f4',
        'dma-no-high-alias': 'fa ba8700 b012 ee ba8701 b034 ee ec 88c3 ba8700 ec f4',
    }
    rows = {}
    for name, source in fixtures.items():
        code = bytes.fromhex(source)
        boot = code.ljust(510, b'\0') + b'\x55\xaa'
        image = boot.ljust(737280, b'\0')
        cold = owned_removable_firmware(initial(boot, rom, 9))
        finish = []

        def arm(machine, pc, size, mz):
            finish.append(install_empty_io_census(machine, mz, symbols))

        result = run(exe, image, initial_RAM=cold, host_clock=lambda: 0,
                     observer=arm, observer_points=('start',), seconds=20, native_guard=16000000)
        state = result['state']
        rows[name] = dict(state=state, stop=result['stop'], census=finish[0]())
        (args.out / 'result.json').write_text(json.dumps(rows, indent=2) + '\n', encoding='utf-8')
        assert result['native_completed'] and result['INT24_restored'] and result['input_unchanged']
        assert not result['handles'] and not result['allocations'] and not result['scratch_exists']
        if name == 'empty-io':
            assert result['stop'] == 1 and state['EIP'] == 0x7c19
            assert state['registers'][0] == 0xffffffff
            assert state['registers'][6:8] == [0x9002, 0x9002]
            expected = bytearray(cold)
            expected[0x9000:0x9002] = b'\xff\xff'
            assert result['effective_RAM'] == expected
            expected_cycles = [
                (0x30f, 'read', 5, 0x7c07), (0x30f, 'write', 4, 0x7c08),
                (0x310, 'read', 3, 0x7c0a), (0x310, 'write', 3, 0x7c0b),
                (0x311, 'read', 1, 0x7c0c), (0x311, 'write', 1, 0x7c0e),
                (0x312, 'read', 1, 0x7c0c), (0x312, 'write', 1, 0x7c0e),
            ]
            assert rows[name]['census'] == [
                dict(port=port, direction=direction, count=count, first_cs=0, first_ip=ip)
                for port, direction, count, ip in expected_cycles
            ]
        elif name == 'dma-no-high-alias':
            assert result['stop'] == 1 and state['EIP'] == 0x7c15
            assert state['registers'][0] == 0x12 and state['registers'][3] == 0xff
            assert result['effective_RAM'] == cold
            assert rows[name]['census'] == [
                dict(port=0x187, direction='read', count=1, first_cs=0, first_ip=0x7c0d),
                dict(port=0x187, direction='write', count=1, first_cs=0, first_ip=0x7c0c),
            ]
        else:
            assert result['stop'] == 2 and state['EIP'] == 0x7c04
            assert not rows[name]['census'] and result['effective_RAM'] == cold
        print('PASS', name, flush=True)


if __name__ == '__main__':
    main()
