"""Cold MZ checks of the V86 resident scalar-refill path."""
import argparse
import hashlib
import json
import subprocess
import time
from pathlib import Path

from unicorn import UC_HOOK_CODE

from build_v2 import layout
from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_code_map import code_symbols
from v2_harness import run
from v2_v86_execution_cases import resident_cases


def main():
    started = time.monotonic()
    parser = argparse.ArgumentParser()
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    exe, rom = args.exe.read_bytes(), args.rom.read_bytes()
    map_path = args.exe.with_name('native.map')
    compiler = ROOT / 'tools/nasm-2.16.03/nasm.exe'
    inputs = (args.exe, args.rom, map_path, compiler, Path(__file__),
              *[ROOT / 'scripts' / name for name in (
                  'v2_v86_execution_cases.py', 'v2_harness.py', 'test_v2_core.py',
                  'test_bios_post.py', 'test_v2_floppy_media.py', 'v2_code_map.py',
                  'build_v2.py')])
    digest = lambda data: hashlib.sha256(data).hexdigest()
    pins = {str(path): digest(path.read_bytes()) for path in inputs}
    symbols = code_symbols(map_path.read_text(), layout(exe[32:]))
    hit_pc = 0x10100 + symbols['v2_tight_user_fill_resident.published']['PC']
    args.out.mkdir(exist_ok=False)
    report = dict(complete=False, source_pins=pins, cases=[], builds=[])

    def save():
        (args.out / 'result.json').write_text(json.dumps(report, indent=2) + '\n')

    def build(source, target):
        compiled = subprocess.run([str(compiler), '-f', 'bin', '-o', str(target),
                                   str(source)], capture_output=True, timeout=10)
        report['builds'].append(dict(file=source.name, wait=compiled.returncode))
        save()
        assert compiled.returncode == 0, compiled.stderr.decode()

    for name, code, expected, changes, _, _ in resident_cases(literal, build, args.out):
        sector = bytes.fromhex(code + '55aa')
        cold = owned_removable_firmware(initial(sector, rom, 9))
        expected_ram = bytearray(cold)
        for address, value in changes.items():
            expected_ram[address:address + len(value)] = value
        hits = []

        def observe(machine, *_):
            machine.hook_add(UC_HOOK_CODE, lambda *_: hits.append(hit_pc),
                             begin=hit_pc, end=hit_pc)

        remaining = 115 - (time.monotonic() - started)
        assert remaining > 0
        actual = run(exe, sector + bytes(737280 - len(sector)), initial_RAM=cold,
                     host_clock=lambda: 0, seconds=min(10, remaining),
                     native_guard=32000000, observer=observe, observer_points=('start',))
        expected_hits = int(name in ('VM-run-resident-read', 'VM-run-resident-write',
                                     'VM-run-resident-code-alias'))
        row = dict(name=name, state=actual['state'], expected=expected,
                   refills=len(hits), expected_refills=expected_hits,
                   CPU_equal=actual['state'] == expected,
                   RAM_equal=actual['effective_RAM'] == expected_ram, stop=actual['stop'],
                   exit=actual['exit_code'], fault=actual['GP_delivery'])
        report['cases'].append(row)
        save()
        assert row['CPU_equal'] and row['RAM_equal'], row
        assert (actual['stop'], actual['exit_code'], actual['native_completed']) == (5, 2, True), row
        assert actual['GP_delivery']['primary_vector'] == 6
        assert len(hits) == expected_hits, row
        assert not any(actual[key] for key in
                       ('pending', 'ISR', 'shadow', 'handles', 'allocations', 'scratch_exists'))
        assert actual['INT24_restored'] and actual['input_unchanged']
        print('PASS', name, 'refills', len(hits), flush=True)

    report['source_bookends'] = all(digest(Path(path).read_bytes()) == value
                                    for path, value in pins.items())
    assert report['source_bookends']
    report['complete'] = True
    report['seconds'] = time.monotonic() - started
    save()


if __name__ == '__main__':
    main()
