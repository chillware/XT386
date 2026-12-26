"""Verify restartable source faults for four memory-to-segment forms at CPL3."""
import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path
from time import monotonic

from common import ROOT
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    deadline = monotonic() + 300
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('checked', 'exe', 'rom', 'out'):
        parser.add_argument('--' + arg, type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    asm = ROOT / 'tests/programs/segment_source_gp.asm'
    nasm = ROOT / 'tools/nasm-2.16.03/nasm.exe'
    rom = args.rom.read_bytes()
    builds = [p.read_bytes() for p in (args.checked, args.exe)]
    report = dict(complete=False, cases=[], executables=[hashlib.sha256(b).hexdigest() for b in builds])
    receipt = args.out / 'result.json'
    for form, name in enumerate(('MOV-ES', 'MOV-DS', 'LES-BX', 'LDS-BX')):
        for use_es in (0, 1):
            image = args.out / f'{name}-{use_es}.bin'
            subprocess.run([nasm, '-f', 'bin', f'-DFORM={form}', f'-DUSE_ES={use_es}',
                            '-o', image, asm], check=True, timeout=10)
            boot = image.read_bytes()
            assert len(boot) == 512 and boot[-2:] == b'\x55\xaa' and boot.count(b'S41T') == 1
            target, _, end = struct.unpack_from('<3H', boot, boot.index(b'S41T') + 4)
            floppy = boot + bytes(737280 - len(boot))
            cold = owned_removable_firmware(initial(boot, rom, 9))
            pair = []
            row = dict(case=image.stem, passed=False, endpoints=pair)
            report['cases'].append(row)
            for exe in builds:
                assert monotonic() < deadline
                g = run(exe, floppy, initial_RAM=cold, host_clock=lambda *_: 0,
                        seconds=20, native_guard=4000000)
                s = g['state']
                frame = struct.unpack_from('<6I', g['effective_RAM'], 0x8fe8)
                endpoint = {k: g[k] for k in ('state', 'system', 'protected_diagnostic', 'stop',
                            'exit_code', 'pending', 'ISR', 'shadow', 'native_completed', 'input_unchanged',
                            'INT09_restored', 'INT24_restored', 'scratch_exists', 'handles', 'allocations')}
                endpoint.update({k: hashlib.sha256(g[k]).hexdigest() for k in ('effective_RAM', 'scratch', 'screen')})
                pair.append(dict(frame=frame, machine=endpoint))
                receipt.write_text(json.dumps(report, indent=2) + '\n')
                assert g['native_completed'] and g['stop'] == 1 and g['exit_code'] == 0
                assert s['CPL'] == 0 and s['EIP'] == end and s['EFLAGS'] == 0x47
                # A fault-class exception saves RF in the interrupted EFLAGS.
                assert frame == (0, target, 0x2b, 0x10047, 0, 0x33), frame
                assert g['protected_diagnostic']['vector'] == 13 and g['protected_diagnostic']['error'] == 0
                assert s['segments'] == [0x13 if use_es else 0, 8, 0x20, 0x33 if use_es else 0x13, 0, 0]
                offset = 0xfff if form < 2 else 0xffd
                assert s['registers'] == [0x33, 0, 0x13, 0xcafe8765, 0x8fe8, 0, 0x159d, offset]
                assert g['pending'] == g['ISR'] == g['shadow'] == 0
                assert g['input_unchanged'] and g['INT24_restored'] and g['INT09_restored']
                assert not g['handles'] and not g['allocations'] and not g['scratch_exists']
            assert pair[0] == pair[1]
            row['passed'] = True
    report['complete'] = True
    receipt.write_text(json.dumps(report, indent=2) + '\n')
    print('PASS eight CPL3 source-limit pairs with exact vector 13 frames')


if __name__ == '__main__':
    main()
