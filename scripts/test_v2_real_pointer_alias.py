"""Exercise 16-bit far pointer loads from the last four bytes of SS."""
import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path
from time import monotonic

from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    deadline = monotonic() + 120
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('checked', 'exe', 'rom', 'out'):
        parser.add_argument('--' + arg, required=True, type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    asm = ROOT / 'tests/programs/real_pointer_alias.asm'
    nasm = ROOT / 'tools/nasm-2.16.03/nasm.exe'
    rom = args.rom.read_bytes()
    builds = [path.read_bytes() for path in (args.checked, args.exe)]
    report = dict(complete=False, cases=[], executables=[hashlib.sha256(b).hexdigest() for b in builds])

    def save():
        (args.out / 'result.json').write_text(json.dumps(report, indent=2) + '\n')

    save()
    for load_sp, name in enumerate(('LDS-BP', 'LES-SP')):
        image = args.out / (name + '.bin')
        subprocess.run([nasm, '-f', 'bin', f'-DLOAD_SP={load_sp}', '-o', image, asm],
                       check=True, timeout=10)
        boot = image.read_bytes()
        assert len(boot) == 512 and boot[-2:] == b'\x55\xaa' and boot.count(b'BP41') == 1
        end, = struct.unpack_from('<H', boot, boot.index(b'BP41') + 4)
        floppy = boot + bytes(737280 - len(boot))
        cold = owned_removable_firmware(initial(boot, rom, 9))
        ram = bytearray(cold)
        # Both guest writes cover the earlier push at SS:FFFE.
        struct.pack_into('<HH', ram, 0x1fffc, 0x4321, 0x4000)
        struct.pack_into('<HH', ram, 0x2fffc, 0x9876, 0x7654)
        sp, bp = (0x24684321, 0x1357fffc) if load_sp else (0x24680000, 0x13574321)
        want = literal([0x3000, 0, 0, 0, sp, bp, 0x159d, 0], flags=3, ip=end, retired=19)
        want['segments'] = [0x4000 if load_sp else 0x3000, 0, 0x1000,
                            0x2000 if load_sp else 0x4000, 0x1000, 0]
        want['bases'] = [selector << 4 for selector in want['segments']]
        row = dict(case=name, expected=want, RAM_SHA256=hashlib.sha256(ram).hexdigest(),
                   endpoints=[], passed=False)
        report['cases'].append(row)
        for exe in builds:
            assert monotonic() < deadline
            g = run(exe, floppy, initial_RAM=cold, host_clock=lambda *_: 0,
                    seconds=20, native_guard=4000000)
            endpoint = {k: g[k] for k in ('state', 'system', 'protected_diagnostic', 'stop',
                        'exit_code', 'pending', 'ISR', 'shadow', 'native_completed', 'input_unchanged',
                        'handles', 'allocations', 'scratch_exists', 'INT24_restored', 'INT09_restored')}
            endpoint.update({k: hashlib.sha256(g[k]).hexdigest() for k in
                             ('effective_RAM', 'screen', 'scratch')})
            row['endpoints'].append(endpoint)
            save()
            assert g['state'] == want and g['effective_RAM'] == ram, name
            assert g['stop'] == 1 and g['exit_code'] == 0 and g['native_completed']
            assert g['input_unchanged'] and g['INT24_restored'] and g['INT09_restored']
            assert not g['handles'] and not g['allocations'] and not g['scratch_exists']
            assert g['pending'] == g['ISR'] == g['shadow'] == 0
        assert row['endpoints'][0] == row['endpoints'][1], name
        row['passed'] = True
        save()
    report['complete'] = True
    save()
    print('PASS two checked far-pointer pairs with wrapped stack and full RAM')


if __name__ == '__main__':
    main()
