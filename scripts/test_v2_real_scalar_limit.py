"""Check the original real-mode vector 13 witness and the adjacent legal word."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_v2_real_segment_memory import observe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'checked', 'rom', 'out'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    builds = [p.read_bytes() for p in (args.checked, args.exe)]
    rom = args.rom.read_bytes()
    rows = []
    for offset in (0xffff, 0xfffe):
        fault = offset == 0xffff
        binary = args.out / f'{offset:04x}.bin'
        subprocess.run([ROOT/'tools/nasm-2.16.03/nasm.exe', '-f', 'bin',
                        f'-DSOURCE_OFFSET={offset}', '-o', binary,
                        ROOT/'tests/programs/real_scalar_limit.asm'], check=True, timeout=10)
        boot = binary.read_bytes()
        assert len(boot) == 512
        cold = owned_removable_firmware(initial(boot, rom, 9))
        expected_ram = bytearray(cold)
        if not fault:
            struct.pack_into('<H', expected_ram, offset, 0x4321)
        struct.pack_into('<HH', expected_ram, 0x68*4, 0xff80, 0xf000)
        struct.pack_into('<HH', expected_ram, 13*4, 0x7c40, 0)
        sp = 0x6ffa if fault else 0x7000
        if fault:
            struct.pack_into('<HHH', expected_ram, sp, 0x7c1c, 0, 0x46)
        regs = [0x2000, 0, 0, offset, sp, sp if fault else 0, 0, 0x7c1c if fault else 0]
        want = literal(regs, flags=0x46, ip=0x7c47 if fault else 0x7c25, retired=12)
        want['segments'][0] = 0x2000 if fault else 0x4321
        want['bases'][0] = want['segments'][0] * 16
        pair = [observe(exe, boot, cold) for exe in builds]
        image = boot + bytes(737280-len(boot))
        if fault:
            original = hashlib.sha256(image).hexdigest()
            assert original == '02f1dee6df7f530dee89b5e58cd49b9d50b02d3cec412a621ad06f497a2ae33a'
            (args.out/'public.img').write_bytes(image)
            native_expected = want
        checks = [p['state'] == want and p['effective_RAM'] == hashlib.sha256(expected_ram).hexdigest()
                  and p['stop'] == 1 and p['exit_code'] == 0 and p['input_unchanged']
                  and p['native_completed'] and p['INT24_restored'] and p['INT09_restored']
                  and not (p['handles'] or p['allocations'] or p['scratch_exists']) for p in pair]
        rows.append(dict(offset=offset, expected=want, checks=checks, endpoints=pair))
    complete = all(all(row['checks']) for row in rows)
    bookends = all(p.read_bytes() == b for p,b in zip((args.checked,args.exe),builds)) and args.rom.read_bytes() == rom
    report = dict(complete=complete, source_bookends=bookends, expected=native_expected,
                  image_SHA256=original, cases=rows)
    (args.out/'result.json').write_text(json.dumps(report, indent=2))
    assert complete and bookends, [(r['offset'], r['checks']) for r in rows]


if __name__ == '__main__':
    main()
