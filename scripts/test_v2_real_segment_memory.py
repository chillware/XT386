"""Compare real-mode MOV ES/DS, LES and LDS to checked execution and guest literals."""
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


def cases(width):
    last = 0x1000 - width
    # Offset, segment override, short hidden limit, warm source, expected #GP.
    return {
        'resident': (0x120, 0, False, False, False),
        'warm': (0x120, 0, False, True, False),
        'page-end': (last, 1, False, False, False),
        'page-cross': (last + 1, 0, False, False, False),
        'ss-override': (0x230, 2, False, False, False),
        'cs-override': (0x6120, 3, False, False, False),
        'ds-over-bp': (0x230, 4, False, False, False),
        'fs-override': (0x230, 5, False, False, False),
        'gs-override': (0x230, 6, False, False, False),
        'limit-end': (last, 0, True, False, False),
        'limit-cross': (last + 1, 0, True, False, True),
        'es-limit-cross': (last + 1, 1, True, False, True),
    }


def expected(boot, cold, form, offset, prefix, limited, warm, fault):
    tag = boot.index(b'SL41')
    target, success_end, fault_end = struct.unpack_from('<3H', boot, tag + 4)
    source = (0x2000, 0x3000, 0x1000, 0, 0x2000, 0x4700, 0x5200)[prefix]
    fs, gs = (0x6400, source) if prefix == 6 else (source, 0)
    segments = [0x3000, 0, 0x1000, 0x2000, fs, gs]
    dest = 0 if form in (0, 2) else 3
    pointer = form >= 2
    ram = bytearray(cold)
    # The standalone firmware installs its INT 68h default on IVT page zero.
    struct.pack_into('<HH', ram, 0x68 * 4, 0xff80, 0xf000)
    struct.pack_into('<HH', ram, 13 * 4, success_end, 0)
    struct.pack_into('<H', ram, 0x1fffe, 0x159d)
    address = (source << 4) + offset
    if pointer:
        struct.pack_into('<HH', ram, address, 0x8765, 0x4000)
    else:
        struct.pack_into('<H', ram, address, 0x4000)
    if fault:
        struct.pack_into('<HHH', ram, 0x1fffa, target, 0, 0x47)
    else:
        segments[dest] = 0x4000
    bx = 0xcafe0000 + (0x8765 if pointer and not fault else offset)
    sp = 0xfffa if fault else 0
    bp = offset if prefix == 4 and not fault else sp
    regs = [0xabcd1357, 0, 0, bx, sp, bp, 0x159d, target if fault else 0]
    # In the fault case the faulting load does not retire. The handler
    # executes MOV BP,SP and MOV DI,[SS:BP] before its own HLT.
    count = 23 + int(pointer) + int(warm) + 13 * int(limited) + int(fault)
    count += int(prefix == 4) + 3 * int(prefix == 6)
    state = literal(regs, flags=0x47, ip=fault_end if fault else success_end, retired=count)
    state['segments'] = segments
    state['bases'] = [s << 4 for s in segments]
    if limited:
        gdt = 0x7c00 + tag - 32
        assert struct.unpack_from('<HI', boot, tag - 38) == (31, gdt)
        state['tables'][0] = [31, gdt]
        for descriptor in (1, 2, 3):
            ram[gdt + 8 * descriptor + 5] |= 1
        for reg in (0, 3):
            state['limits'][reg] = 0xfff
            state['attributes'][reg] = 0x41
        state['access'][0] = 0xf3
    return state, hashlib.sha256(ram).hexdigest()


def observe(exe, boot, cold):
    guest = run(exe, boot + bytes(737280 - len(boot)), initial_RAM=cold,
                host_clock=lambda *_: 0, seconds=20, native_guard=4000000)
    values = {k: guest[k] for k in ('state', 'system', 'protected_diagnostic', 'stop', 'exit_code',
              'pending', 'ISR', 'shadow', 'native_completed', 'input_unchanged', 'handles',
              'allocations', 'scratch_exists', 'INT24_restored', 'INT09_restored')}
    values.update({k: hashlib.sha256(guest[k]).hexdigest() for k in ('effective_RAM', 'screen', 'scratch')})
    return values


def main():
    deadline = monotonic() + 480
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('checked', 'exe', 'rom', 'out'):
        parser.add_argument('--' + arg, type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    asm = ROOT / 'tests/programs/real_segment_memory.asm'
    nasm = ROOT / 'tools/nasm-2.16.03/nasm.exe'
    builds = [p.read_bytes() for p in (args.checked, args.exe)]
    rom = args.rom.read_bytes()
    report = dict(complete=False, cases=[], executables=[hashlib.sha256(b).hexdigest() for b in builds])
    receipt = args.out / 'result.json'
    receipt.write_text(json.dumps(report, indent=2) + '\n')
    for form, opcode in enumerate(('MOV-ES', 'MOV-DS', 'LES-BX', 'LDS-BX')):
        for name, params in cases(2 if form < 2 else 4).items():
            offset, prefix, limited, warm, fault = params
            label = f'{opcode}-{name}'
            image = args.out / (label + '.bin')
            subprocess.run([nasm, '-f', 'bin', f'-DFORM={form}', f'-DOFFSET={offset}',
                            f'-DPREFIX={prefix}', f'-DLIMITED={int(limited)}', f'-DWARM={int(warm)}',
                            '-o', image, asm], check=True, timeout=10)
            boot = image.read_bytes()
            assert len(boot) == 512 and boot[-2:] == b'\x55\xaa' and boot.count(b'SL41') == 1
            cold = owned_removable_firmware(initial(boot, rom, 9))
            want, ram = expected(boot, cold, form, *params)
            pair = []
            for exe in builds:
                assert monotonic() < deadline
                pair.append(observe(exe, boot, cold))
            checks = {
                'checked parity': pair[0] == pair[1],
                'full CPU': all(p['state'] == want for p in pair),
                'full RAM': all(p['effective_RAM'] == ram for p in pair),
                'guest halt': all(p['native_completed'] and p['stop'] == 1 and p['exit_code'] == 0 for p in pair),
                'interrupts': all(p['pending'] == p['ISR'] == p['shadow'] == 0 for p in pair),
                'cleanup': all(p['input_unchanged'] and p['INT24_restored'] and p['INT09_restored']
                               and not (p['handles'] or p['allocations'] or p['scratch_exists']) for p in pair),
            }
            report['cases'].append(dict(case=label, expects_GP=fault, expected=want, RAM_SHA256=ram,
                                        endpoints=pair, checks=checks, passed=all(checks.values())))
            receipt.write_text(json.dumps(report, indent=2) + '\n')
    failures = [r['case'] for r in report['cases'] if not r['passed']]
    report.update(complete=True, failures=failures)
    receipt.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(report["cases"]) - len(failures)} of {len(report["cases"])} pairs passed')
    if failures:
        raise SystemExit('Failed: ' + ', '.join(failures))


if __name__ == '__main__':
    main()
