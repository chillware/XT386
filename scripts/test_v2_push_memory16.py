"""Compare real-mode PUSH word from memory with independent full CPU and RAM literals."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from time import monotonic

from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_v2_real_segment_memory import observe


def shapes(source_segment):
    # Source offset, initial SP, stack segment, read source before PUSH.
    return {
        'resident': (0x130, 0x220, 0x1000, False),
        'warm': (0x130, 0x220, 0x1000, True),
        'source-page-end': (0xffe, 0x220, 0x1000, False),
        'source-cross-page': (0xfff, 0x220, 0x1000, True),
        'source-limit-end': (0xfffe, 0x220, 0x1000, True),
        'stack-wrap': (0x130, 0, 0x1000, False),
        'stack-wrap-warm': (0x130, 0, 0x1000, True),
        'stack-cross-page': (0x130, 0x1001, 0x1000, True),
        'overlap-low': (0x1fd, 0x200, source_segment, False),
        'overlap-high': (0x1ff, 0x200, source_segment, True),
    }


def expected(boot, cold, address, shape):
    offset, initial_sp, ss, warm = shape
    source_segment = (0x2000, 0x3000, ss)[address]
    dest = (initial_sp - 2) & 0xffff
    memory = bytearray(cold)
    stack = ss << 4
    source = (source_segment << 4) + offset
    struct.pack_into('<H', memory, stack + dest, 0x5aa5)
    struct.pack_into('<H', memory, stack + ((dest - 2) & 0xffff), 0x8142)
    struct.pack_into('<H', memory, stack + ((dest + 2) & 0xffff), 0x3cc3)
    struct.pack_into('<H', memory, source, 0xb16e)
    struct.pack_into('<H', memory, stack + dest, 0xb16e)
    _, end = struct.unpack_from('<HH', boot, boot.index(b'PUSH') + 4)
    registers = [0x98761234, 0, 0, 0xcafe0000 + offset, 0x9abc0000 + dest,
                 0xdead0000 + offset, 0, 0x5aa5]
    cpu = literal(registers, flags=3, ip=end, retired=21 + int(warm))
    cpu['segments'] = [0x3000, 0, ss, 0x2000, source_segment, 0]
    cpu['bases'] = [s << 4 for s in cpu['segments']]
    return cpu, sha256(memory).hexdigest()


def main():
    deadline = monotonic() + 360
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('checked', 'exe', 'rom', 'out'):
        parser.add_argument('--' + arg, type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    asm = ROOT / 'tests/programs/push_memory16.asm'
    assembler = ROOT / 'tools/nasm-2.16.03/nasm.exe'
    inputs = [args.checked, args.exe, args.rom, asm, assembler, Path(__file__)]
    pins = {str(p):sha256(p.read_bytes()).hexdigest() for p in inputs}
    builds = [p.read_bytes() for p in (args.checked, args.exe)]
    rom = args.rom.read_bytes()
    result = dict(complete=False, inputs=pins, cases=[])
    receipt = args.out / 'result.json'
    for address, prefix in enumerate(('ds-bx', 'es-bx', 'ss-bp')):
        for name, shape in shapes((0x2000, 0x3000, 0x1000)[address]).items():
            offset, sp, ss, warm = shape
            label = f'{prefix}-{name}'
            binary = args.out / (label + '.bin')
            wrap_options = ['-DWARM_WRAP=1'] if name == 'stack-wrap-warm' else []
            subprocess.run([assembler, '-f', 'bin', f'-DADDRESS={address}', f'-DSOURCE={offset}',
                            f'-DINITIAL_SP={sp}', f'-DSTACK_SEG={ss}', f'-DWARM={int(warm)}',
                            *wrap_options, '-o', binary, asm], check=True, timeout=10)
            boot = binary.read_bytes()
            assert len(boot) == 512 and boot[-2:] == b'\x55\xaa' and boot.count(b'PUSH') == 1
            cold = owned_removable_firmware(initial(boot, rom, 9))
            # Declare the standalone firmware's INT 68h default in the initial
            # image too. This guest never touches the interrupt vector page.
            struct.pack_into('<HH', cold, 0x68 * 4, 0xff80, 0xf000)
            cpu, memory = expected(boot, cold, address, shape)
            pair = []
            for exe in builds:
                assert monotonic() < deadline
                pair.append(observe(exe, boot, cold))
            checks = {
                'checked_parity': pair[0] == pair[1],
                'full_cpu': all(r['state'] == cpu for r in pair),
                'full_ram': all(r['effective_RAM'] == memory for r in pair),
                'halt': all(r['stop'] == 1 and r['exit_code'] == 0 and r['native_completed'] for r in pair),
                'interrupts': all(r['pending'] == r['ISR'] == r['shadow'] == 0 for r in pair),
                'cleanup': all(r['input_unchanged'] and r['INT24_restored'] and r['INT09_restored']
                               and not (r['handles'] or r['allocations'] or r['scratch_exists']) for r in pair),
            }
            result['cases'].append(dict(case=label, expected=cpu, memory=memory, endpoints=pair, checks=checks))
            receipt.write_text(json.dumps(result, indent=2) + '\n')
    result['source_bookends'] = all(sha256(p.read_bytes()).hexdigest() == pins[str(p)] for p in inputs)
    failures = [r['case'] for r in result['cases'] if not all(r['checks'].values())]
    result.update(complete=True, failures=failures)
    receipt.write_text(json.dumps(result, indent=2) + '\n')
    print(f'{len(result["cases"]) - len(failures)} of {len(result["cases"])} PUSH pairs passed')
    if failures or not result['source_bookends']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
