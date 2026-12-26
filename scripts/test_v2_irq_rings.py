"""Test the privilege boundary with IRQ0 pending before an outer return."""
import argparse
from pathlib import Path
import time

from test_v2_exception_frames import BOOT, TRANSITIONS, assemble
from test_v2_release_differential import Release
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('exe', 'rom', 'nasm', 'out'):
        p.add_argument('--'+key, type=Path, required=True)
    p.add_argument('--deadline-epoch', type=float, required=True)
    p.set_defaults(map=None)
    args = p.parse_args()
    args.out.mkdir()
    release = Release(args)
    for ring in (1, 2, 3):
        transition = TRANSITIONS['user'].replace('23h', str(32+ring)).replace('1bh', str(24+ring))
        transition = transition.replace('push 2\n', 'push 202h\n')
        source = BOOT.format(divisor=1, setup='mov ecx,300\nwait_irq: loop wait_irq',
                             transition=transition, vector=8, instruction='nop')
        source = source.replace('00cffa', f'00cf{0x9a+32*ring:x}').replace('00cff2', f'00cf{0x92+32*ring:x}')
        source = source.replace('    iretd','return_site: iretd')
        source = source.replace('times 510-', 'times 508-($-$$) db 0\ndw return_site\ntimes 510-')
        boot = assemble(args, 'ring'+str(ring), source)
        calls = 0
        def clock():
            nonlocal calls
            calls += 1
            return 2 if calls >= 3 else 0
        files = {r'C:\TOOLS\GLABIOS.ROM': release.rom} if release.metadata.get('external_rom') else {}
        g = run(release.executable, boot.ljust(1474560, b'\0'),
                initial_RAM=owned_removable_firmware(initial(boot, release.rom, 18)),
                extra_files=files, host_clock=clock, seconds=min(12, release.deadline-time.time()),
                native_guard=20000000)
        state = g['state']
        print(ring, g['stop'], state['CPL'], hex(state['EIP']), g['pending'], g['ISR'])
        if ring < 3:
            # IRETD itself is the boundary. The waiting IRQ must survive.
            site = int.from_bytes(boot[508:510], 'little')
            assert (g['stop'], state['CPL'], state['EIP'], g['pending'], g['ISR']) == (4, 0, site, 1, 0)
        else:
            assert (g['stop'], state['CPL'], g['pending'], g['ISR']) == (1, 0, 0, 1)
            ram = g['effective_RAM']
            assert int.from_bytes(ram[0x8fec:0x8ff0], 'little') == 0x7d00
            assert int.from_bytes(ram[0x8ff0:0x8ff4], 'little') == 0x1b
        (args.out/f'ring{ring}.txt').write_text(g['report'])
        assert g['native_completed'] and g['input_unchanged'] and not g['handles']


if __name__ == '__main__':
    main()
