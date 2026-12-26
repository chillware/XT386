"""Drive the native XT IRQ1 hook and independently read the guest port or BIOS."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


# CLI, zero DS/SS, set stack, install a literal IRQ1 reader, STI, wait, HLT.
PORT_READER = bytes.fromhex('fa31c08ed88ed0bc007cc7062400807dc70626000000fbb9001090e2fdfaf4')
# Save registers, read port 60h, append to 0501h, count at 0500h, EOI and IRET.
IRQ_READER = bytes.fromhex('505331db8a1e0005e46088870105fe060005b020e6205b58cf')
# Use the installed firmware INT 16h twice and store its two cooked words.
BIOS_READER = bytes.fromhex('fa31c08ed88ed0bc007cfb31c0cd16a3000531c0cd16a30205b9001090e2fdfaf4')


def packets(scans):
    return tuple((poll, scan, flags) for poll, (scan, flags) in enumerate(scans, start=2))


def witness(exe, rom, *, bios=False, **host_input):
    sector = bytearray((BIOS_READER if bios else PORT_READER).ljust(510, b'\0') + b'\x55\xaa')
    if not bios:
        sector[0x180:0x180 + len(IRQ_READER)] = IRQ_READER
    sector = bytes(sector)
    image = sector + bytes(737280 - len(sector))
    cold = owned_removable_firmware(initial(sector, rom, 9))
    result = run(exe, image, initial_RAM=cold, host_clock=lambda: 0, seconds=15,
                 native_guard=64000000, **host_input)
    ram = result['effective_RAM']
    assert (result['native_completed'], result['stop'], result['exit_code']) == (True, 1, 0)
    assert result['INT09_restored'] and result['INT24_restored'] and result['input_unchanged']
    assert not result['outer_IRQ09_remaining'] and result['outer_IRQ09_active'] is None
    assert not result['outer_keyboard_remaining'] and not result['handles'] and not result['allocations']
    observed = ram[0x500:0x504] if bios else ram[0x501:0x501 + ram[0x500]]
    record = dict(guest=observed.hex(), IRQs=result['keyboard_event']['IRQs'],
                  rejected=result['keyboard_event']['rejected_word'],
                  host_events=result['outer_IRQ09_events'],
                  menu_video_calls=result['outer_menu_video_calls'])
    return observed, record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    exe, rom = args.exe.read_bytes(), args.rom.read_bytes()
    receipt = dict(complete=False, exe=sha256(exe).hexdigest(), cases={})

    def save():
        (args.out / 'result.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')

    def check(name, expected, *, irqs, rejected=0, **settings):
        observed, record = witness(exe, rom, **settings)
        receipt['cases'][name] = dict(expected=expected.hex(), **record, PASS=False)
        save()
        assert observed == expected and record['IRQs'] == irqs and record['rejected'] == rejected, record
        receipt['cases'][name]['PASS'] = True
        save()

    sequence = packets(((0x2a, 0), (0x1e, 2), (0x1e, 2), (0x9e, 2),
                        (0x27, 2), (0xa7, 2), (0xaa, 2), (0x38, 0),
                        (0x0f, 8), (0x8f, 8), (0x0f, 8), (0x8f, 8),
                        (0xb8, 8), (0x1d, 0), (0x01, 4), (0x81, 4), (0x9d, 4)))
    words = {3: 0x1e41, 4: 0x1e41, 6: 0x273a, 16: 0x011b}
    check('held-modifiers-and-repeat', bytes(scan for _, scan, _ in sequence),
          irqs=len(sequence), outer_irq9_packets=sequence, outer_irq9_limit=32,
          outer_irq9_bios_words=words)

    sequence = packets(((0x2a, 0), (0x1e, 2), (0x9e, 2), (0x27, 2), (0xa7, 2), (0xaa, 2)))
    check('dos-bios-words', bytes.fromhex('411e3a27'), bios=True, irqs=len(sequence),
          outer_irq9_packets=sequence, outer_irq9_bios_words={3: 0x1e41, 5: 0x273a})

    check('unknown-and-pseudo-cooked-words', bytes.fromhex('1e9e30b0'), irqs=4,
          rejected=0x8100, keyboard_words=(0x1e61, 0x7800, 0x8100, 0x3062))

    menu_seen = False

    def return_from_menu(machine, _layout):
        nonlocal menu_seen
        if not menu_seen and b'1 Insert floppy' in bytes(machine.mem_read(0xb8000, 4000))[::2]:
            menu_seen = True
            return (0x011b,)
        return ()

    sequence = packets(((0x1d, 0), (0x38, 4), (1, 12), (0x81, 12), (0xb8, 12), (0x9d, 4)))
    check('menu-reserves-control-alt-escape', bytes.fromhex('1d38b89d'), irqs=4,
          outer_irq9_packets=sequence, outer_irq9_bios_words={}, keyboard_policy=return_from_menu)
    assert menu_seen
    sequence = packets(((0x1d, 0), (0x38, 4), (0x53, 12), (0xd3, 12), (0xb8, 12), (0x9d, 4)))
    check('guest-owns-control-alt-delete', bytes.fromhex('1d3853d3b89d'), irqs=6,
          outer_irq9_packets=sequence, outer_irq9_bios_words={})
    assert sha256(args.exe.read_bytes()).hexdigest() == receipt['exe']
    assert args.rom.read_bytes() == rom
    receipt.update(complete=True, source_bookends=True)
    save()


if __name__ == '__main__':
    main()
