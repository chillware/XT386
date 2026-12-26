"""Public cold programs for the device and arithmetic limits."""
import argparse
from pathlib import Path
import json
import struct
import time

from test_v2_release_differential import Release, boot_sector
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def cases():
    for op in (5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20):
        yield f'fixed-{op:02x}', f'b801{op:02x} b90100 ba8000 cd13'
    yield 'floppy-format', 'b80105 b90100 31d2 cd13'
    yield 'floppy-high', 'b800a0 8ec0 31db b80102 b90100 31d2 cd13'
    for op in (4, 12, 13):
        yield f'text-{op:02x}', f'b8a5{op:02x} cd10'
    yield 'text-page', 'bb0001 b8410e cd10'
    yield 'text-row', 'c7065004 0019 b8410e cd10'
    yield 'text-column', 'c7065004 5000 b8410e cd10'
    yield 'text-cell', 'c7065004 ffff 31db b80008 cd10'
    yield 'text-inverted', 'b90009 ba4f08 b80006 cd10'
    yield 'text-inverted-x', 'b95100 ba4f18 b80007 cd10'
    for value in (1, 2, 3):
        yield f'gate-{value}', f'b0{64+value:02x} e661 e461'
    yield 'speaker-read', 'e442'
    for mode in (0, 1, 2, 4, 5):
        yield f'speaker-mode-{mode}', f'b0{0xb0+mode*2:02x} e643 b034 e642 b012 e642'
    for name, control in [('mode0', 0x30), ('mode1', 0x32), ('mode4', 0x38),
                          ('mode5', 0x3a), ('bcd', 0x37), ('channel1', 0x76)]:
        yield 'timer-' + name, f'b0{control:02x} e643'
    yield 'timer-one', 'b036 e643 b001 e640 b000 e640'
    for index in (*range(14), 0x10, 0x32, 0x7f):
        yield f'cmos-{index:02x}', f'b0{index:02x} e670 e471'
    yield 'cmos-word', 'b81580 e770'
    for op, tail in ((0xed, 'b005 e660 e460'), (0xf3, 'b020 e660 e460'),
                     (0xf4, ''), (0xff, 'e460'), (0x05, ''), (0xee, '')):
        yield f'key-{op:02x}', f'b0{op:02x} e660 e460 a20005 '+tail
    yield 'controller-test', 'b0aa e664 e460'
    # Reset pulse FEh needs a second boot sector. See test_v2_kbc_reset.
    yield 'fast-a20-other', 'b082 e692 e492'
    yield 'fast-a20-reset', 'b001 e692'
    for name, op in [('word', 'e5'), ('dword', '66e5')]:
        yield 'low-'+name, op+'fe'
    for op in (0xd4, 0xd5):
        for radix in (1, 9, 16, 255):
            yield f'radix-{op:02x}-{radix}', f'b8faef {op:02x}{radix:02x}'
    yield 'aam-zero', 'c7060000187c c70602000000 b8faef 66d400 f4 90909090 5b891e0005f4'
    yield 'aad-zero', 'b8faef d500'
    uart = 'bafb03 b083 ee baf803 b060 ee 42 b000 ee bafb03 b003 ee 42 b01b ee baf803 b041 ee '
    yield 'serial-format', uart+'bafb03 b002 ee'
    yield 'serial-loop', uart+'bafc03 b00b ee'
    yield 'serial-divisor', uart+'bafb03 b083 ee baf803 b001 ee'


def probe(release, name, code):
    sector = boot_sector(bytes.fromhex('fa '+code+' f4'))
    cold = owned_removable_firmware(initial(sector, release.rom, 18))
    files = {}
    if release.metadata.get('external_rom'):
        files[r'C:\TOOLS\GLABIOS.ROM'] = release.rom
    fixed = name.startswith('fixed-')
    if fixed:
        files.update({'XT386.CFG': b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n', 'FIXED.IMG': bytes(1048576)})
    if name.startswith('serial-'):
        files['XT386.CFG'] = b'RAM_MB=8\r\nCOM1=UART\r\n'
    remaining = release.deadline-time.time()
    if remaining <= 0:
        raise TimeoutError(name)
    g = run(release.executable, sector.ljust(1474560, b'\0'), initial_RAM=cold,
            extra_files=files, writable_files=('FIXED.IMG',) if fixed else (),
            host_pit_clock=lambda *_: 100*65536, seconds=min(remaining, 12),
            native_guard=20000000)
    state, ram = g['state'], g['effective_RAM']
    assert g['native_completed'] and g['input_unchanged'] and g['INT24_restored']
    assert not g['handles'] and not g['allocations'] and not g['scratch_exists']
    if fixed:
        assert not g['file_io']['FIXED.IMG']['write']
    return dict(stop=g['stop'], ip=state['EIP'], ax=state['registers'][0] & 65535,
                flags=state['EFLAGS'], first=ram[0x500], cursor=struct.unpack_from('<H', ram, 0x450)[0],
                a20=state['A20'], cell=ram[0xb8000])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.add_argument('--profile', choices=('582', 'current'), default='current')
    parser.set_defaults(map=None, nasm=None)
    args = parser.parse_args()
    release = Release(args)
    args.out.mkdir()
    with (args.out/'audit.jsonl').open('x') as log:
        for name, code in cases():
            row = probe(release, name, code)
            print(json.dumps(dict(name=name, **row)), file=log, flush=True)
            check(name, row, args.profile)
    print('PASS', len(list(cases())), 'cold cases on', args.profile)


def check(name, row, profile):
    done = name == 'key-05'
    if profile == 'current':
        if name.startswith(('gate-', 'speaker-')):
            done = True
            if name.startswith('gate-'):
                assert row['ax'] == 64 + int(name[-1])
            elif name == 'speaker-read':
                assert row['ax'] == 0
        elif name.startswith('cmos-') and name[5:] < '0e':
            done = True
            expected = (5, 0, 0, 0, 0, 0, 7, 1, 1, 0, 0x26, 2, 0x50, 0x80)
            assert row['ax'] == expected[int(name[5:], 16)], (name, row)
        elif name.startswith('key-'):
            done = True
            first = {'key-ee': 0xee, 'key-05': 0xfe}.get(name, 0xfa)
            assert row['first'] == first, (name, row)
            assert row['ax'] == (0xaa if name == 'key-ff' else first), (name, row)
        elif name == 'controller-test':
            done = True
            assert row['ax'] == 0x55
        elif name.startswith('radix-') or name == 'aad-zero':
            done = True
            base = 0 if name == 'aad-zero' else int(name.split('-')[-1])
            if name.startswith('radix-d4'):
                q, r = divmod(250, base)
                want = (q << 8) | r
            else:
                want = (239*base+250) & 255
            low = want & 255
            flags = 2 | (low & 128) | (64 if not low else 0) | (4 if low.bit_count()%2 == 0 else 0)
            assert (row['ax'], row['flags']) == (want, flags), (name, row)
        elif name == 'aam-zero':
            done = True
            assert (row['ax'], row['first']) == (0xeffa, 0x10), row
        elif name.startswith('text-'):
            done = True
            want = {'text-04': 0xa5, 'text-0c': 0xca5, 'text-0d': 0xda5,
                    'text-cell': 0x720}
            if name in want:
                assert row['ax'] == want[name], (name, row)
            cursor = {'text-page': 1, 'text-column': 0x100, 'text-row': 0x1801,
                      'text-cell': 0xffff}
            assert row['cursor'] == cursor.get(name, 0), (name, row)
            assert row['cell'] == (65 if name == 'text-page' else 32), (name, row)
        elif name.startswith('fixed-'):
            done = True
            ok = int(name[6:], 16) in (9, 12, 13, 17, 20)
            assert row['ax'] == (1 if ok else 0x100) and row['flags'] & 1 == int(not ok), name
        elif name.startswith('floppy-'):
            done = True
            protected = name == 'floppy-format'
            assert row['ax'] == (0x301 if protected else 1) and row['flags'] & 1 == int(protected)
    assert row['stop'] == (1 if done else 2), (name, row)
    if name == 'key-05':
        assert row['first'] == 0xfe


if __name__ == '__main__':
    main()
