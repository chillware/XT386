"""Literal native branch-helper check for owned RAM and adapter-code references."""

import argparse
import hashlib
import json
from pathlib import Path
import re

from build_v2 import layout
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE
from unicorn.x86_const import (UC_X86_REG_AX, UC_X86_REG_BP, UC_X86_REG_CS, UC_X86_REG_DS,
                               UC_X86_REG_DX, UC_X86_REG_SP, UC_X86_REG_SS)

from v2_code_map import code_symbols


def main():
    parser = argparse.ArgumentParser()
    for name in ('exe', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert not args.out.exists()
    exe = args.exe.read_bytes()
    native = exe[32:]
    info = layout(native)
    text = args.exe.with_name('native.map').read_text()
    names = {name: int(offset, 16) for offset, name in
             re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$', text, re.M)}
    pc = code_symbols(text, info)['v2_direct_branch']['PC']
    base, endpoint = 0x10100, 0x1fff0
    data = base + info['data_file_offset']
    result = dict(complete=False, EXE_SHA256=hashlib.sha256(exe).hexdigest(), cases=[])

    def save():
        args.out.write_text(json.dumps(result, indent=2) + '\n')

    try:
        for name, frame, page, pointer in (
                ('resident_first', 0x4000, 1, names['v2_frame_reference']),
                ('resident_last', 0x4900, 1, names['v2_frame_reference'] + 9),
                ('video_rom', 0xc000, 0xc0, names['v2_code_device_reference'])):
            u = Uc(UC_ARCH_X86, UC_MODE_16)
            u.mem_map(0, 1048576)
            u.mem_write(base, native)

            def word(label, value):
                u.mem_write(data + names[label], value.to_bytes(2, 'little'))

            word('v2_first_frame', 0x4000)
            word('v2_frame_count', 10)
            word('v2_direct_page', page)
            word('v2_direct_frame', frame)
            word('v2_direct_safe_end', 0xff0)
            address = page << 12
            u.mem_write(data + names['v2_direct_linear_page'], address.to_bytes(4, 'little'))
            u.mem_write(data + names['v2_segment_bases'] + 4, address.to_bytes(4, 'little'))
            word('v2_tight_reference', pointer)
            # A CS data-reference memo can belong to a different RAM page.
            u.mem_write(data + names['v2_segment_references'] + 2,
                        (names['v2_frame_reference'] + 1).to_bytes(2, 'little'))
            stack = info['stack_top'] - 2
            u.mem_write(data + stack, (endpoint - base).to_bytes(2, 'little'))
            for reg, value in ((UC_X86_REG_CS, base >> 4), (UC_X86_REG_DS, data >> 4),
                               (UC_X86_REG_SS, data >> 4), (UC_X86_REG_SP, stack),
                               (UC_X86_REG_AX, 0x200), (UC_X86_REG_DX, 0)):
                u.reg_write(reg, value)
            want = bytearray(u.mem_read(data, stack))
            want[pointer] = 3
            u.hook_add(UC_HOOK_CODE, lambda machine, *_: machine.emu_stop(),
                       begin=endpoint, end=endpoint)
            u.emu_start(base + pc, 0xfffff, count=200, timeout=1000000)
            actual = bytes(u.mem_read(data, stack))
            changes = [i for i, (a, b) in enumerate(zip(actual, want)) if a != b]
            row = dict(name=name, expected_reference_offset=pointer, unexpected_offsets=changes,
                       dirty_offset=names['v2_frame_dirty'], PASS=False)
            result['cases'].append(row)
            assert not changes and u.reg_read(UC_X86_REG_SP) == stack + 2, row
            assert tuple(u.reg_read(r) for r in (UC_X86_REG_AX, UC_X86_REG_DX, UC_X86_REG_BP)) == (0x200, 0, 0x200)
            row['PASS'] = True
        result['complete'] = True
    finally:
        save()
    print('PASS resident first/last and adapter ROM references')


if __name__ == '__main__':
    main()
