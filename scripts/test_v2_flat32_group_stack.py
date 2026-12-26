"""Cold literal CPL0 stack group and dword exchange controls.

The boot sector enters protected mode and warms its own proofs. The optional
read-only hit observer is independent of the full architecture and RAM oracle.
"""
import argparse
import hashlib
import json
import struct
import subprocess
import time
from itertools import product
from pathlib import Path

from common import ROOT
from v2_harness import run
from build_v2 import layout
from test_bios_post import initial
from test_v2_core import literal
from test_shift import equation
from test_v2_floppy_media import owned_removable_firmware
from v2_code_map import code_symbols
from unicorn import UC_HOOK_CODE


REG_NAMES = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
REG_VALUES = (0xaabbccdd, 0x11223344, 0x55667788, 0x99aabbcc,
              0x17080, 0x12345678, 0xabcdef01, 0x88776655)


def main():
    started = time.monotonic()
    parser = argparse.ArgumentParser()
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--require-fast', action='store_true')
    parser.add_argument('--shifts', action='store_true', help='Check dword shifts and rotates in the flat32 lane')
    args = parser.parse_args()
    args.out.mkdir(exist_ok=False)
    exe = args.exe.read_bytes()
    rom = args.rom.read_bytes()
    symbols = code_symbols(args.exe.with_name('native.map').read_text(), layout(exe[32:]))
    record = dict(complete=False, EXE_SHA256=hashlib.sha256(exe).hexdigest(), cases=[])

    def save():
        (args.out / 'result.json').write_text(json.dumps(record, indent=2) + '\n')

    cases = [('group',None),('group-crossed',None),('group-code-alias',None),('group-paged',None),
             ('exchange-eax',None),('exchange-esp',None),('exchange-esp-crossed',None),
             ('exchange-esp-address',None),('exchange-esp-paged',None)]
    if args.shifts:
        cases = [(f'shift-{op}-{form}-{count}'+('-paged' if pg else ''),(op,form,count))
                 for op,(form,count),pg in product(('rol','ror','rcl','rcr','shl','shr','sar'),
                   (('one',1),('imm',0),('imm',1),('imm',16),('imm',31),('cl',17),('cl',32)),(False,True))]
    for name, shift in cases:
        assert time.monotonic() - started < 85
        registers = list(REG_VALUES)
        is_group = name.startswith('group')
        if name == 'group-crossed':
            registers[4] = 0x17010
        if name == 'group-code-alias':
            registers[4] = 0x7f80
        stack = registers[4]
        paged = name.endswith('paged')
        cr0 = 0x80000011 if paged else 0x11
        prep = ['cli']
        changes = {}
        if paged:
            # Guest writes the original 386 page tables. Page 7 supplies code
            # and descriptors. The selected stack/data page is independent.
            pages = (7,) if shift else (7, 0x17 if is_group else 0x20)
            prep += ['mov dword [9000h],0A003h']
            prep += [f'mov dword [{0xa000+4*page}],{(page<<12)|3}' for page in pages]
            prep += ['mov eax,9000h', 'mov cr3,eax']
            changes[0x9000] = struct.pack('<I', 0xa023)
            for page in pages:
                changes[0xa000+4*page] = struct.pack('<I', (page<<12)|0x63)
        prep += ['lgdt [gdt_ptr]', f'mov eax,{cr0}', 'mov cr0,eax', 'jmp dword 8:entry']
        if shift:
            op,form,count=shift
            if form=='cl':registers[1]=(registers[1]&~255)|count
        setup = ['mov ax,10h', 'mov ss,ax', 'mov ds,ax', 'mov es,ax']
        setup += [f'mov {reg},{value}' for reg, value in zip(REG_NAMES, registers)]
        setup += ['std', 'stc']
        flags=0x403
        if shift:
            op,form,count=shift
            ext=('rol','ror','rcl','rcr','shl','shr',None,'sar').index(op)
            operand=0xc1 if form=='cl' else 0xc0  # Test the old CL even when ECX is the destination.
            if form=='one':body=[f'db 0d1h,{operand|ext<<3}']
            elif form=='cl':body=[f'db 0d3h,{operand|ext<<3}']
            else:body=[f'db 0c1h,{operand|ext<<3},{count}']
            index=int(form=='cl')
            registers[index],flags,_=equation(op,registers[index],0,4,count,flags)
            sites={'v2_flat32_shift.count':1}
        elif is_group:
            setup += ['push eax', 'pop eax']
            body = ['pushad', 'mov dword [esp+12],0DEADBEEFh']
            body += [f'mov {reg},0' for reg in REG_NAMES if reg != 'esp']
            body += ['popad']
            slots = registers[::-1]
            slots[3] = 0xdeadbeef
            changes[stack-32] = struct.pack('<8I', *slots)
            sites = {'v2_flat32_stack_group.push': int(name != 'group-crossed'),
                     'v2_flat32_stack_group.pop': int(name != 'group-crossed')}
        else:
            operand = 0x20fff if name.endswith('crossed') else 0x20000
            if name.endswith('address'):
                operand = stack-4
            initial_value = 0x00018100
            target = 'eax' if name == 'exchange-eax' else 'esp'
            pointer = '[esp-4]' if name.endswith('address') else f'[{operand}]'
            setup += [f'mov dword {pointer},{initial_value}']
            body = [f'xchg {pointer},{target}']
            index = REG_NAMES.index(target)
            changes[operand] = struct.pack('<I', registers[index])
            registers[index] = initial_value
            sites = {'v2_flat32_memory_dword.exchange': int(not name.endswith('crossed'))}
        source = 'cpu 386\nbits 16\norg 7c00h\n' + '\n'.join(prep)
        source += '\nbits 32\nentry:\n' + '\n'.join(setup+body)
        source += ('\nhlt\nendpoint:\nalign 8\ngdt: dq 0\n'
                   'db 0ffh,0ffh,0,0,0,09ah,0cfh,0\n'
                   'db 0ffh,0ffh,0,0,0,092h,0cfh,0\n'
                   'gdt_ptr: dw 23\ndd gdt\ndb "GRP32LIT"\ndd endpoint,gdt\n'
                   'times 510-($-$$) db 0\ndw 0aa55h\n')
        asm = args.out / (name + '.asm')
        target = asm.with_suffix('.sector')
        asm.write_text(source)
        assembly = subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'), '-f', 'bin',
                                   '-o', str(target), str(asm)], timeout=10, capture_output=True)
        row = dict(name=name, build_wait=assembly.returncode, PASS=False)
        record['cases'].append(row)
        save()
        assert assembly.returncode == 0, assembly.stderr.decode()
        sector = target.read_bytes()
        endpoint, gdt = struct.unpack_from('<II', sector, sector.index(b'GRP32LIT')+8)
        expected = literal(registers, flags=flags, ip=endpoint,
                           retired=len(prep)+len(setup)+len(body)+1)
        expected.update(segments=[0x10,8,0x10,0x10,0,0], limits=[0xffffffff]*4+[65535,65535],
                        access=[0x93,0x9b,0x93,0x93,0x93,0x93], attributes=[0xc1]*4+[1,1],
                        tables=[[23,gdt],[0x3ff,0]], cr0=cr0, cr3=0x9000 if paged else 0)
        cold = owned_removable_firmware(initial(sector,rom,9))
        wanted = bytearray(cold)
        changes[gdt+13] = b'\x9b'
        changes[gdt+21] = b'\x93'
        for at, value in changes.items():
            wanted[at:at+len(value)] = value
        hits = dict.fromkeys(sites, 0)

        def observe(machine, *_):
            for site in sites:
                if site not in symbols:
                    continue
                address = 0x10100 + symbols[site]['PC']

                def entered(_machine, _address, _size, _context, label=site):
                    hits[label] += 1

                machine.hook_add(UC_HOOK_CODE, entered, begin=address, end=address)

        guest = run(exe, sector+bytes(737280-512), initial_RAM=cold, host_clock=lambda:0,
                    seconds=8, native_guard=32000000, observer=observe, observer_points=('start',))
        row.update(expected=expected, actual=guest['state'], hits=hits)
        save()
        assert guest['state'] == expected, row
        assert guest['effective_RAM'] == wanted, [(i,x,y) for i,(x,y) in enumerate(zip(guest['effective_RAM'],wanted)) if x!=y][:16]
        assert guest['scratch'] == bytes(8388608) and guest['screen'] == wanted[0xb8000:0xbc000]
        assert guest['native_completed'] and guest['stop'] == 1 and guest['exit_code'] == 0
        assert guest['ISR'] == guest['pending'] == guest['shadow'] == 0
        assert not guest['allocations'] and not guest['handles'] and not guest['scratch_exists']
        assert guest['INT24_restored'] and guest['input_unchanged']
        if args.require_fast:
            assert hits == sites, (name, hits, sites)
        row['PASS'] = True
        print('PASS', name, hits, flush=True)
    record.update(complete=True, seconds=time.monotonic()-started)
    save()


if __name__ == '__main__':
    main()
