"""Cold literal 80286-format task register loads on the 80386 guest."""
import argparse
import json
from pathlib import Path
import subprocess

from common import ROOT
from test_bios_post import initial
from test_v2_core import SHA, literal
from test_v2_floppy_media import owned_removable_firmware
from test_v2_outer_iret import descriptor
from v2_harness import run


CASES = {
    'register': ('ltr si', 0xe1, 0, 0, None),
    'descriptor-alias': ('o32 ltr word [7d20h]', 0x81, 0, 0, None),
    'crossed-word': ('ltr word [0fffh]', 0x81, 0, 0, None),
    'busy': ('ltr si', 0xe3, 0, 0, (13, 0x18, 0)),
    'absent': ('ltr si', 0x61, 0, 0, (11, 0x18, 0)),
    'reserved-low': ('ltr si', 0xe1, 1, 0, (65535, 0, 40)),
    'reserved-high': ('ltr si', 0xe1, 0, 1, (65535, 0, 40)),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--case', choices=CASES)
    args = parser.parse_args()
    args.out.mkdir()
    exe = args.exe.read_bytes()
    rom = args.rom.read_bytes()
    result = dict(complete=False, EXE=SHA(exe), ROM=SHA(rom), cases=[])
    receipt = args.out/'result.json'

    def save():
        receipt.write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')

    for name, (load, access, flags, high, fault) in CASES.items():
        if args.case and name != args.case:
            continue
        limit = 0x18 if name == 'descriptor-alias' else 0x2b
        gdt = (bytes(8) + descriptor(0, 65535, 0x9a) + descriptor(0, 65535, 0x92)
               + descriptor(0x310724, limit, access, flags)[:7] + bytes([high]))
        seed = 'mov word [0fffh],18h\n' if name == 'crossed-word' else ''
        source = f'''cpu 386
bits 16
org 7c00h
cli
lgdt [7d00h]
mov eax,11h
mov cr0,eax
jmp 8:entry
entry:
mov ax,10h
mov ds,ax
mov ss,ax
mov esi,9abc0018h
mov ecx,567890abh
stc
std
{seed}times 60h-($-$$) db 90h
tested:
{load}
str cx
jmp stop
times 0f0h-($-$$) db 0
stop: hlt
times 100h-($-$$) db 0
dw 31
dd 7d08h
dw 0
db {','.join(map(str,gdt))}
times 510-($-$$) db 0
dw 0aa55h
'''
        asm, sector_path = (args.out/(name+suffix) for suffix in ('.asm', '.sector'))
        asm.write_text(source, encoding='ascii')
        subprocess.run([ROOT/'tools/nasm-2.16.03/nasm.exe','-f','bin',asm,'-o',sector_path],
                       check=True, timeout=10)
        sector = sector_path.read_bytes()
        # Fixed first-IP and literal state. NOP padding precedes the tested
        # instruction; its size follows the written guest setup recipe.
        used = 47 if name == 'crossed-word' else 41
        before = 12 + bool(seed) + 0x60-used
        want = literal([0x10,0x567890ab if fault else 0x56780018,0,0,0x7c00,0,0x9abc0018,0],
                       flags=0x403, ip=0x7c60 if fault else 0x7cf1, retired=before if fault else before+4)
        want.update(cr0=0x11, segments=[0,8,0x10,0x10,0,0], tables=[[31,0x7d08],[1023,0]])
        cold = owned_removable_firmware(initial(sector, rom, 9))
        expected_ram = bytearray(cold)
        expected_ram[0x7d15]=0x9b
        expected_ram[0x7d1d]=0x93
        if seed:
            expected_ram[0xfff:0x1001]=b'\x18\0'
        if not fault:
            expected_ram[0x7d25]=access|2
        expected_tr = [0]*6 if fault else [0x18,0x310724,limit,access|2,0,1]
        g = run(exe, sector+bytes(737280-512), initial_RAM=cold, host_clock=lambda:0,
                seconds=10, native_guard=32000000)
        row = dict(name=name, expected=want, expected_TR=expected_tr,
                   actual={k:g[k] for k in ('state','system','protected_diagnostic','stop','exit_code','pending','ISR','shadow')},
                   effective_RAM_equal=g['effective_RAM']==expected_ram, backing_equal=g['scratch']==bytes(8388608))
        result['cases'].append(row)
        save()
        assert g['state']==want, (name, g['state'], want)
        assert g['system']==dict(TR=expected_tr, LDTR=[0]*6)
        assert row['effective_RAM_equal'] and row['backing_equal']
        assert g['stop']==(2 if fault and (fault[2] or fault[0]==11) else 5 if fault else 1)
        if fault:
            assert g['protected_diagnostic']==dict(zip(('vector','error','reason'),fault))
        assert g['native_completed'] and not any(g[k] for k in ('pending','ISR','shadow','handles','allocations','scratch_exists'))
        assert g['INT24_restored'] and g['INT09_restored'] and g['input_unchanged']
        print('PASS',name,flush=True)
    result['complete']=True
    save()


if __name__=='__main__':
    main()
