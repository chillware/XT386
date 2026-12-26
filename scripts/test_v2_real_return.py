"""Cold 386 PE-clear controls for writable data caches loaded at CPL0."""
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
    'DPL0': (0x92, 0x18, True),
    'DPL1': (0xb2, 0x19, True),
    'DPL2': (0xd2, 0x1a, True),
    'DPL3': (0xf2, 0x1b, True),
    'readonly': (0xf0, 0x1b, False),
    'unusable': (0xf2, 0, False),
}


def check(exe, rom, out, access, selector, returns):
    out.mkdir()
    gdt = (bytes(8) + descriptor(0, 65535, 0x9a) + descriptor(0, 65535, 0x92)
           + descriptor(0x3000, 65535, access))
    source = f'''cpu 386
bits 16
org 7c00h
cli
lgdt [7d00h]
mov eax,11h
mov cr0,eax
jmp 8:protected
protected:
mov ax,10h
mov ss,ax
mov ax,{selector}
mov es,ax
mov ds,ax
mov fs,ax
mov gs,ax
mov eax,10h
jmp switch
times 60h-($-$$) db 0
switch:
mov cr0,eax
jmp 0:real
times 80h-($-$$) db 0
real:
mov word [40h],0a55ah
mov ax,120h
mov ds,ax
mov word [40h],5aa5h
hlt
times 100h-($-$$) db 0
dw 31
dd 7d08h
dw 0
db {','.join(map(str, gdt))}
times 510-($-$$) db 0
dw 0aa55h
'''
    asm, binary = out/'return.asm', out/'return.sector'
    asm.write_text(source, encoding='ascii')
    subprocess.run([ROOT/'tools/nasm-2.16.03/nasm.exe', '-f', 'bin', asm, '-o', binary],
                   check=True, timeout=10)
    sector = binary.read_bytes()
    cold = owned_removable_firmware(initial(sector, rom, 9))
    want = literal(ip=0x7c92 if returns else 0x7c60, retired=21 if returns else 14)
    want['registers'][0] = 0x120 if returns else 0x10
    want.update(cr0=0x10 if returns else 0x11, tables=[[31, 0x7d08], [1023, 0]],
                segments=[selector, 0 if returns else 8, 0x10,
                          0x120 if returns else selector, selector, selector])
    for index in (0, 3, 4, 5):
        want['bases'][index] = 0x1200 if index == 3 and returns else 0x3000 if selector else 0
        want['limits'][index] = 65535 if selector else 0
        want['access'][index] = access | 1 if selector else 0
        want['attributes'][index] = int(bool(selector))
    expected_ram = bytearray(cold)
    expected_ram[0x7d15], expected_ram[0x7d1d] = 0x9b, 0x93
    if selector:
        expected_ram[0x7d25] = access | 1
    if returns:
        expected_ram[0x3040:0x3042] = b'\x5a\xa5'
        expected_ram[0x1240:0x1242] = b'\xa5\x5a'

    actual = run(exe, sector + bytes(737280-512), initial_RAM=cold, host_clock=lambda:0,
                 seconds=10, native_guard=32000000)
    record = dict(EXE=SHA(exe), sector=SHA(sector), expected=want,
                  actual={key:actual[key] for key in ('state', 'stop', 'exit_code',
                          'protected_diagnostic', 'system', 'pending', 'ISR', 'shadow')},
                  RAM_equal=actual['effective_RAM']==expected_ram,
                  backing_equal=actual['scratch']==bytes(8388608))
    receipt = out/'result.json'
    receipt.write_text(json.dumps(record, indent=2)+'\n', encoding='utf-8')
    assert actual['state']==want, (actual['state'], want)
    assert record['RAM_equal'] and record['backing_equal']
    assert actual['system']==dict(TR=[0]*6, LDTR=[0]*6)
    assert actual['stop']==(1 if returns else 2)
    assert actual['protected_diagnostic']==dict(vector=65535, error=0, reason=0 if returns else 12)
    assert actual['native_completed'] and not any(actual[key] for key in (
        'pending', 'ISR', 'shadow', 'handles', 'allocations', 'scratch_exists'))
    assert actual['INT24_restored'] and actual['INT09_restored'] and actual['input_unchanged']
    record['PASS'] = True
    receipt.write_text(json.dumps(record, indent=2)+'\n', encoding='utf-8')
    print('PASS', out.name, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('exe', 'rom', 'out'):
        parser.add_argument('--'+key, type=Path, required=True)
    parser.add_argument('--case', choices=CASES)
    args = parser.parse_args()
    args.out.mkdir()
    exe, rom = args.exe.read_bytes(), args.rom.read_bytes()
    for name, spec in CASES.items():
        if args.case is None or args.case==name:
            check(exe, rom, args.out/name, *spec)


if __name__=='__main__':
    main()
