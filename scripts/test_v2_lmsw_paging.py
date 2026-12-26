"""LMSW changes only CR0's machine-status bits while paging is enabled."""

import argparse
from pathlib import Path
import struct
import subprocess
import time

from test_v2_release_differential import Release


BOOT = """cpu 386
bits 16
org 7c00h
    cli
    lgdt [gdtr]
    mov eax,11h
    mov cr0,eax
    jmp dword 8:entry
bits 32
entry:
    mov ax,10h
    mov ds,ax
    mov es,ax
    mov ss,ax
    mov esp,17000h
    mov dword [10000h],12003h
    mov edi,12000h
    mov ecx,32
    mov eax,3
    cld
.page:
    stosd
    add eax,1000h
    loop .page
    mov eax,10000h
    mov cr3,eax
    mov eax,80000011h
    mov cr0,eax
    mov eax,13h
    lmsw {operand}
    mov eax,cr0
    mov [14000h],eax
    hlt
value: dw 13h
align 8, db 0
gdt: dq 0,00cf9a000000ffffh,00cf92000000ffffh
gdtr: dw 23
      dd gdt
times 510-($-$$) db 0
dw 0aa55h
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'rom', 'nasm', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None)
    args = parser.parse_args()
    args.out.mkdir()
    release = Release(args)
    for name, operand in (('register', 'ax'), ('memory', '[value]')):
        duration = args.deadline_epoch - time.time()
        if duration <= 0:
            raise TimeoutError('LMSW fixture reached its absolute wall guard')
        asm = args.out / (name + '.asm')
        image = asm.with_suffix('.bin')
        asm.write_text(BOOT.format(operand=operand), encoding='ascii')
        subprocess.run([args.nasm, '-f', 'bin', '-o', image, asm], check=True, timeout=min(10, duration))
        got = release.cold(image.read_bytes())
        state = got['state']
        assert state['cr3'] == 0x10000 and state['CPL'] == 0, state
        saved_cr0, = struct.unpack_from('<I', got['effective_RAM'], 0x14000)
        assert state['cr0'] == state['registers'][0] == saved_cr0 == 0x80000013, (
            name, state, f'saved CR0 {saved_cr0:08X}h')
        assert got['paging']['walks'] > 0 and got['INT09_restored'] and got['INT24_restored']
        assert got['input_unchanged'] and not got['handles'] and not got['allocations'] and not got['scratch_exists']
        print(f'PASS LMSW {name} preserves CR0.PG')


if __name__ == '__main__':
    main()
