"""Guest #PF handler records the first unavailable byte of a split dword."""

import argparse
from pathlib import Path
import struct
import subprocess

from test_v2_release_differential import Release


BOOT = """cpu 386
bits 16
org 7c00h
    cli
    lgdt [gdtr]
    lidt [idtr]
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
    mov ecx,24
    mov eax,3
    cld
.page:
    stosd
    add eax,1000h
    loop .page
    mov dword [17ffch],44332211h
    mov dword [19000h],88776655h
    mov eax,10000h
    mov cr3,eax
    mov eax,80000011h
    mov cr0,eax
fault:
    {instruction}
    mov [14008h],eax
    hlt
handler:
    push eax
    mov eax,cr2
    mov [14000h],eax
    mov eax,[esp+4]
    mov [14004h],eax
    mov dword [12060h],19003h
    mov eax,cr3
    mov cr3,eax
    pop eax
    lea esp,[esp+4]
    iretd
align 8, db 0
gdt: dq 0,00cf9a000000ffffh,00cf92000000ffffh
gdtr: dw 23
      dd gdt
idt: times 14 dq 0
     dw handler,8
     db 0,8eh
     dw 0
idtr: dw 119
      dd idt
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
    for name, instruction, error in (('read', 'mov eax,[17fffh]', 0),
                                     ('write', 'mov dword [17ffeh],12345678h', 2)):
        asm = args.out / (name + '.asm')
        image = asm.with_suffix('.bin')
        asm.write_text(BOOT.format(instruction=instruction), encoding='ascii')
        subprocess.run([args.nasm, '-f', 'bin', '-o', image, asm], check=True, timeout=8)
        got = release.cold(image.read_bytes())
        ram = got['effective_RAM']
        cr2, code, data = struct.unpack_from('<III', ram, 0x14000)
        assert cr2 == got['state']['cr2'] == 0x18000 and code == error, (name, hex(cr2), code)
        joined = ram[0x17ffc:0x18000] + ram[0x19000:0x19004]
        if name == 'read':
            assert data == 0x77665544
            assert joined.hex() == '1122334455667788'
        else:
            assert joined.hex() == '1122785634127788', joined.hex()
        print('PASS split', name, 'fault address, error and noncontiguous retry')


if __name__ == '__main__':
    main()
