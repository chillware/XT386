"""Cold protected-mode exception frames from a public boot sector."""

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
    mov esp,9000h
    mov dword [1004h],9000h
    mov word [1008h],10h
    mov ax,28h
    ltr ax
    mov eax,12345678h
    mov ecx,{divisor}
    mov edx,1
    {setup}
    {transition}
times 100h-($-$$) db 0
fault:
    {instruction}
    hlt
bits 32
handler:
    mov [ss:5000h],esp
    mov [ss:5004h],eax
    mov [ss:5008h],edx
    cli
    hlt
align 8, db 0
gdt: dq 0,00cf9a000000ffffh,00cf92000000ffffh
     dq 00cffa000000ffffh,00cff2000000ffffh,0000890010000067h
gdtr: dw 47
      dd gdt
idtr: dw idt_end-idt-1
      dd idt
idt: times {vector} dq 0
     dw handler,8
     db 0,8eh
     dw 0
idt_end:
times 510-($-$$) db 0
dw 0aa55h
"""

TRANSITIONS = {
    'kernel': 'jmp fault',
    'user': 'push 23h\n    push 8800h\n    push 2\n    push 1bh\n    push fault\n    iretd',
    'vm': '''push 0
    push 0
    push 0
    push 0
    push 0
    push 8800h
    push 20002h
    push 0
    push fault
    iretd
bits 16''',
}


def assemble(args, name, source):
    asm = args.out / (name + '.asm')
    image = asm.with_suffix('.bin')
    asm.write_text(source, encoding='ascii')
    remaining = args.deadline_epoch - time.time()
    if remaining <= 0:
        raise TimeoutError(name)
    subprocess.run([args.nasm, '-f', 'bin', '-o', image, asm], check=True, timeout=min(remaining, 8))
    return image.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('exe', 'rom', 'nasm', 'out'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None)
    args = parser.parse_args()
    args.out.mkdir()
    release = Release(args)
    for mode, transition in TRANSITIONS.items():
        for tag, divisor, instruction in (('zero', 0, 'cs div ecx'), ('overflow', 1, 'cs div ecx')):
            name = mode + '-' + tag
            source = BOOT.format(transition=transition, instruction=instruction,
                                 divisor=divisor, vector=0, setup='')
            got = release.cold(assemble(args, name, source))
            ram = got['effective_RAM']
            stack, eax, edx = struct.unpack_from('<III', ram, 0x5000)
            expected = [0x7d00, {'kernel': 8, 'user': 0x1b, 'vm': 0}[mode],
                        0x30002 if mode == 'vm' else 0x10002]
            if mode != 'kernel':
                expected.extend([0x8800, 0x23 if mode == 'user' else 0])
            if mode == 'vm':
                expected.extend([0] * 4)
            assert stack == 0x9000 - len(expected) * 4, (name, hex(stack))
            frame = struct.unpack_from('<' + 'I' * len(expected), ram, stack)
            assert list(frame) == expected, (name, frame, expected)
            assert (eax, edx) == (0x12345678, 1), (name, eax, edx)
            print('PASS', name, 'first-prefix EIP, saved flags, frame and dividend')


if __name__ == '__main__':
    main()
