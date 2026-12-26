; Cold 386 fixture. Its first sector loads seven more from its own floppy.
; USER_PROGRAM supplies the public instruction and any case-specific setup.
cpu 386
bits 16
org 7c00h
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 7c00h
    mov ax, 0207h
    mov bx, 7e00h
    mov cx, 2
    xor dx, dx
    int 13h
    jc boot_failed
    jmp 0:loaded
boot_failed:
    hlt
times 510-($-$$) db 0
dw 0aa55h
loaded:
    lgdt [gdtr]
    lidt [idtr]
    mov eax, 11h
    mov cr0, eax
    jmp dword 8:kernel
bits 32
kernel:
    mov ax, 10h
    mov ss, ax
    mov esp, 1e000h
    mov ax, 28h
    ltr ax
%ifdef RING0
    mov ax, 10h
%else
    mov ax, 23h
%endif
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
%ifdef RING0
    mov esp, 14000h
    jmp user
%else
    push dword 23h
    push dword 14000h
    push dword 246h
    push dword 1bh
    push dword user
    iretd
%endif
user:
    mov esi, 11000h
    mov edi, 12000h
    mov ebp, 13000h
    mov dword [esi], 12345678h
    mov eax, [esi]
    mov dword [esp-4], 13579bdfh
    mov eax, [esp-4]
    push eax
    pop eax
    mov eax, 12348081h
    mov ebx, 95500303h
    mov ecx, 3
    mov edx, 0
    cmp eax, eax
%include USER_PROGRAM
done:
    mov [15000h], esp
    mov esp, 14000h
%ifndef RING0
    int 30h
    ud2
%endif
returned:
    hlt
endpoint:

align 8, db 0
gdt:
    dq 0
    dq 00cf9a000000ffffh
    dq 00cf92000000ffffh
    dq 00cffa000000ffffh
    ; Ring 3 data/stack, B=1, expand-down, valid offsets 1000h..FFFFFFFFh.
    dw 0fffh, 0
    db 0, 0f6h, 40h, 0
    dw 67h, tss
    db 0, 89h, 0, 0
    ; Distinct user data segment for segment-override tests, base 2000h.
    dw 0ffffh, 2000h
    db 0, 0f2h, 0cfh, 0
gdtr:
    dw $-gdt-1
    dd gdt
idt:
    times 30h dq 0
    dw returned, 8
    db 0, 0eeh
    dw 0
idtr:
    dw $-idt-1
    dd idt
tss:
    dd 0, 1e000h
    dw 10h, 0
    times 68h-($-tss) db 0
db 'R3FORM01'
dd test_instruction, endpoint
times 8*512-($-$$) db 0
