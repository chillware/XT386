; A ring-three word or far-pointer read crosses a 0FFFh source limit.
cpu 386
bits 16
org 7c00h
    cli
    xor ax,ax
    mov ds,ax
    lgdt [gdtr]
    lidt [idtr]
    mov eax,cr0
    or al,1
    mov cr0,eax
    jmp 8:protected_entry
protected_entry:
    mov ax,20h
    mov ss,ax
    mov ds,ax
    mov dword [6004h],9000h
    mov word [6008h],20h
    mov ax,38h
    ltr ax
    push word 33h
    push word 0
    push word 2
    push word 2bh
    push word user_entry
    iret
user_entry:
    mov ax,33h
    mov ds,ax
    xor sp,sp
    push word 159dh
    pop si
    mov dx,13h
%if USE_ES
    mov es,dx
%else
    mov ds,dx
%endif
    mov ebx,0cafe8765h
%if FORM < 2
    mov di,0fffh
%else
    mov di,0ffdh
%endif
    stc
target:
%if USE_ES
    db 26h
%endif
%if FORM == 0
    mov es,[di]
%elif FORM == 1
    mov ds,[di]
%elif FORM == 2
    les bx,[di]
%elif FORM == 3
    lds bx,[di]
%else
    %error Invalid load form
%endif
    hlt
gp:
    hlt
fault_end:
align 2,db 0
gdtr: dw gdt_end-gdt-1
      dd gdt
gdt:  dq 0
      dw 0ffffh,0
      db 0,9ah,0,0
      dw 0fffh,0
      db 2,0f2h,0,0
      dw 0fffh,0
      db 3,0f2h,0,0
      dw 0ffffh,0
      db 0,92h,0,0
      dw 0ffffh,0
      db 0,0fah,0,0
      dw 0ffffh,0
      db 0,0f2h,0,0
      dw 103,6000h
      db 0,89h,0,0
gdt_end:
idtr: dw idt_end-idt-1
      dd idt
idt:  times 13 dq 0
      dw gp,8
      db 0,8eh
      dw 0
idt_end:
db 'S41T'
dw target,gp,fault_end
times 510-($-$$) db 0
dw 0aa55h
