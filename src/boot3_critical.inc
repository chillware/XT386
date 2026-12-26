; Draft component until copied into the selected runtime after frozen closure.
; HOST DOS fail-capable critical-error policy, never a guest interrupt handler.
section .text
boot_critical_install:
    pushf
    cli
    push ax
    push es
    xor ax, ax
    mov es, ax
    mov ax, [es:0090h]
    mov [boot_critical_previous], ax
    mov ax, [es:0092h]
    mov [boot_critical_previous+2], ax
    mov word [es:0090h], boot_critical_handler
    mov ax, cs
    mov [es:0092h], ax
    mov byte [boot_critical_installed], 1
    pop es
    pop ax
    popf
    ret

boot_critical_restore:
    pushf
    cli
    push ax
    push es
    cmp byte [boot_critical_installed], 0
    je .done
    xor ax, ax
    mov es, ax
    mov ax, [boot_critical_previous]
    mov [es:0090h], ax
    mov ax, [boot_critical_previous+2]
    mov [es:0092h], ax
    mov byte [boot_critical_installed], 0
.done:
    pop es
    pop ax
    popf
    ret

boot_critical_handler:
%if MZ_LAYOUT_ENABLED
    push ds
    push ax
    mov ax, cs
    add ax, strict word MZ_DATA_PARAS
    mov ds, ax
    pop ax
    mov [boot_critical_ax], ax
    inc word [boot_critical_calls]
    pop ds
%else
    mov [cs:boot_critical_ax], ax
    inc word [cs:boot_critical_calls]
%endif
    mov al, 3
    iret                       ; restores HOST DOS frame, never guest FLAGS

section .data
boot_critical_metadata db 'XT3CE001'
dw boot_critical_install, boot_critical_restore, boot_critical_handler
dw boot_critical_previous, boot_critical_installed, boot_critical_calls
dw boot_critical_ax
section .bss
boot_critical_previous resw 2
boot_critical_installed resw 1
boot_critical_calls resw 1
boot_critical_ax resw 1
