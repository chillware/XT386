; Defer an outer DOS Ctrl+C or BIOS Ctrl+Break only during startup.
; With IRQ1 installed both the guest and the menu own their key input.
section .text
v2_host_break_install:
    mov ax, cs
    mov [v2_host_break_vectors+2], ax
    mov [v2_host_break_vectors+6], ax
v2_host_break_swap:
    pushf
    cli
    cld
    xor ax, ax
    mov es, ax
    mov bx, 1bh*4
    mov si, v2_host_break_vectors
    call .vector
    mov bl, 23h*4
    call .vector
    popf
    ret
.vector:
    lodsw
    xchg ax, [es:bx]
    mov [si-2], ax
    lodsw
    xchg ax, [es:bx+2]
    mov [si-2], ax
    ret

v2_host_break_handler:
    push ds
    push ax
    mov ax, cs
    add ax, strict word V2_DATA_PARAS
    mov ds, ax
    cmp byte [v2_ui_installed], 0
    jne .return
    mov byte [v2_host_break_requested], 1
.return:
    pop ax
    pop ds
    iret

section .data
v2_host_break_vectors dw v2_host_break_handler,0,v2_host_break_handler,0
v2_host_break_message db 'Interrupted by host break.',13,10,'$'
section .bss
v2_host_break_requested resb 1
