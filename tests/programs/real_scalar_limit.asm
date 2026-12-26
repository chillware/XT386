; Original public sector, with an adjacent legal control.
bits 16
org 7c00h
%ifndef SOURCE_OFFSET
%define SOURCE_OFFSET 0ffffh
%endif
    cli
    xor ax, ax
    mov ds, ax
    mov word [13*4], handler
    mov word [13*4+2], 0
    mov sp, 7000h
    mov bx, SOURCE_OFFSET
    mov ax, 2000h
    mov es, ax
%if SOURCE_OFFSET = 0fffeh
    mov word [0fffeh], 4321h
%endif
    mov es, [bx]
    hlt
    times 40h-($-$$) db 0
handler:
    mov bp, sp
    mov di, [ss:bp]
    hlt
    nop
    times 510-($-$$) db 0
    dw 0aa55h
