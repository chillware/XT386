; Project-owned guest firmware, identical entries to the frozen v1 platform.
; This is not a modified DOS utility or executable manufacturer ROM.
cpu 8086
bits 16
org 0fe00h
disk:
    int 0f3h
    push bp
    mov bp, sp
    push ax
    pushf
    pop ax
    and ax, 1
    and word [ss:bp+6], 0fffeh
    or word [ss:bp+6], ax
    pop ax
    pop bp
    iret
times 20h-($-$$) db 0
video:
    sti
    int 0f4h
    iret
    db 'XT10V'
times 40h-($-$$) db 0
memory:
    int 0f5h
    push bp
    mov bp, sp
    push ax
    pushf
    pop ax
    and ax, 41h
    and word [ss:bp+6], 0ffbeh
    or word [ss:bp+6], ax
    pop ax
    pop bp
    iret
times 100h-($-$$) db 0
timer:
    incbin "src/bios_irq.bin"
times 180h-($-$$) db 0
default_1c:
    iret
times 190h-($-$$) db 0
keyboard:
    sti
    cld
    cmp ah, 0
    jne .nonblocking
.wait:
    mov ah, 1
    int 0f1h
    jz .wait
    mov ah, 0
    int 0f1h
    iret
.nonblocking:
    cmp ah, 1
    jne .other
    int 0f1h
    retf 2
.other:
    int 0f1h
    iret
times 1b0h-($-$$) db 0
keyboard_irq:
    push ax
    int 0f2h
    mov al, 20h
    out 20h, al
    pop ax
    iret
