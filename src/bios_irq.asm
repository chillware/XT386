; Owned minimal guest BIOS timer program, NOT a null-pointer native callback.
; Counter/STI/INT1C/CLI/EOI/IRET sequence follows pinned GLaBIOS IRQ08 source.
; Virtual floppy has no guest motor/controller timers, which are not modeled.
bits 16
cpu 8086
org 0ff00h
    push ax
    push ds
    mov ax, 40h
    mov ds, ax
    add word [6ch], 1
    adc word [6eh], 0
    cmp word [6eh], 18h
    jb .callback
    cmp word [6ch], 0b0h
    jb .callback
    mov word [6ch], 0
    mov word [6eh], 0
    inc byte [70h]
.callback:
    sti
    int 1ch
    cli
    mov al, 20h
    out 20h, al
    pop ds
    pop ax
    iret
