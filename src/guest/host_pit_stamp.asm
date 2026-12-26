; Outer-DOS timing utility, NOT an XT386 guest or a PIT programming utility.
; Redirect stdout to a file: 12 bytes = PIT0, BIOS tick DWORD, latched count
; WORD, entry FLAGS WORD, all little endian. No PIT mode/IRQ/IVT changes.
; The BIOS mode-3 half-period and a pending IRQ make this an interval sample,
; not an exact phase timestamp; benchmark_v2_pit.py retains that uncertainty.
cpu 8086
bits 16
org 100h
start:
    pushf
    pop ax
    mov [sample.flags],ax
    pushf
    cli
    mov ax,40h
    mov es,ax
    mov bx,[es:6ch]
    mov dx,[es:6eh]
    xor al,al                 ; latch channel 0, leave its mode/reload alone
    out 43h,al
    in al,40h
    mov cl,al
    in al,40h
    mov ch,al
    popf
    mov [sample.ticks],bx
    mov [sample.ticks+2],dx
    mov [sample.counter],cx
    mov bx,1
    mov dx,sample
    mov cx,12
    mov ah,40h
    int 21h
    jc failed
    cmp ax,12
    jne failed
    mov ax,4c00h
    int 21h
failed:
    mov ax,4c01h
    int 21h
sample: db 'PIT0'
.ticks: dd 0
.counter: dw 0
.flags: dw 0
