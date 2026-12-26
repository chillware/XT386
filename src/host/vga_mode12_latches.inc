; Cold mode12 presentation helper, not guest RAM or a VGA emulator.
; DS:vga_latch_values must contain the FOUR actual guest latch bytes.
; This does NOT discover unknown latches. Caller must track/materialize them
; before host drawing. The CPU aperture must be unchained A000 with odd/even
; disabled. The 16-colour and 256-colour shifts use the same CPU plane access.
; Temporarily borrow one offset only after saving all four original pixels.
; Recreate latches, restore pixels via unmasked mode0 CPU writes (no reads),
; then restore controller registers/indexes without disturbing the latches.
vga_mode12_restore_latches:
    pushf
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push es
    cld
    mov dx, 3c4h
    in al, dx
    mov [vga_latch_seq_index], al
    mov al, 2
    out dx, al
    inc dx
    in al, dx
    mov [vga_latch_map_mask], al
    mov dx, 3ceh
    in al, dx
    mov [vga_latch_gc_index], al
    xor bx, bx
.save_gc:
    mov al, [cs:vga_latch_registers+bx] ; constant table is in helper code segment
    out dx, al
    inc dx
    in al, dx
    mov [vga_latch_saved_gc+bx], al
    dec dx
    inc bx
    cmp bx, 6
    jb .save_gc
    ; Read/write mode0 without rotating CPU data or enabling set/reset.
    mov ah, [vga_latch_saved_gc+4]
    and ah, 0f4h
    mov al, 5
    out dx, ax
    mov ax, 0001h
    out dx, ax
    mov ax, 0003h
    out dx, ax
    mov ax, 0ff08h
    out dx, ax
    mov ax, 0a000h
    mov es, ax
    xor bx, bx
.save_pixels:
    mov al, 4
    mov ah, bl
    out dx, ax
    mov al, [es:0fff0h]
    mov [vga_latch_pixels+bx], al
    inc bx
    cmp bx, 4
    jb .save_pixels
    xor bx, bx
    mov byte [vga_latch_bit], 1
    mov dx, 3c4h
.write_latches:
    mov al, 2
    mov ah, [vga_latch_bit]
    out dx, ax
    mov al, [vga_latch_values+bx]
    mov [es:0fff0h], al
    shl byte [vga_latch_bit], 1
    inc bx
    cmp bx, 4
    jb .write_latches
    mov al, [es:0fff0h]          ; loads all four reconstructed latch bytes
    xor bx, bx
    mov byte [vga_latch_bit], 1
.restore_pixels:
    mov al, 2
    mov ah, [vga_latch_bit]
    out dx, ax
    mov al, [vga_latch_pixels+bx]
    mov [es:0fff0h], al          ; mode0/full mask: no VRAM read, latches kept
    shl byte [vga_latch_bit], 1
    inc bx
    cmp bx, 4
    jb .restore_pixels
    mov al, 2
    mov ah, [vga_latch_map_mask]
    out dx, ax
    mov al, [vga_latch_seq_index]
    out dx, al
    mov dx, 3ceh
    xor bx, bx
.restore_gc:
    mov al, [cs:vga_latch_registers+bx]
    mov ah, [vga_latch_saved_gc+bx]
    out dx, ax
    inc bx
    cmp bx, 6
    jb .restore_gc
    mov al, [vga_latch_gc_index]
    out dx, al
    pop es
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    popf
    ret
vga_latch_registers db 0,1,3,4,5,8
section .bss
vga_latch_seq_index resb 1
vga_latch_gc_index resb 1
vga_latch_map_mask resb 1
vga_latch_saved_gc resb 6
vga_latch_pixels resb 4
vga_latch_bit resb 1
section .text
