; Selected CGA display effects for the same native MZ executable as VGA.
; Full word and string permission checks run before these byte effects.
%macro V2_CGA_WIDE_RANGE 1
    cmp ax, 3d0h
    jb %%outside
    cmp cx, 3dfh
    jbe %1
%%outside:
%endmacro

; AX: offset within 64 KiB, DX: physical address high word.
%macro V2_CGA_OPEN_BUS 1
    cmp word [v2_host_cga], 0
    je %%present
    cmp dx, 0ah
    je %1
    cmp dx, 0bh
    jne %%present
    cmp ax, 8000h
    jb %1
%%present:
%endmacro

section .text
v2_select_display_host:
    mov ax, 1a00h
    int 10h
    push ss
    pop ds
    cld
    cmp al, 1ah
    jne .check_ega
    cmp bl, 7
    je .vga
    cmp bl, 8
    je .vga
    jmp .unknown
.check_ega:
    ; The EGA BIOS replaces BL with its memory-size code. CGA leaves BL alone.
    mov ax, 1200h
    mov bx, 0010h
    int 10h
    push ss
    pop ds
    cld
    cmp bl, 10h
    jne .unknown
    int 11h
    push ss
    pop ds
    cld
    and al, 30h
    cmp al, 10h
    je .color
    cmp al, 20h
    jne .unknown
.color:
    xor ax, ax
    mov es, ax
    cmp word [es:463h], 3d4h
    jne .unknown
    inc word [v2_host_cga]
.vga:
    clc
    ret
.unknown:
    stc
    ret

v2_cga_cold_display:
    cmp word [v2_host_cga], 0
    je .done
    push ds
    pop es
    mov si, v2_cga_mode3_crtc
    mov di, v2_cga_crtc
    mov cx, 8
    rep movsw
    mov byte [v2_cga_index], 0
    mov word [v2_cga_mode], 3029h
    call far [v2_cga_program_pointer]
.done:
    ret

section .devices
v2_cga_program_far:
    call v2_cga_program
    retf

; Caller owns a blanked display or allows the routine to blank it first.
; Write the tracked index last so the next guest port access sees its own state.
v2_cga_program:
    mov dx, 3d8h
    xor al, al
    out dx, al
    mov dx, 3d4h
    xor bx, bx
.register:
    mov al, bl
    mov ah, [v2_cga_crtc+bx]
    out dx, ax
    inc bx
    cmp bl, 16
    jb .register
    mov al, [v2_cga_index]
    out dx, al
    mov dx, 3d9h
    mov al, [v2_cga_color]
    out dx, al
    dec dx
    mov al, [v2_cga_mode]
    out dx, al
    ret

section .data
%ifdef V2_EXTERNAL_ROM
v2_cga_mode3_crtc equ v2_rom_mode_table
%else
v2_cga_mode3_crtc incbin V2_ROM_FILE,10b4h,16
%endif
v2_cga_program_pointer dw v2_cga_program_far,0
