; Cold selected virtual firmware/data construction, matching frozen v1.
; Original ROM is read-only data, except the explicitly admitted pinned
; paired twelve-byte BDA queries; all other execution needs its own contract.
; V2_ROM_FILE and V2_FIRMWARE_FILE are explicit builder-owned input paths.
section .text
; AX=physical page, ES=actual already-zero4KiB frame. No I/O or guest entry.
%ifdef V2_TEMPLATE_TRANSLATION
v2_initial_page:
    call far [v2_initial_page_pointer]
    ret
section .translator
v2_initial_page_cold:
%else
v2_initial_page:
%endif
    push ax
    push cx
    push si
    push di
    cld
    or ax, ax
    jz .bda
    cmp ax, 7
    je .boot
    cmp ax, 0feh
    je .rom_low
    cmp ax, 0ffh
    je .rom_high
    ja .done
    cmp ax, 0c0h
    jae .open_bus              ; unmapped upper memory, after direct VGA ROM
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .video
    cmp ax, 0a0h
    jb .done
    cmp ax, 0c0h
    jae .done
    cmp ax, 0b8h
    jb .open_bus
.video:
%endif
    cmp ax, 0b8h
    jb .done
    cmp ax, 0bbh
    ja .done
    xor di, di
    mov ax, 0720h
    mov cx, 2000
    rep stosw                ; remaining96bytes stay zero, as in v1
    xor ax, ax
    mov cx, 48
    rep stosw                ; direct device has no preceding RAM-page zero fill
    jmp .done
.open_bus:
    xor di, di
    mov ax, 0ffffh
    mov cx, 2048
    rep stosw
    jmp .done
.boot:
    mov si, v2_boot_sector
    mov di, 0c00h
    mov cx, 256
    rep movsw
    jmp .done
.rom_low:
%ifdef V2_DEMAND_ROM
    call v2_rom_read_page
    jc .rom_io_failed
%else
    mov si, v2_rom_data
    xor di, di
    mov cx, 2048
%ifdef V2_TEMPLATE_TRANSLATION
    push ds
    push cs
    pop ds
%endif
    rep movsw
%ifdef V2_TEMPLATE_TRANSLATION
    pop ds
%endif
%endif
    mov al, [v2_sectors_per_track]
    mov [es:0fcbh], al
    jmp .done
.rom_high:
%ifdef V2_DEMAND_ROM
    call v2_rom_read_page
    jc .rom_io_failed
%else
    mov si, v2_rom_data+4096
    xor di, di
    mov cx, 2048
%ifdef V2_TEMPLATE_TRANSLATION
    push ds
    push cs
    pop ds
%endif
    rep movsw
%ifdef V2_TEMPLATE_TRANSLATION
    pop ds
%endif
%endif
    mov si, v2_disk_rom
    mov di, 0e00h
    mov cx, 23
    rep movsb
    mov si, v2_video_rom
    mov di, 0e20h
    mov cx, 9
    rep movsb
    mov si, v2_memory_rom
    mov di, 0e40h
    mov cx, 23
    rep movsb
%ifdef MZ_LAYOUT_ENABLED
    ; Four immutable diskette parameter tables. UI media changes select a
    ; table; they never patch guest RAM/ROM or a utility to fake a disk swap.
    mov si, v2_rom_diskette_table
    mov di, 0f40h
    mov cx, 11
%ifdef V2_TEMPLATE_TRANSLATION
    push ds
    push cs
    pop ds
%endif
    rep movsb
%ifdef V2_TEMPLATE_TRANSLATION
    pop ds
%endif
    mov byte [es:0f44h], 9
    mov si, v2_rom_diskette_table
    mov di, 0f50h
    mov cx, 11
%ifdef V2_TEMPLATE_TRANSLATION
    push ds
    push cs
    pop ds
%endif
    rep movsb
%ifdef V2_TEMPLATE_TRANSLATION
    pop ds
%endif
    mov byte [es:0f54h], 15
    mov si, v2_rom_diskette_table
    mov di, 0f60h
    mov cx, 11
%ifdef V2_TEMPLATE_TRANSLATION
    push ds
    push cs
    pop ds
%endif
    rep movsb
%ifdef V2_TEMPLATE_TRANSLATION
    pop ds
%endif
    mov byte [es:0f64h], 9
    mov si, v2_rom_diskette_table
    mov di, 0f70h
    mov cx, 11
%ifdef V2_TEMPLATE_TRANSLATION
    push ds
    push cs
    pop ds
%endif
    rep movsb
%ifdef V2_TEMPLATE_TRANSLATION
    pop ds
%endif
    mov byte [es:0f74h], 18
%endif
    mov si, v2_timer_rom
    mov di, 0f00h
    mov cx, 59
    rep movsb
    mov byte [es:0f80h], 0cfh
    mov si, v2_keyboard_rom
    mov di, 0f90h
    mov cx, 31
    rep movsb
    mov si, v2_keyboard_irq_rom
    mov di, 0fb0h
    mov cx, 9
    rep movsb
    mov byte [es:0ffeh], 0feh ; selected XT identity, not a CPU downgrade
    jmp .done
.bda:
    mov si, v2_rom_vector_table
    xor di, di
    mov cx, 31
%ifdef V2_TEMPLATE_TRANSLATION
    push ds
    push cs
    pop ds
%endif
.vector:
    lodsw
    call v2_relocate_vector
    stosw
    mov ax, 0f000h
    stosw
    loop .vector
%ifdef V2_TEMPLATE_TRANSLATION
    pop ds
%endif
    mov word [es:20h], 0ff00h
    mov word [es:22h], 0f000h
    mov word [es:24h], 0ffb0h
    mov word [es:26h], 0f000h
    mov word [es:40h], 0fe20h
    mov word [es:42h], 0f000h
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .video_vector_ready
    mov word [es:40h], 0f065h   ; pinned GLaBIOS INT 10h, INT 1Dh stays original
.video_vector_ready:
%endif
    mov word [es:4ch], 0fe00h
    mov word [es:4eh], 0f000h
    mov word [es:54h], 0fe40h
    mov word [es:56h], 0f000h
    mov word [es:58h], 0ff90h
    mov word [es:5ah], 0f000h
    mov word [es:70h], 0ff80h
    mov word [es:72h], 0f000h
%ifdef MZ_LAYOUT_ENABLED
    ; The AT POST gives this unused vector a ROM return target. Keep the
    ; standalone profile's real-mode debugger notification callable before
    ; any debugger installs its own vector. Guest IVT writes are ordinary RAM.
    mov word [es:68h*4], 0ff80h
    mov word [es:68h*4+2], 0f000h
%endif
    mov ax, [v2_boot_equipment]
    mov [es:0410h], ax
    mov ax, [v2_conventional_kib]
    mov [es:0413h], ax
    mov word [es:041ah], 1eh
    mov word [es:041ch], 1eh
    mov word [es:0449h], 5003h
    mov word [es:044ch], 1000h
    mov word [es:0460h], 0607h
    mov word [es:0463h], 03d4h
    mov byte [es:0465h], 29h
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .display_bda_ready
    mov byte [es:0466h], 30h
    mov word [es:04eah], 0b800h ; GLaBIOS video segment for text before first mode set
.display_bda_ready:
%endif
%ifdef MZ_LAYOUT_ENABLED
    mov al, [v2_hdd_count]
    mov [es:0475h], al
%endif
%ifndef V2_CGA_PRESENTATION
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    jne .done
%endif
    cmp word [v2_vga_rom_end], 0
    je .done
    ; Adapter POST state only. Never copy outer DOS vectors or arbitrary
    ; host RAM. Keep owned guest INT10/keyboard/disk/timer entries unchanged.
    ; The IBM VGA INT10 entry chains INT6D; font/parameter pointers are ROM.
    push ds
    xor ax, ax
    mov ds, ax
%macro V2_VGA_POST_VECTOR 1
    mov ax, [%1+2]
    cmp ax, 0f000h
    je %%copy
    cmp ax, 0c000h
    jb %%skip
    cmp ax, 0c800h
    jae %%skip
%%copy:
    mov [es:%1+2], ax
    mov ax, [%1]
    mov [es:%1], ax
%%skip:
%endmacro
    V2_VGA_POST_VECTOR 1b4h
    V2_VGA_POST_VECTOR 108h
    V2_VGA_POST_VECTOR 10ch
    V2_VGA_POST_VECTOR 7ch
%unmacro V2_VGA_POST_VECTOR 1
    mov si, 484h
    mov di, si
    mov cx, 20                  ; VGA rows/font/options/save-pointer bytes
    rep movsw
    pop ds
%endif
.done:
    pop di
    pop si
    pop cx
    pop ax
    clc
%ifdef V2_TEMPLATE_TRANSLATION
    retf
%else
    ret
%endif
%ifdef V2_DEMAND_ROM
.rom_io_failed:
    pop di
    pop si
    pop cx
    add sp, 2                   ; return the real DOS error in AX
    stc
    ret
%endif

; Original vectors colliding with owned code must not execute unrelated bytes.
v2_relocate_vector:
%ifdef MZ_LAYOUT_ENABLED
    cmp ax, 0ff40h
    jb .before_media
    cmp ax, 0ff80h
    jb .frontier
.before_media:
%endif
    cmp ax, 0fe40h
    jb .before_memory
    cmp ax, 0fe57h
    jb .frontier
.before_memory:
    cmp ax, 0fe00h
    jb .done
    cmp ax, 0fe17h
    jb .frontier
    cmp ax, 0fe20h
    jb .done
    cmp ax, 0fe29h
    jb .frontier
    cmp ax, 0ff00h
    jb .done
    cmp ax, 0ff3bh
    jb .frontier
    cmp ax, 0ff80h
    je .frontier
    cmp ax, 0ff90h
    jb .done
    cmp ax, 0ffafh
    jb .frontier
    cmp ax, 0ffb0h
    jb .done
    cmp ax, 0ffb9h
    jae .done
.frontier:
    mov ax, 0ffd0h
.done:
    ret

section .data
v2_boot_equipment dw 0021h  ; current v1-matched virtual text platform
v2_conventional_kib dw 640
v2_sectors_per_track db 9
%ifdef V2_TEMPLATE_TRANSLATION
section .translator
%endif
%ifdef V2_DEMAND_ROM
%ifdef V2_EXTERNAL_ROM
section .bss
v2_rom_diskette_table resb 11
v2_rom_mode_table resb 16
v2_rom_vector_table resb 62
%else
v2_rom_diskette_table: incbin V2_ROM_FILE,0fc7h,11
v2_rom_mode_table: incbin V2_ROM_FILE,10b4h,16
v2_rom_vector_table: incbin V2_ROM_FILE,1ee3h,62
%endif
%include "src/v2/rom_overlay.inc"
%else
v2_rom_data:
incbin V2_ROM_FILE
v2_rom_diskette_table equ v2_rom_data+0fc7h
v2_rom_mode_table equ v2_rom_data+10b4h
v2_rom_vector_table equ v2_rom_data+1ee3h
%endif
section .data
%ifdef V2_TEMPLATE_TRANSLATION
v2_initial_page_pointer dw v2_initial_page_cold,0
%endif
v2_disk_rom:
incbin V2_FIRMWARE_FILE,0,23
v2_video_rom:
incbin V2_FIRMWARE_FILE,20h,9
v2_memory_rom:
incbin V2_FIRMWARE_FILE,40h,23
v2_timer_rom:
incbin V2_FIRMWARE_FILE,100h,59
v2_keyboard_rom:
incbin V2_FIRMWARE_FILE,190h,31
v2_keyboard_irq_rom:
incbin V2_FIRMWARE_FILE,1b0h,9
section .bss
v2_boot_sector resb 512
