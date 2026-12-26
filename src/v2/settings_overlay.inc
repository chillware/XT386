; The discarded startup image contains the settings page. Re-open the DOS
; executable on demand and borrow stack space while the guest is paused.
%ifndef V2_SETTINGS_SUM
%define V2_SETTINGS_SUM 0
%endif
%ifndef V2_REPORT_SUM
%define V2_REPORT_SUM 0
%endif
%define V2_SETTINGS_BYTES (v2_settings_end-v2_settings_page)
%define V2_SETTINGS_FILE (32+16*V2_STARTUP_PARAS+v2_settings_page-v2_startup_begin)
%define V2_REPORT_BYTES (v2_report_end-v2_report_image)
%define V2_REPORT_FILE (32+16*V2_STARTUP_PARAS+v2_report_image-v2_startup_begin)
section .devices
v2_settings_show:
    push bp
    sub sp, V2_SETTINGS_BYTES
    mov bp, sp
    mov cx, (V2_SETTINGS_FILE >> 16)
    mov dx, (V2_SETTINGS_FILE & 0ffffh)
    mov ax, V2_SETTINGS_BYTES
    mov si, strict word V2_SETTINGS_SUM
    mov di, bp
    call v2_overlay_load
    jc .failed
    call v2_ui_clear
    push cs
    call .enter
    xor ah, ah
    int 16h
    jmp short .done
.enter:
    push ss
    push bp
    retf
.failed:
    mov ax, 0e07h
    xor bx, bx
    int 10h
.done:
    add sp, V2_SETTINGS_BYTES
    pop bp
    ret

v2_report_load:
    mov cx, (V2_REPORT_FILE >> 16)
    mov dx, (V2_REPORT_FILE & 0ffffh)
    mov ax, V2_REPORT_BYTES
    mov si, strict word V2_REPORT_SUM
    mov di, v2_report_buffer
    call v2_overlay_load
    retf

; CX:DX file offset, AX byte length, SI check word, DS:DI destination.
; Complete the read and close before using any of the loaded bytes.
v2_overlay_load:
    cmp word [v2_settings_exe+2], 0
    je .failed
    push bp
    push cx
    push dx
    push ax
    push si
    push ds
    lds dx, [v2_settings_exe]
    mov ax, 3d00h
    int 21h
    pop ds
    pop bp
    pop si
    pop dx
    pop cx
    jc .done
    xchg ax, bx
    mov ax, 4200h
    int 21h
    jc .close_bad
    mov dx, di
    mov cx, si
    mov ah, 3fh
    int 21h
    jc .close_bad
    cmp ax, cx
    jne .close_bad
    cld
    mov si, di
    shr cx, 1
    xor dx, dx
.sum:
    lodsw
    add dx, ax
    loop .sum
    cmp dx, bp
    jne .close_bad
    mov ah, 3eh
    int 21h
    jmp short .done
.close_bad:
    mov ah, 3eh
    int 21h
    stc
.done:
    pop bp
    ret
.failed:
    stc
    ret

section .data
v2_report_load_pointer dw v2_report_load,0

section .bss
v2_settings_exe resd 1

section .startup
db 'V2MS0001'
dw V2_SETTINGS_BYTES
v2_settings_page:
    ; BP points to the copied page in SS=DS. Strings travel with the code.
    mov ax, 0b800h
    mov es, ax
    mov ah, 1fh
    xor di, di
    lea si, [bp+.title-v2_settings_page]
    call .puts
    mov di, 320
    lea si, [bp+.ram-v2_settings_page]
    call .puts
    mov al, [v2_ram_limit_hi]
    mov cl, 4
    shr al, cl
    add al, '0'
    stosw
    mov di, 480
    lea si, [bp+.mouse-v2_settings_page]
    call .puts
    mov al, [v2_mouse_host_binding]
    call .toggle
    mov di, 640
    lea si, [bp+.readout-v2_settings_page]
    call .puts
    mov al, [v2_readout_enabled]
    call .toggle
    mov di, 800
    lea si, [bp+.disk-v2_settings_page]
    call .puts
    mov si, v2_hdd_name
    call .puts
    mov di, 1120
    lea si, [bp+.folder-v2_settings_page]
    call .puts
    mov si, v2_floppy_folder
    call .puts
    mov di, 1600
    lea si, [bp+.back-v2_settings_page]
    call .puts
    retf
.toggle:
    lea si, [bp+.off-v2_settings_page]
    or al, al
    jz .puts
    lea si, [bp+.on-v2_settings_page]
.puts:
    lodsb
    or al, al
    jz .done
    stosw
    jmp short .puts
.done:
    ret
.title db 'Settings',0
.ram db 'RAM (MiB) ',0
.mouse db 'Mouse ',0
.readout db 'Speed readout ',0
.disk db 'HDD0 ',0
.folder db 'Floppy folder ',0
.back db 'Press a key to return.',0
.off db 'OFF',0
.on db 'ON',0
times ($-v2_settings_page) % 2 db 0
v2_settings_end:
section .devices
