; DOS 3+ supplies the executable path in the environment. Development builds
; read its trailer. The release opens and verifies a read-only sibling ROM.
%ifndef V2_ROM_OFFSET
%define V2_ROM_OFFSET 0
%endif
section .text
%ifdef V2_EXTERNAL_ROM
section .startup
%endif
v2_rom_open:
    mov es, [v2_psp]
    mov dx, [es:2ch]             ; environment segment
    cmp dx, 1
    jbe .invalid
    cmp dx, 0a000h
    jae .invalid
    mov ax, dx
    dec ax
    mov es, ax
    mov al, [es:0]               ; bound all reads by the environment MCB
    cmp al, 'M'
    je .size
    cmp al, 'Z'
    jne .invalid
.size:
    mov cx, [es:3]
    cmp cx, 0800h
    ja .invalid
    mov bx, dx
    add bx, cx
    cmp bx, 0a000h
    ja .invalid
%rep 4
    shl cx, 1
%endrep
    mov es, dx
    xor ax, ax
    xor di, di
    cld
.next:
%ifdef V2_EXTERNAL_ROM
    jcxz .bad_env
%else
    jcxz .invalid
%endif
    repne scasb
    jne .invalid
%ifdef V2_EXTERNAL_ROM
    jcxz .bad_env
%else
    jcxz .invalid
%endif
    scasb
    je .path
    dec di
    inc cx
    jmp .next
%ifdef V2_EXTERNAL_ROM
.bad_env:
    jmp .invalid
%endif
.path:
    cmp cx, 4
    jb .invalid
    cmp word [es:di], 1
    jne .invalid
    add di, 2
    sub cx, 2
    mov dx, di
    cmp byte [es:di], 0
    je .invalid
    repne scasb
    jne .invalid
%ifdef V2_EXTERNAL_ROM
    mov [v2_settings_exe], dx
    mov [v2_settings_exe+2], es
    ; Preserve the EXEC directory and drive, including the final separator.
    mov si, dx
    mov bx, dx
.scan_name:
    mov al, [es:si]
    inc si
    cmp al, 5ch
    je .separator
    cmp al, '/'
    je .separator
    cmp al, ':'
    jne .next_char
.separator:
    mov bx, si
.next_char:
    test al, al
    jnz .scan_name
    mov cx, bx
    sub cx, dx
    cmp cx, 128 - (v2_rom_name_end-v2_rom_name)
    ja .invalid
    mov si, dx
    mov di, v2_input_name
    jcxz .filename
.directory:
    mov al, [es:si]
    inc si
    mov [di], al
    inc di
    loop .directory
.filename:
    push ds
    pop es
    mov si, v2_rom_name
    mov cx, v2_rom_name_end-v2_rom_name
    rep movsb
    mov dx, v2_input_name
%endif
    push ds
    push es
    pop ds
    mov ax, 3d00h
    int 21h
    pop ds
    cld
    jc .failed
    mov [v2_rom_handle], ax
%ifdef V2_EXTERNAL_ROM
    mov bx, ax
    mov bp, 0ffffh               ; running reflected CRC32 in BP:DI
    mov di, bp
    call .read_block
    jc .failed
    push di
    mov si, v2_disk_buffer+0fc7h
    mov di, v2_rom_diskette_table
    mov cx, 11
    rep movsb
    pop di
    call .read_block
    jc .failed
    cmp bp, 0acdah
    jne .invalid
    cmp di, 09fb4h               ; complement of CRC32 5325604Bh
    jne .invalid
    mov si, v2_disk_buffer+0b4h
    mov di, v2_rom_mode_table
    mov cx, 16
    rep movsb
    mov si, v2_disk_buffer+0ee3h
    mov di, v2_rom_vector_table
    mov cx, 62
    rep movsb
    mov dx, v2_disk_buffer
    mov cx, 1
    mov ah, 3fh
    int 21h
    jc .failed
    test ax, ax
    jnz .invalid
    retf
.read_block:
    mov dx, v2_disk_buffer
    mov cx, 4096
    mov ah, 3fh
    int 21h
    jc .block_done
    cmp ax, 4096
    jne .short
    mov cx, ax
    mov si, v2_disk_buffer
.byte:
    lodsb
    xor ah, ah
    xor di, ax
    mov dl, 8
.bit:
    shr bp, 1
    rcr di, 1
    jnc .shifted
    xor bp, 0edb8h
    xor di, 08320h
.shifted:
    dec dl
    jnz .bit
    loop .byte
    clc
.block_done:
    ret
.short:
    stc
    ret
%else
    ret
%endif
.invalid:
    mov ax, 0ff03h
    stc
.failed:
%ifdef V2_EXTERNAL_ROM
    retf
section .text
%else
    ret
%endif

; AL bit 0 selects the FEh or FFh guest page. ES is the uncommitted frame.
; Read directly into it and publish nothing after a failed or short read.
v2_rom_read_page:
    push bx
    push dx
    push es
    mov si, V2_ROM_OFFSET & 0ffffh
    mov di, V2_ROM_OFFSET >> 16
    test al, 1
    jz .seek
    add si, 4096
    adc di, 0
.seek:
    mov bx, [v2_rom_handle]
    mov cx, di
    mov dx, si
    mov ax, 4200h
    int 21h
    cld
    jc .done
    cmp ax, si
    jne .seek_mismatch
    cmp dx, di
    jne .seek_mismatch
    mov bx, [v2_rom_handle]
    mov cx, 4096
    xor dx, dx
    push ds
    push es
    pop ds
    mov ah, 3fh
    int 21h
    pop ds
    cld
    jc .done
    cmp ax, 4096
    je .done
    mov ax, 0ff01h
    stc
    jmp .done
.seek_mismatch:
    mov ax, 0ff02h
    stc
.done:
    pop es
    pop dx
    pop bx
    ret

v2_rom_close:
    mov bx, [v2_rom_handle]
    cmp bx, 0ffffh
    je .closed
    mov ah, 3eh
    int 21h
    cld
    jc .failed
    mov word [v2_rom_handle], 0ffffh
.closed:
    clc
.failed:
    ret

section .data
%ifdef V2_EXTERNAL_ROM
db 'V2RF0001'
v2_rom_open_pointer dw v2_rom_open,0
v2_rom_name db 'GLABIOS.ROM',0
v2_rom_name_end:
v2_rom_required db 'Put the original GLaBIOS 0.4.0 GLABIOS.ROM beside XT386.EXE.',13,10,'$'
%else
db 'V2RO0001'
dd V2_ROM_OFFSET
%endif
v2_rom_handle dw 0ffffh
