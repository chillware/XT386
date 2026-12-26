; One-time native DOS image creation. Runs before guest/config/frame/scratch
; setup. DOS exclusive create never truncates a foreign file. Every image
; byte is explicitly written zero;seek-created holes are not a blank disk.
%ifdef V2_STARTUP_OVERLAP
section .startup
%define V2_COMMAND_SPACES v2_fixed_load.spaces
%define V2_COMMAND_MATCH v2_fixed_load.match
%else
section .devices
%define V2_COMMAND_SPACES v2_fixed_load.spaces
%define V2_COMMAND_MATCH v2_fixed_load.match
%endif
v2_command:
    mov es, [v2_psp]
    xor cx, cx
    mov cl, [es:80h]
    mov si, 81h
    mov di, v2_config_buffer
    or cx, cx
    jz .normal
.copy:
    mov al, [es:si]
    cmp al, 32
    jb .bad
    mov [di], al
    inc si
    inc di
    loop .copy
    mov byte [di], 0
    mov si, v2_config_buffer
    call V2_COMMAND_SPACES
    cmp byte [si], '/'
    jne .normal
    mov di, v2_verbose_key
    call V2_COMMAND_MATCH
    jc .command
    cmp byte [si], 0
    je .verbose
    cmp byte [si], ' '
    jne .bad
.verbose:
    mov byte [v2_verbose], 1
    call V2_COMMAND_SPACES
    ; The floppy opener also reads the PSP. Pass it the remaining tail.
    push si
    mov di, 81h
    xor cx, cx
.remaining:
    lodsb
    or al, al
    jz .tail_end
    stosb
    inc cx
    jmp .remaining
.tail_end:
    mov byte [es:di], 13
    mov [es:80h], cl
    pop si
    cmp byte [si], '/'
    jne .normal
.command:
    mov di, v2_newdisk_key
    call V2_COMMAND_MATCH
    jc .bad
    mov word [v2_exit_hint], v2_newdisk_usage
    cmp byte [si], ' '
    jne .bad
    call V2_COMMAND_SPACES
    mov di, v2_newdisk_name
    mov cx, 127
.name:
    mov al, [si]
    or al, al
    jz .bad
    cmp al, ' '
    je .name_end
    cmp al, '*'
    je .bad
    cmp al, '?'
    je .bad
    or cx, cx
    jz .bad
    mov [di], al
    inc di
    inc si
    dec cx
    jmp .name
.name_end:
    cmp di, v2_newdisk_name
    je .bad
    mov byte [di], 0
    call V2_COMMAND_SPACES
    xor ax, ax
    xor cx, cx
.size:
    xor dx, dx
    mov dl, [si]
    cmp dl, '0'
    jb .size_end
    cmp dl, '9'
    ja .size_end
    sub dl, '0'
    mov bx, ax
    shl ax, 1
    shl bx, 1
    shl bx, 1
    shl bx, 1
    add ax, bx
    add ax, dx
    cmp ax, 504
    ja .bad
    inc cx
    inc si
    jmp .size
.size_end:
    or cx, cx
    jz .bad
    or ax, ax
    jz .bad
    call V2_COMMAND_SPACES
    cmp byte [si], 0
    jne .bad
    cmp ax, 64
    jbe .size_valid
    ; Whole-MiB sizes in the 16x63 format are multiples of 63 MiB.
    mov bx, ax
    xor dx, dx
    mov cx, 63
    div cx
    or dx, dx
    jnz .bad
    mov ax, bx
.size_valid:
    mov word [v2_exit_hint], 0
    mov bx, 256                ; MiB*256 writes of4096bytes
    mul bx
    mov [v2_newdisk_blocks], ax
    mov [v2_newdisk_blocks+2], dx
    mov dx, v2_newdisk_name
    xor cx, cx
    mov ax, 5b00h
    int 21h
    cld
    jc .failed
    mov [v2_newdisk_handle], ax
    push ds
    pop es
    xor ax, ax
    mov di, v2_disk_buffer
    mov cx, 2048
    rep stosw
.write:
    mov bx, [v2_newdisk_handle]
    mov dx, v2_disk_buffer
    mov cx, 4096
    mov ah, 40h
    int 21h
    cld
    jc .remember
    cmp ax, 4096
    jne .short
    sub word [v2_newdisk_blocks], 1
    sbb word [v2_newdisk_blocks+2], 0
    mov ax, [v2_newdisk_blocks]
    or ax, [v2_newdisk_blocks+2]
    jnz .write
    mov bx, [v2_newdisk_handle]
    mov ah, 68h
    int 21h
    cld
    jc .remember
    jmp .close
.short:
    mov ax, 0ff02h
.remember:
    mov [v2_newdisk_error], ax
.close:
    mov bx, [v2_newdisk_handle]
    mov ah, 3eh
    int 21h
    cld
    jc .close_error
    mov word [v2_newdisk_handle], 0ffffh
    jmp .result
.close_error:
    cmp word [v2_newdisk_error], 0
    jne .result
    mov [v2_newdisk_error], ax
.result:
    mov ax, [v2_newdisk_error]
    or ax, ax
    jnz .failed
    mov word [v2_exit_hint], v2_created_message
    mov al, 1                  ; handled,success,no guest invocation
    clc
    retf
.normal:
    xor ax, ax
    retf
.bad:
    mov ax, 0ff03h
.failed:
    stc
    retf
%undef V2_COMMAND_SPACES
%undef V2_COMMAND_MATCH

section .data
%ifdef V2_STARTUP_OVERLAP
db 'V2ST0001'
dw v2_startup_end - v2_startup_begin
%endif
v2_command_pointer dw v2_command,0
v2_newdisk_handle dw 0ffffh
v2_newdisk_key db '/NEWDISK',0
v2_newdisk_usage db 'Use XT386 /NEWDISK name size. Choose 1-64 MiB or a multiple of 63 up to 504 MiB.',13,10,'$'
section .bss
; /NEWDISK exits before loading any configured hard disk. Reuse its
; pathname buffer, which is still zero before command dispatch.
v2_newdisk_name equ v2_hdd_name
v2_newdisk_blocks resd 1
v2_newdisk_error resw 1
section .devices
