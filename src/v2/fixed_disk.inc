; W1 disk-image inventory. Native DOS file ownership,not RAM backing.
; HDD0 uses 4x32 CHS through 64 MiB and 16x63 above it by default.
; HDD0_CHS declares an existing image's exact cylinder, head, sector counts.
; The file has no reserved controller diagnostic cylinder. All file sectors
; belong to the declared logical geometry. IBM1985 API register contract is
; documented separately from its physical-controller implementation.
section .devices
%ifdef V2_STARTUP_OVERLAP
section .startup
%endif
%ifdef V2_EXTERNAL_ROM
%include "src/v2/scratch_notice.inc"
%endif
v2_fixed_load:
%ifdef V2_EXTERNAL_ROM
    call v2_scratch_notice
%endif
    mov dx, v2_config_name
    mov ax, 3d00h
    int 21h
    cld
    jc .missing
    mov [v2_config_handle], ax
    mov bx, ax
    xor cx, cx
    xor dx, dx
    mov ax, 4202h
    int 21h
    cld
    jc .done
    or dx, dx
    jnz .bad
    cmp ax, 1023
    ja .bad
    mov [v2_config_length], ax
    mov bx, [v2_config_handle]
    xor cx, cx
    xor dx, dx
    mov ax, 4200h
    int 21h
    cld
    jc .done
    or ax, dx
    jnz .bad
    mov bx, [v2_config_handle]
    mov cx, [v2_config_length]
    mov dx, v2_config_buffer
    mov ah, 3fh
    int 21h
    cld
    jc .done
    cmp ax, [v2_config_length]
    jne .short
    mov bx, ax
    mov cx, ax
    mov si, v2_config_buffer
    jcxz .text_checked
.text_check:
    cmp byte [si], 0             ; embedded terminators cannot hide a bad tail
    je .bad
    inc si
    loop .text_check
.text_checked:
    mov byte [v2_config_buffer+bx], 0
    mov bx, [v2_config_handle]
    mov ah, 3eh
    int 21h
    cld
    jc .done
    mov word [v2_config_handle], 0ffffh
    mov si, v2_config_buffer
.line:
    mov al, [si]
    or al, al
    jz .parsed
    cmp al, ' '
    je .skip
    cmp al, 9
    je .skip
    cmp al, 13
    je .skip
    cmp al, 10
    je .skip
    cmp al, ';'
    je .comment
    mov di, v2_config_ram_key
    call .match
    jnc .ram
    mov di, v2_config_hdd_key
    call .match
    jc .geometry_key
    cmp byte [v2_hdd_name], 0
    jne .bad                    ; duplicate binding is not a silent overwrite
    mov di, v2_hdd_name
    jmp .path_start
.geometry_key:
    mov di, v2_config_hdd_geometry_key
    call .match
    jc .folder_key
    cmp word [v2_hdd_cylinders], 0
    jne .bad
    call .positive_decimal
    jc .bad
    mov [v2_hdd_cylinders], ax
    cmp byte [si], ','
    jne .bad
    inc si
    call .positive_decimal
    jc .bad
    cmp ax, 16
    ja .bad
    mov [v2_hdd_heads], al
    cmp byte [si], ','
    jne .bad
    inc si
    call .positive_decimal
    jc .bad
    cmp ax, 63
    ja .bad
    mov [v2_hdd_sectors_per_track], al
    jmp .value_tail
.folder_key:
    mov di, v2_config_folder_key
    call .match
    jc .uart_key
    cmp byte [v2_config_folder_seen], 0
    jne .bad
    mov byte [v2_config_folder_seen], 1
    mov di, v2_floppy_folder
.path_start:
    call .spaces
    mov [v2_config_path_start], di
    mov cx, 127
.path:
    mov al, [si]
    or al, al
    jz .path_end
    cmp al, 13
    je .path_end
    cmp al, 10
    je .path_end
    cmp al, ';'
    je .path_end
    cmp al, 32
    jb .bad
    cmp al, 127
    jae .bad
    or cx, cx
    jz .bad
    mov [di], al
    inc di
    inc si
    dec cx
    jmp .path
.path_end:
    cmp di, [v2_config_path_start]
    je .bad
.trim:
    cmp byte [di-1], ' '
    jne .terminated
    dec di
    cmp di, [v2_config_path_start]
    je .bad
    jmp .trim
.terminated:
    mov byte [di], 0
    jmp .comment
.uart_key:
    mov di, v2_config_uart_key
    call .match
    jc .mouse_host_key
    cmp byte [v2_config_uart_seen], 0
    jne .bad
    mov byte [v2_config_uart_seen], 1
    call .spaces
    mov di, v2_config_uart_value
    call .match
    jnc .uart_enabled
    mov di, v2_config_uart_mouse
    call .match
    jnc .mouse_enabled
    mov di, v2_config_uart_none
    call .match
    jc .bad
    mov byte [v2_uart_binding], 0
    jmp .value_tail
.uart_enabled:
    mov byte [v2_uart_binding], 1
    jmp .value_tail
.mouse_enabled:
    mov byte [v2_uart_binding], 2
    jmp .value_tail
.mouse_host_key:
    mov di, v2_config_mouse_host_key
    call .match
    jc .readout_key
    cmp byte [v2_config_mouse_host_seen], 0
    jne .bad
    mov byte [v2_config_mouse_host_seen], 1
    call .spaces
    mov di, v2_config_mouse_host_int33
    call .match
    jnc .host_int33
    mov di, v2_config_uart_none
    call .match
    jc .bad
    mov byte [v2_mouse_host_binding], 0
    jmp .value_tail
.host_int33:
    mov byte [v2_mouse_host_binding], 1
    jmp .value_tail
.readout_key:
    mov di, v2_config_readout_key
    call .match
    jc .unknown_key
    cmp byte [v2_config_readout_seen], 0
    jne .bad
    mov byte [v2_config_readout_seen], 1
    call .spaces
    mov di, v2_config_on
    call .match
    jnc .value_tail
    mov di, v2_config_off
    call .match
    jc .bad
    mov byte [v2_readout_enabled], 0
    jmp .value_tail
.ram:
    cmp byte [v2_config_ram_seen], 0
    jne .bad
    mov byte [v2_config_ram_seen], 1
    call .spaces
    mov al, [si]
    cmp al, '1'
    jb .bad
    cmp al, '8'
    ja .bad
    sub al, '0'
    xor ah, ah
    mov dx, ax
%rep 4
    shl dx, 1
%endrep
    mov [v2_ram_limit_hi], dx
    dec ax
%rep 10
    shl ax, 1
%endrep
    mov [v2_extended_kib], ax
    inc si
.value_tail:
    call .spaces
    mov al, [si]
    or al, al
    jz .parsed
    cmp al, 13
    je .line
    cmp al, 10
    je .line
    cmp al, ';'
    jne .bad
.comment:
    mov al, [si]
    or al, al
    jz .parsed
    cmp al, 13
    je .line
    cmp al, 10
    je .line
    inc si
    jmp .comment
.skip:
    inc si
    jmp .line
.parsed:
    cmp byte [v2_mouse_host_binding], 0
    je .binding_valid
    cmp byte [v2_uart_binding], 2
    jne .bad
.binding_valid:
    cmp byte [v2_hdd_name], 0
    jne .open_disk
    cmp word [v2_hdd_cylinders], 0
    je .success
    jmp .bad
.open_disk:
    mov dx, v2_hdd_name
    mov ax, 3d02h              ; configured disk is genuinely writable
    int 21h
    cld
    jc .done
    mov [v2_hdd_handle], ax
    mov byte [v2_fixed_position_valid], 0
    mov bx, ax
    xor cx, cx
    xor dx, dx
    mov ax, 4202h
    int 21h
    cld
    jc .done
    cmp word [v2_hdd_cylinders], 0
    jne .explicit_geometry
    cmp dx, 1024
    ja .large_geometry
    or ax, ax                  ; legacy cylinder is 65536 bytes
    jnz .bad
    or dx, dx
    jz .bad
    mov [v2_hdd_cylinders], dx
    mov byte [v2_hdd_heads], 4
    mov byte [v2_hdd_sectors_per_track], 32
    jmp .publish_size
.large_geometry:
    cmp dx, 1f80h              ; 1024 * 16 * 63 sectors = 504 MiB
    ja .bad
    test ax, 511
    jnz .bad
    mov si, ax
    mov di, dx
%rep 9
    shr dx, 1
    rcr ax, 1
%endrep
    mov cx, 16*63
    div cx
    or dx, dx
    jnz .bad
    cmp ax, 1024
    ja .bad
    mov [v2_hdd_cylinders], ax
    mov byte [v2_hdd_heads], 16
    mov byte [v2_hdd_sectors_per_track], 63
    mov ax, si
    mov dx, di
    jmp .publish_size
.explicit_geometry:
    mov si, ax
    mov di, dx
    mov al, [v2_hdd_heads]
    mul byte [v2_hdd_sectors_per_track]
    mul word [v2_hdd_cylinders]
%rep 9
    shl ax, 1
    rcl dx, 1
%endrep
    cmp ax, si
    jne .bad
    cmp dx, di
    jne .bad
.publish_size:
    mov [v2_hdd_length], ax
    mov [v2_hdd_length+2], dx
%rep 9
    shr dx, 1
    rcr ax, 1
%endrep
    mov [v2_hdd_sectors], ax
    mov [v2_hdd_sectors+2], dx
    mov byte [v2_hdd_count], 1
.success:
    clc
.done:
    retf
.missing:
    cmp ax, 2
    je .success
    cmp ax, 3
    je .success
    stc                        ; access/IO errors are not missing config
    retf
.short:
    mov ax, 0ff02h
    stc
    retf
.unknown_key:
    ; SI still points at the unknown key. Count physical text lines and
    ; treat a CR/LF pair as one separator, including inside comments.
    mov bx, v2_config_buffer
    mov ax, 1
.count_lines:
    cmp bx, si
    jae .line_number
    mov dl, [bx]
    inc bx
    cmp dl, 13
    jne .check_lf
    cmp byte [bx], 10
    jne .another_line
    inc bx
    jmp short .another_line
.check_lf:
    cmp dl, 10
    jne .count_lines
.another_line:
    inc ax
    jmp short .count_lines
.line_number:
    xor cx, cx
    mov bx, 10
.decimal:
    xor dx, dx
    div bx
    push dx
    inc cx
    or ax, ax
    jnz .decimal
    mov di, v2_config_line_digits
.emit_digit:
    pop ax
    add al, '0'
    mov [di], al
    inc di
    loop .emit_digit
    mov word [di], 0a0dh
    mov byte [di+2], '$'
    mov word [v2_exit_hint], v2_unknown_config
.bad:
    mov ax, 0ff03h
    stc
    retf

; SI advances to the first nonspace after a value in 1..1024.
.positive_decimal:
    call .spaces
    xor ax, ax
.digit:
    mov bl, [si]
    sub bl, '0'
    cmp bl, 9
    ja .number_end
    mov dx, ax
    shl ax, 1
%rep 3
    shl dx, 1
%endrep
    add ax, dx
    xor bh, bh
    add ax, bx
    cmp ax, 1024
    ja .number_bad
    inc si
    jmp .digit
.number_end:
    or ax, ax
    jz .number_bad
    call .spaces
    clc
    ret
.number_bad:
    stc
    ret
%macro V2_CONFIG_PARSER_PRIMITIVES 0
.spaces:
    cmp byte [si], ' '
    je .space
    cmp byte [si], 9
    jne .space_done
.space:
    inc si
    jmp .spaces
.space_done:
    ret
; Match a case-insensitive key; failure restores the original cursor.
.match:
    push si
    push di
.key:
    cmp byte [di], 0
    je .matched
    mov al, [si]
    cmp al, 'a'
    jb .upper
    cmp al, 'z'
    ja .upper
    sub al, 32
.upper:
    cmp al, [di]
    jne .not_matched
    inc si
    inc di
    jmp .key
.matched:
    pop di
    add sp, 2
    clc
    ret
.not_matched:
    pop di
    pop si
    stc
    ret
%endmacro
V2_CONFIG_PARSER_PRIMITIVES

section .devices
v2_fixed_finish:
    mov word [v2_fixed_cleanup_error], 0
    mov bx, [v2_media_candidate]
    cmp bx, 0ffffh
    je .newdisk
    mov ah, 3eh
    int 21h
    cld
    jc .media_failed
    mov word [v2_media_candidate], 0ffffh
    jmp .newdisk
.media_failed:
    call .remember
.newdisk:
    mov bx, [v2_newdisk_handle]
    cmp bx, 0ffffh
    je .newdisk_closed
    mov ah, 3eh
    int 21h
    cld
    jc .newdisk_failed
    mov word [v2_newdisk_handle], 0ffffh
.newdisk_closed:
    ; Only an exclusive create followed by a failed write, commit or close
    ; sets this error. Never unlink an open handle or a preexisting file.
    cmp word [v2_newdisk_error], 0
    je .config
    mov dx, v2_newdisk_name
    mov ah, 41h
    int 21h
    cld
    jnc .config
.newdisk_failed:
    call .remember
.config:
    mov bx, [v2_config_handle]
    cmp bx, 0ffffh
    je .hdd
    mov ah, 3eh
    int 21h
    cld
    jc .config_failed
    mov word [v2_config_handle], 0ffffh
    jmp .hdd
.config_failed:
    call .remember
.hdd:
    mov bx, [v2_hdd_handle]
    cmp bx, 0ffffh
    je .result
    cmp byte [v2_hdd_dirty], 0
    je .close
    mov ah, 68h
    int 21h
    cld
    jc .commit_failed
    mov byte [v2_hdd_dirty], 0
    jmp .close
.commit_failed:
    call .remember
.close:
    mov bx, [v2_hdd_handle]
    mov byte [v2_fixed_position_valid], 0
    mov ah, 3eh
    int 21h
    cld
    jc .close_failed
    mov word [v2_hdd_handle], 0ffffh
    jmp .result
.close_failed:
    call .remember
.result:
    mov ax, [v2_fixed_cleanup_error]
    or ax, ax
    jz .clean
    stc
    retf
.clean:
    clc
    retf
.remember:
    cmp word [v2_fixed_cleanup_error], 0
    jne .remembered
    mov [v2_fixed_cleanup_error], ax
.remembered:
    ret

; Entry after the existing checked real/VM owned-firmware admission.
v2_fixed_service:
    mov byte [v2_fixed_action], 0
    cmp byte [v2_regs+8], 80h
    jne .absent
    cmp byte [v2_hdd_count], 1
    jne .absent
    cmp byte [v2_regs+1], 0
    je .ready
    cmp byte [v2_regs+1], 10h
    je .ready
    cmp byte [v2_regs+1], 8
    je .parameters
    cmp byte [v2_regs+1], 15h
    je .type
    mov al, [v2_regs+1]
    cmp al, 9                   ; initialized at config load, geometry stays fixed
    je .ready
    cmp al, 0dh                 ; alternate reset
    je .ready
    cmp al, 11h                 ; recalibrate
    je .ready
    cmp al, 14h                 ; controller self-test
    je .ready
    cmp al, 0ch                 ; validate seek CH, CL[7:6] and DH
    je v2_fixed_transfer
    cmp al, 2
    jb v2_fixed_transfer.bad_command
    cmp al, 4
    ja v2_fixed_transfer.bad_command
    jmp v2_fixed_transfer
.ready:
    xor al, al
    call .status_store
    jc .native
    mov byte [v2_regs+1], 0
    jmp .success
.parameters:
    xor al, al
    call .status_store
    jc .native
    mov ax, [v2_hdd_cylinders]
    dec ax
    mov ch, al
    mov cl, ah
    and cl, 3
%rep 6
    shl cl, 1
%endrep
    or cl, [v2_hdd_sectors_per_track]
    mov [v2_regs+4], cx
    mov al, [v2_hdd_heads]
    dec al
    mov byte [v2_regs+9], al
    mov byte [v2_regs+8], 1    ; one acknowledging disk
    mov word [v2_regs], 0
    jmp .success
.type:
    xor al, al
    call .status_store
    jc .native
    mov ax, [v2_hdd_sectors+2]
    mov dx, [v2_hdd_sectors]
    mov [v2_regs+4], ax
    mov [v2_regs+8], dx
    mov word [v2_regs], 0300h
.success:
    and word [v2_eflags], 0fffeh
    clc
    retf
.absent:
    cmp byte [v2_regs+1], 15h
    jne .missing
    xor al, al
    call .status_store
    jc .native
    mov word [v2_regs], 0
    mov word [v2_regs+4], 0
    mov word [v2_regs+8], 0
    jmp .success
.missing:
    mov al, 1
    call .status_store
    jc .native
    mov byte [v2_regs+1], 1
    or word [v2_eflags], 1
    clc
    retf

.native:
    stc
    retf
.status_store:
    mov byte [v2_fixed_callback_command], 0
    call far [v2_fixed_callback_pointer]
    ret

%include "src/v2/fixed_transfer.inc"
%ifdef V2_EXTERNAL_ROM
%include "src/v2/settings_overlay.inc"
%endif
%include "src/v2/command.inc"
%include "src/v2/media.inc"
%include "src/v2/host_ui.inc"
v2_fixed_devices_end:

section .text
v2_bios_fixed_disk:
    mov word [v2_disk_status_address], 474h
    cmp byte [v2_regs+8], 80h
    jne .worker
    cmp byte [v2_regs+1], 1
    je v2_disk_read_status
.worker:
    call far [v2_fixed_service_pointer]
    jc v2_disk_native_error
    cmp byte [v2_fixed_action], 0
    jne v2_disk_frontier
    jmp v2_disk_returned

; Far bridge into the existing CPU/provider layer. Only the device worker
; uses it;no hot instruction route,supervisor override or guest-state patch.
v2_fixed_callback:
    cmp byte [v2_fixed_callback_command], 0
    je .status
    cmp byte [v2_fixed_callback_command], 1
    je .write_bus
    cmp byte [v2_fixed_callback_command], 2
    je .read_bus
    cmp byte [v2_fixed_callback_command], 3
    je .copy_to_guest
    cmp byte [v2_fixed_callback_command], 4
    je .copy_from_guest
    cmp byte [v2_fixed_callback_command], 6
    je .read_batch
    call v2_scalar_clear
    mov word [v2_segment_frames], 0
    mov word [v2_segment_page_keys], 0ffffh
    mov word [v2_segment_references], 0
    clc
    retf
.read_batch:
    call v2_disk_read_batch
    retf
.status:
    call v2_disk_status_store
    retf
.write_bus:
    call v2_disk_bus_write
    retf
.read_bus:
    xor bx, bx
    call v2_translate_linear
.done:
    retf
.copy_to_guest:
    call v2_disk_prepare
    jc .done
    V2_DISK_PUBLISH_BUFFER
    clc
    retf
.copy_from_guest:
    mov [v2_fixed_write_segment], ds
    mov word [v2_fixed_write_offset], v2_disk_buffer
    mov ax, [v2_disk_address]
    mov dx, [v2_disk_address+2]
    mov [v2_fixed_copy_address], ax
    mov [v2_fixed_copy_address+2], dx
    mov ax, [v2_disk_io_count]
    mov [v2_fixed_copy_left], ax
    mov word [v2_fixed_buffer_offset], v2_disk_buffer
.read_part:
    mov ax, [v2_fixed_copy_address]
    mov dx, [v2_fixed_copy_address+2]
    call .read_bus_near
    jc .done
    call v2_resolve_ram
    jc .done
    mov cx, si
    neg cx
    add cx, 4096
    cmp cx, [v2_fixed_copy_left]
    jb .length
    mov cx, [v2_fixed_copy_left]
    cmp word [v2_fixed_buffer_offset], v2_disk_buffer
    jne .length
    mov ax, es
    cmp ax, 0a000h
    jae .length                 ; stage device reads before calling host DOS
    mov [v2_fixed_write_segment], es
    mov [v2_fixed_write_offset], si
    clc                         ; no allocating/nested guest call before write
    retf
.length:
    V2_NOTE_VGA_READ si,cx
    sub [v2_fixed_copy_left], cx
    add [v2_fixed_copy_address], cx
    adc word [v2_fixed_copy_address+2], 0
    mov di, [v2_fixed_buffer_offset]
    add [v2_fixed_buffer_offset], cx
    push ds
    mov ax, es
    push ds
    pop es
    mov ds, ax
    cld
    rep movsb
    pop ds
    cmp word [v2_fixed_copy_left], 0
    jne .read_part
    clc
    retf
.read_bus_near:
    xor bx, bx
    call v2_translate_linear
    ret

section .data
v2_fixed_layout db 'V2FD0001'
    dw v2_fixed_devices_end,V2_DEVICE_PARAS
v2_fixed_load_pointer dw v2_fixed_load,0
v2_fixed_finish_pointer dw v2_fixed_finish,0
v2_fixed_service_pointer dw v2_fixed_service,0
v2_fixed_callback_pointer dw v2_fixed_callback,0
v2_config_name db 'XT386.CFG',0
v2_config_ram_key db 'RAM_MB=',0
v2_config_hdd_key db 'HDD0=',0
v2_config_hdd_geometry_key db 'HDD0_CHS=',0
v2_config_folder_key db 'FLOPPY_DIR=',0
v2_config_uart_key db 'COM1=',0
v2_config_uart_value db 'UART',0
v2_config_uart_none db 'NONE',0
v2_config_uart_mouse db 'MOUSE',0
v2_config_mouse_host_key db 'MOUSE_HOST=',0
v2_config_mouse_host_int33 db 'INT33',0
v2_config_readout_key db 'READOUT=',0
v2_config_on db 'ON',0
v2_config_off db 'OFF',0
v2_unknown_config db 'Check XT386.CFG. Unknown setting on line '
v2_config_line_digits db '0000',13,10,'$'
v2_readout_enabled db 1
v2_floppy_folder db '.',0
    times 126 db 0
v2_config_handle dw 0ffffh
v2_hdd_handle dw 0ffffh
section .bss
v2_fixed_action resb 1
v2_fixed_callback_command resb 1
v2_fixed_copy_address resd 1
v2_fixed_copy_left resw 1
v2_fixed_buffer_offset resw 1
v2_config_length resw 1
v2_config_path_start resw 1
v2_config_ram_seen resb 1
v2_config_folder_seen resb 1
v2_config_uart_seen resb 1
v2_config_mouse_host_seen resb 1
v2_config_readout_seen resb 1
v2_fixed_cleanup_error resw 1
v2_hdd_cylinders resw 1
v2_hdd_heads resb 1
v2_hdd_sectors_per_track resb 1
v2_hdd_length resd 1
v2_hdd_sectors resd 1
v2_hdd_count resb 1
v2_hdd_dirty resb 1
v2_hdd_name resb 128
; The config is completely parsed before the first disk transfer. Its
; paths are copied into their persistent slots before this buffer is reused.
v2_config_buffer equ v2_disk_buffer
