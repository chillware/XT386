; File-backed fixed-disk CHS transfers. Complete guest buffer permission
; checks precede disk I/O. Keep each transport batch inside a guest page
; when possible. The file is written through and committed once per request.
section .devices
v2_fixed_transfer:
    mov [v2_fixed_operation], al
    cmp al, 0ch
    je .head
    mov al, [v2_regs]
    cmp al, 1
    jb .bad_command
    cmp al, 128
    ja .bad_command
    xor ah, ah
    mov [v2_fixed_sectors_left], ax
.head:
    mov al, [v2_regs+9]
    cmp al, [v2_hdd_heads]
    jae .bad_sector
    mov ax, [v2_regs+4]
    and ax, 00c0h
    shl ax, 1
    shl ax, 1
    mov al, [v2_regs+5]
    cmp ax, [v2_hdd_cylinders]
    jae .bad_sector
    cmp byte [v2_fixed_operation], 0ch
    je v2_fixed_service.ready    ; subsequent I/O positions its own file handle
    xor bx, bx
    mov bl, [v2_hdd_heads]
    mul bx
    mov bl, [v2_regs+9]
    add ax, bx                ; at most 16383 tracks
    mov bl, [v2_hdd_sectors_per_track]
    mov cl, [v2_regs+4]
    and cl, 3fh
    cmp cl, 1
    jb .bad_sector
    cmp cl, bl
    ja .bad_sector
    mul bx                    ; DX:AX = first LBA of the requested track
    xor ch, ch
    dec cx
    add ax, cx
    adc dx, 0
%rep 9
    shl ax, 1
    rcl dx, 1
%endrep
    mov [v2_disk_offset], ax
    mov [v2_disk_offset+2], dx
    ; 128 sectors is a full65536byte request,not a zero-length word.
    mov ax, [v2_fixed_sectors_left]
    xor dx, dx
%rep 9
    shl ax, 1
    rcl dx, 1
%endrep
    mov [v2_fixed_length], ax
    mov [v2_fixed_length+2], dx
    add ax, [v2_disk_offset]
    adc dx, [v2_disk_offset+2]
    cmp dx, [v2_hdd_length+2]
    ja .bad_sector
    jb .extent
    cmp ax, [v2_hdd_length]
    ja .bad_sector
.extent:
    cmp byte [v2_fixed_operation], 4
    je .success                ; raw extent verified, no guest buffer or read
    mov ax, [v2_regs+12]
    xor dx, dx
    add ax, [v2_fixed_length]
    adc dx, [v2_fixed_length+2]
    sub ax, 1
    sbb dx, 0
    cmp dx, [v2_segment_limits+2]
    ja .bad_buffer
    jb .segment
    cmp ax, [v2_segment_limits]
    ja .bad_buffer
.segment:
    mov ax, [v2_regs+12]
    xor dx, dx
    add ax, [v2_segment_bases]
    adc dx, [v2_segment_bases+2]
    jc .bad_buffer
    mov [v2_disk_address], ax
    mov [v2_disk_address+2], dx
    mov [v2_disk_probe], ax
    mov [v2_disk_probe+2], dx
    add ax, [v2_fixed_length]
    adc dx, [v2_fixed_length+2]
    jc .bad_buffer
    mov [v2_fixed_end], ax
    mov [v2_fixed_end+2], dx
    mov byte [v2_fixed_callback_command], 5
    call far [v2_fixed_callback_pointer] ; one request boundary, not every INT21
.preflight:
    mov ax, [v2_disk_probe]
    mov dx, [v2_disk_probe+2]
    mov byte [v2_fixed_callback_command], 1
    cmp byte [v2_fixed_operation], 2
    je .check_page
    mov byte [v2_fixed_callback_command], 2
.check_page:
    call far [v2_fixed_callback_pointer]
    jc .failed                 ; actual paging/provider first cause survives
    mov ax, [v2_disk_probe]
    mov dx, [v2_disk_probe+2]
    and ax, 0f000h
    add ax, 4096
    adc dx, 0
    cmp dx, [v2_fixed_end+2]
    ja .sector
    jb .next_page
    cmp ax, [v2_fixed_end]
    jae .sector
.next_page:
    mov [v2_disk_probe], ax
    mov [v2_disk_probe+2], dx
    jmp .preflight
.sector:
    mov ax, [v2_disk_address]
    and ax, 0fffh
    neg ax
    add ax, 4096
    and ax, 0fe00h
    jnz .available
    mov ax, 512                  ; one crossed sector retains split handling
.available:
    mov cx, [v2_fixed_sectors_left]
    cmp cx, 8
    jbe .request_count
    mov cx, 8
.request_count:
%rep 9
    shl cx, 1
%endrep
    cmp ax, cx
    jbe .count
    mov ax, cx
.count:
    mov [v2_disk_io_count], ax
    cmp byte [v2_fixed_operation], 3
    je .write
    call .seek
    jc .failed
    mov bx, [v2_hdd_handle]
    mov byte [v2_fixed_callback_command], 6
    call far [v2_fixed_callback_pointer]
    jc .failed
    cmp ax, [v2_disk_io_count]
    ja .short
    mov [v2_fixed_bytes_returned], ax
    and ax, 0fe00h                ; partial sector stays outside guest RAM
    jz .short
    mov [v2_disk_complete], ax
    cmp word [v2_disk_direct_frame], 0
    jne .readback
    mov byte [v2_fixed_callback_command], 3
    call far [v2_fixed_callback_pointer]
    jc .failed
.readback:
    mov ax, [v2_fixed_bytes_returned]
    cmp ax, [v2_disk_io_count]
    jne .short
    jmp .advance
.write:
    mov byte [v2_fixed_callback_command], 4
    call far [v2_fixed_callback_pointer]
    jc .failed
    call .seek
    jc .failed
    mov byte [v2_hdd_dirty], 1   ; even CF1 may have committed a physical prefix
    mov bx, [v2_hdd_handle]
    mov dx, [v2_fixed_write_offset]
    mov cx, [v2_disk_io_count]
    mov ah, 40h
    call .native_write
    jc .failed
    cmp ax, [v2_disk_io_count]
    jne .short
.advance:
    mov ax, [v2_disk_io_count]
    add [v2_disk_offset], ax
    adc word [v2_disk_offset+2], 0
    mov bx, [v2_disk_offset]
    mov dx, [v2_disk_offset+2]
    mov [v2_fixed_file_position], bx
    mov [v2_fixed_file_position+2], dx
    mov byte [v2_fixed_position_valid], 1
    add [v2_disk_address], ax
    adc word [v2_disk_address+2], 0
    mov al, ah
    xor ah, ah
    shr ax, 1
    sub [v2_fixed_sectors_left], ax
    jnz .sector
    cmp byte [v2_fixed_operation], 3
    jne .success
    mov bx, [v2_hdd_handle]
    mov ah, 68h
    call .native_call
    jc .failed
    mov byte [v2_hdd_dirty], 0
.success:
    xor al, al
    call v2_fixed_service.status_store
    jc .failed
    mov byte [v2_regs+1], 0
    and word [v2_eflags], 0fffeh
    clc
    retf
.bad_command:
    mov al, 1
    jmp .bios_error
.bad_sector:
    mov al, 4
    jmp .bios_error
.bad_buffer:
    mov al, 9
.bios_error:
    call v2_fixed_service.status_store
    jc .failed
    mov al, [v2_disk_status]
    mov [v2_regs+1], al
    mov byte [v2_regs], 0
    or word [v2_eflags], 1
    clc
    retf
.short:
    mov ax, 0ff02h
.failed:
    mov byte [v2_fixed_position_valid], 0
    stc
    retf
.seek:
    mov bx, [v2_hdd_handle]
    cmp bx, 0ffffh
    je .ownership
    mov cx, [v2_disk_offset+2]
    mov dx, [v2_disk_offset]
    ; The same open handle survives across BIOS requests. Only exact DOS
    ; transfers publish its next byte offset, and failures forget it.
    cmp byte [v2_fixed_position_valid], 0
    je .reposition
    cmp dx, [v2_fixed_file_position]
    jne .reposition
    cmp cx, [v2_fixed_file_position+2]
    je .position_ready
.reposition:
    mov ax, 4200h
    call .native_call
    jc .return
    cmp ax, [v2_disk_offset]
    jne .seek_mismatch
    cmp dx, [v2_disk_offset+2]
    jne .seek_mismatch
.position_ready:
    clc
.return:
    ret
.seek_mismatch:
    mov ax, 0ff02h
    stc
    ret
.native_call:
    cmp byte [v2_provider_active], 0
    jne .ownership
    mov byte [v2_provider_active], 1
    int 21h
    mov byte [v2_provider_active], 0
    cld
    ret
.native_write:
    cmp byte [v2_provider_active], 0
    jne .ownership
    push ds
    mov byte [v2_provider_active], 1
    mov ds, [v2_fixed_write_segment]
    int 21h
    pop ds
    mov byte [v2_provider_active], 0
    cld
    ret
.ownership:
    mov ax, 0fe02h
    stc
    ret

section .bss
v2_fixed_operation resb 1
v2_fixed_sectors_left resw 1
v2_fixed_length resd 1
v2_fixed_end resd 1
v2_fixed_position_valid resb 1
v2_fixed_file_position resd 1
v2_fixed_bytes_returned resw 1
v2_fixed_write_segment resw 1
v2_fixed_write_offset resw 1
section .devices
