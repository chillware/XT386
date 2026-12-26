; Owned removable file, one drive A:. Native DOS handle ownership is separate
; from guest BIOS/CPU state. UI and cold loader use this same geometry check.
section .devices
; DX:AX size -> AL sectors/track, AH last cylinder, BL BIOS drive type.
; CF1/FF03 invalid. No file or guest writes.
v2_media_geometry:
    cmp dx, 5
    jne .720
    cmp ax, 0a000h
    jne .bad
    mov ax, 2709h
    mov bl, 1
    ret
.720:
    cmp dx, 0bh
    jne .1200
    cmp ax, 4000h
    jne .bad
    mov ax, 4f09h
    mov bl, 3
    ret
.1200:
    cmp dx, 12h
    jne .1440
    cmp ax, 0c000h
    jne .bad
    mov ax, 4f0fh
    mov bl, 2
    ret
.1440:
    cmp dx, 16h
    jne .dmf
    cmp ax, 8000h
    jne .bad
    mov ax, 4f12h
    mov bl, 4
    ret
.dmf:
    cmp dx, 1ah
    jne .bad
    cmp ax, 4000h
    jne .bad
    mov ax, 4f15h             ; 80 cylinders, two heads, 21 sectors/track
    mov bl, 4                 ; DMF media in the same high-density drive
    ret
.bad:
    mov ax, 0ff03h
    stc
    ret
v2_media_describe:
    call v2_media_geometry
    retf

; DS:DX candidate path; validate/open BEFORE touching the currently inserted
; file. On any error retain first failure and every still-owned handle.
v2_media_insert:
    mov byte [v2_media_failure_stage], 1
    mov ax, 3d00h
    int 21h
    cld
    jc .done
    mov [v2_media_candidate], ax
    mov byte [v2_media_failure_stage], 2
    mov bx, ax
    xor cx, cx
    xor dx, dx
    mov ax, 4202h
    int 21h
    cld
    jc .reject
    call v2_media_geometry
    jc .reject
    mov [v2_media_geometry_pending], ax
    mov [v2_media_type_pending], bl
    mov byte [v2_media_failure_stage], 3
    call v2_media_eject
    jc .reject
    mov ax, [v2_media_candidate]
    mov [v2_input_handle], ax
    mov word [v2_media_candidate], 0ffffh
    mov ax, [v2_media_geometry_pending]
    mov [v2_sectors_per_track], al
    mov [v2_disk_last_cylinder], ah
    mov al, [v2_media_type_pending]
    mov [v2_media_type], al
    mov byte [v2_media_changed], 1
    mov byte [v2_media_failure_stage], 0
    clc
.done:
    ret
.reject:
    push ax
    mov bx, [v2_media_candidate]
    mov ah, 3eh
    int 21h
    cld
    jnc .closed
    mov byte [v2_media_failure_stage], 4
    jmp .rejected
.closed:
    mov word [v2_media_candidate], 0ffffh
.rejected:
    pop ax
    stc
    ret

v2_media_eject:
    mov bx, [v2_input_handle]
    cmp bx, 0ffffh
    je .empty
    mov ah, 3eh
    int 21h
    cld
    jc .done
    mov word [v2_input_handle], 0ffffh
    mov byte [v2_media_changed], 1
.empty:
    clc
.done:
    ret

; Called after checked owned firmware admission, with DL0. action1 delegates
; only existing read/verify/unsupported paths, never an alternate CPU service.
v2_floppy_service:
    mov byte [v2_fixed_action], 0
    mov al, [v2_regs+1]
    cmp al, 0
    je .ready
    cmp al, 15h
    je .type
    cmp al, 16h
    je .changed
    cmp al, 8
    je .parameters
    cmp word [v2_input_handle], 0ffffh
    je .not_ready
    cmp al, 5                   ; format is also a write
    je .protected
    cmp al, 3
    je .protected
    cmp al, 2
    je .check_change
    cmp al, 4
    jne .delegate
.check_change:
    cmp byte [v2_media_changed], 0
    je .delegate
    mov al, 6
    call .status
    jc .done
    mov byte [v2_media_changed], 0 ; transfer has acknowledged a detected change
    jmp .error_return
.delegate:
    mov byte [v2_fixed_action], 1
    clc
    retf
.ready:
    xor al, al
    call .status
    jc .done
    mov byte [v2_regs+1], 0
    jmp .success
.type:
    mov byte [v2_regs+1], 2     ; configured removable drive,even when empty
    jmp .success
.changed:
    cmp word [v2_input_handle], 0ffffh
    je .not_ready
    mov al, 6
    cmp byte [v2_media_changed], 0
    jne .error
    jmp .ready
.parameters:
    xor al, al
    call .status
    jc .done
    ; AH08 is the installed virtual drive's maximum capability. Media
    ; selection changes the read geometry,not the device DOS configured.
    mov byte [v2_regs+12], 4
    mov byte [v2_regs+13], 0
    mov word [v2_regs+4], 4f12h
    mov word [v2_regs+8], 0101h
    mov word [v2_regs], 0
    mov word [v2_regs+28], 0ff70h ; maximum1.44MiB parameter table
    mov word [v2_segments], 0f000h
    mov word [v2_segment_bases], 0
    mov word [v2_segment_bases+2], 0fh
    mov word [v2_segment_limits], 0ffffh
    mov word [v2_segment_limits+2], 0
    mov byte [v2_segment_access], 93h
    mov byte [v2_segment_attributes], 1
    mov byte [v2_fixed_callback_command], 5
    call far [v2_fixed_callback_pointer] ; no stale ES scalar/page memo
    jmp .success
.not_ready:
    mov al, 80h
    jmp .error
.protected:
    mov al, 3
.error:
    call .status
    jc .done
.error_return:
    cmp byte [v2_regs+1], 2
    jne .return_status
    mov byte [v2_regs], 0         ; no sector transferred before admission
.return_status:
    mov al, [v2_disk_status]
    mov [v2_regs+1], al
    or word [v2_eflags], 1
    clc
    retf
.success:
    and word [v2_eflags], 0fffeh
    clc
.done:
    retf
.status:
    mov byte [v2_fixed_callback_command], 0
    call far [v2_fixed_callback_pointer]
    ret

section .data
v2_floppy_service_pointer dw v2_floppy_service,0
v2_media_describe_pointer dw v2_media_describe,0
v2_media_candidate dw 0ffffh
v2_media_type db 3
section .bss
v2_media_changed resb 1
v2_media_geometry_pending resw 1
v2_media_type_pending resb 1
v2_media_failure_stage resb 1
section .devices
