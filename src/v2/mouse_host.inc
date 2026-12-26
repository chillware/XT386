; Optional INT33 backend callback. Not registered until explicit ownership is
; established by the backend constructor. No DOS/BIOS or device I/O here.
; SI/DI are cumulative mickeys since last access,not per-event deltas;take a
; modular16-bit difference. Save all caller registers/segments/FLAGS and use
; its actual stack,without assuming that DS/ES/SS belong to XT386.
%ifdef MZ_LAYOUT_ENABLED
section .devices
v2_mouse_host_begin_far:
    call v2_mouse_host_begin
    retf
v2_mouse_host_finish_far:
    call v2_mouse_host_finish
    retf

section .data
v2_mouse_host_begin_pointer dw v2_mouse_host_begin_far, 0
v2_mouse_host_finish_pointer dw v2_mouse_host_finish_far, 0
v2_mouse_queue_reset_pointer dw v2_mouse_queue_reset_far, 0

section .text
v2_mouse_queue_reset_far:
    call v2_mouse_queue_reset
    retf

section .devices
; Standalone caller:DS=SS data,frame pool allocated but not used by the guest.
; Reserve ceil(driver-state-size/4096) frames before memory_discard. Opaque
; state stays outside the guest frame table and is restored before pool free.
; AX/BX/CX/DX/SI/DI/ES/FLAGS scratch;BP/DS/SS preserved. CF1:AX=error.
v2_mouse_host_begin:
    push bp
    cmp byte [v2_mouse_host_binding], 0
    je .ok
    cmp byte [v2_mouse_host_binding], 1
    jne .unavailable
    cmp byte [v2_uart_binding], 2
    jne .unavailable
    cmp byte [v2_mouse_state_saved], 0
    jne .already_owned
    xor ax, ax
    mov es, ax
    mov bx, [es:0cch]
    mov ax, [es:0ceh]
    mov es, ax
    or ax, bx
    jz .unavailable
    cmp byte [es:bx], 0cfh       ; absent-driver IRET sentinel
    je .unavailable
    xor bx, bx
    mov ax, 15h
    cld
    int 33h
    push ss
    pop ds
    cld
    or bx, bx
    jz .unavailable              ; never reset a driver we cannot restore
    mov [v2_mouse_state_bytes], bx
    mov ax, bx
    dec ax
    mov al, ah
    xor ah, ah
%rep 4
    shr ax, 1
%endrep
    inc ax
    mov dx, [v2_frame_count]
    sub dx, ax
    jc .insufficient
    cmp dx, 3                   ; keep the existing minimum3 guest frames
    jb .insufficient
    mov [v2_mouse_state_frames], ax
    mov [v2_frame_count], dx
    mov ax, dx
    mov ah, al
    xor al, al
    add ax, [v2_first_frame]
    mov [v2_mouse_state_segment], ax
    mov es, ax
    xor dx, dx
    mov ax, 16h
    int 33h
    push ss
    pop ds
    cld
    mov byte [v2_mouse_state_saved], 1
    call v2_mouse_video_acquire   ; underlying ROM,not resident INT10 hook code
    jc .failed
    xor ax, ax
    int 33h                     ; reset only AFTER saving the original state
    push ss
    pop ds
    cld
    cmp ax, 0ffffh
    jne .unavailable            ; cleanup still owns/restores the saved state
    mov ax, 2
    int 33h                     ; no outer cursor may scribble on guest VGA
    push ss
    pop ds
    cld
    mov ax, 0bh
    int 33h                     ; establish a zero cumulative-motion origin
    push ss
    pop ds
    cld
    mov word [v2_mouse_prev_x], 0
    mov word [v2_mouse_prev_y], 0
    call far [v2_mouse_queue_reset_pointer]
    mov ax, 3
    int 33h
    push ss
    pop ds
    cld
    and bl, 3
    mov [v2_mouse_host_buttons], bl
    mov byte [v2_mouse_host_active], 1
    ; The asynchronous callback still resides in main CS.
    mov ax, cs
    sub ax, strict word V2_DEVICE_PARAS
    mov es, ax
    mov dx, v2_mouse_host_callback
    mov cx, 1fh                 ; movement and both press/release edges
    mov ax, 14h
    int 33h
    push ss
    pop ds
    cld
.ok:
    pop bp
    clc
    ret
.already_owned:
    mov ax, 0fe0eh
    jmp .failed
.insufficient:
    mov ax, 8
    jmp .failed
.unavailable:
    mov ax, 0fe0ch
.failed:
    pop bp
    stc
    ret

; Idempotent;call while the reserved pool frame(s) are still owned. First
; close the callback gate,then unregister,then restore the opaque driver state.
v2_mouse_host_finish:
    push bp
    mov byte [v2_mouse_video_finish_error], 0
    cmp byte [v2_mouse_host_active], 0
    je .state
    mov byte [v2_mouse_host_active], 0
    xor cx, cx
    xor dx, dx
    xor ax, ax
    mov es, ax
    mov ax, 14h
    int 33h
    push ss
    pop ds
    cld
.state:
    call v2_mouse_video_release
    jnc .video_released
    mov byte [v2_mouse_video_finish_error], 1
.video_released:
    cmp byte [v2_mouse_state_saved], 0
    je .done
    mov es, [v2_mouse_state_segment]
    xor dx, dx
    mov bx, [v2_mouse_state_bytes]
    mov ax, 17h
    int 33h
    push ss
    pop ds
    cld
    mov byte [v2_mouse_state_saved], 0
    mov word [v2_mouse_state_segment], 0
.done:
    pop bp
    cmp byte [v2_mouse_video_finish_error], 0
    jne .video_failed
    clc
    ret
.video_failed:
    mov ax, 0fe0fh
    stc
    ret

; An outer mouse TSR may hook INT10 in RAM. With opaque state already saved,
; use its documented1F/20 disable/enable pair to READ the underlying vector.
; Re-enable before guest execution. Never follow TSR code or guess a ROM entry.
; Normal direct-ROM/no-ROM profiles do not invoke these optional APIs.
v2_mouse_video_acquire:
    mov byte [v2_mouse_video_valid], 0
%ifndef V2_CGA_PRESENTATION
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    jne .ok
%endif
    mov ax, 0c000h
    mov es, ax
    cmp word [es:0], 0aa55h
    jne .ok
    xor ax, ax
    mov es, ax
    mov ax, [es:42h]
    cmp ax, 0c000h
    jb .hooked
    cmp ax, 0c800h
    jb .ok
.hooked:
    mov ax, [es:40h]
    mov [v2_mouse_video_hook], ax
    mov ax, [es:42h]
    mov [v2_mouse_video_hook+2], ax
    mov ax, [es:0cch]
    mov [v2_mouse_video_owner], ax
    mov ax, [es:0ceh]
    mov [v2_mouse_video_owner+2], ax
    mov ax, 1fh
    int 33h
    push ss
    pop ds
    cld
    cmp ax, 1fh
    jne .failed
    mov byte [v2_mouse_video_disabled], 1
    xor ax, ax
    mov es, ax
    mov ax, [es:40h]
    mov [v2_mouse_video_rom], ax
    mov ax, [es:42h]
    mov [v2_mouse_video_rom+2], ax
    call v2_mouse_video_release
    jc .failed
    xor ax, ax
    mov es, ax
    mov ax, [es:40h]
    cmp ax, [v2_mouse_video_hook]
    jne .failed
    mov ax, [es:42h]
    cmp ax, [v2_mouse_video_hook+2]
    jne .failed
    mov ax, [v2_mouse_video_rom+2]
    cmp ax, 0c000h
    jb .failed
    cmp ax, 0c800h
    jae .failed
    mov byte [v2_mouse_video_valid], 1
%endif
.ok:
    clc
    ret
.failed:
    mov ax, 0fe0fh
    stc
    ret

; Retry a failed enable only during normal cleanup;never pretend it succeeded.
v2_mouse_video_release:
    mov byte [v2_mouse_video_valid], 0
    cmp byte [v2_mouse_video_disabled], 0
    je .ok
    mov ax, 20h
    int 33h
    push ss
    pop ds
    cld
    cmp ax, 20h
    jne .failed
    mov byte [v2_mouse_video_disabled], 0
.ok:
    clc
    ret
.failed:
    mov ax, 0fe0fh
    stc
    ret

section .text
v2_mouse_host_callback:
    pushf
    cli
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push bp
    push ds
    push es
    push cs
    pop ax
    add ax, strict word MZ_DATA_PARAS
    mov ds, ax
    cmp byte [v2_mouse_host_active], 1
    jne .done
    mov ax, si
    sub ax, [v2_mouse_prev_x]
    mov [v2_mouse_prev_x], si
    mov dx, di
    sub dx, [v2_mouse_prev_y]
    mov [v2_mouse_prev_y], di
    call v2_mouse_enqueue
.done:
    pop es
    pop ds
    pop bp
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    popf
    retf

section .bss
v2_mouse_host_active resb 1
v2_mouse_prev_x resw 1
v2_mouse_prev_y resw 1
v2_mouse_host_binding resb 1     ;0none,1INT33;independent of guest COM1 device
v2_mouse_state_saved resb 1
v2_mouse_state_segment resw 1
v2_mouse_state_bytes resw 1
v2_mouse_state_frames resw 1
v2_mouse_video_valid resb 1
v2_mouse_video_disabled resb 1
v2_mouse_video_finish_error resb 1
v2_mouse_video_hook resw 2
v2_mouse_video_owner resw 2
v2_mouse_video_rom resw 2
section .text
%endif
