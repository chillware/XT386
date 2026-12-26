; Cold owned text-firmware preparation. No hot instruction memory shortcut.
section .text
v2_vm_video_match:
    cmp word [v2_segments+2], 0f000h
    jne .no
    cmp word [v2_eip], 0fe21h
    jne .no
    cmp word [v2_eip+2], 0
    jne .no
    cmp word [v2_segment_bases+4], 0
    jne .no
    cmp word [v2_segment_bases+6], 0fh
    jne .no
    cmp word [v2_segment_limits+4], 0ffffh
    jne .no
    cmp word [v2_segment_limits+6], 0
    jne .no
    cmp word [v2_window_frame], 0
    je .no
    push ax
    push cx
    push si
    push di
    push es
    mov es, [v2_window_frame]
    mov si, v2_video_rom
    mov di, 0e20h
    mov cx, 9
    cld
    repe cmpsb
    pop es
    pop di
    pop si
    pop cx
    pop ax
    jne .no
    clc
    ret
.no:
    stc
    ret

; AX aperture offset,CX byte range,BX read0/write2. Prepared scalar metadata,
; never a framebuffer. Identity device mapping is an explicit firmware profile.
; Preserve the caller's position/count and reacquire BDA after the last walk.
v2_vm_video_access:
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    mov [v2_video_probe], ax
    mov [v2_video_left], cx
    mov [v2_video_intent], bx
.page:
    mov ax, [v2_video_probe]
    add ax, 8000h
    mov dx, 0bh
    mov bx, [v2_video_intent]
    call v2_translate_linear
    jc .done
    cmp dx, 0bh
    jne .outside
    sub ax, 8000h
    cmp ax, [v2_video_probe]
    jne .outside
    and ax, 0fffh
    neg ax
    add ax, 4096
    cmp [v2_video_left], ax
    jbe .prepared
    sub [v2_video_left], ax
    add [v2_video_probe], ax
    jmp .page
.prepared:
    call v2_video_bda             ; no allocator after this pointer publication
    jmp .done
.outside:
    mov word [v2_stop], V2_FRONTIER
    stc
.done:
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret

section .bss
v2_video_probe resw 1
v2_video_left resw 1
v2_video_intent resw 1
v2_video_bda_physical resd 1
