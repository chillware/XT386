; Owned firmware ABI, not an architectural INT-F3 replacement. Guest monitor
; and both real instruction-level returns execute.
section .text
; CF0 only for the complete current23-byte owned stub in its fetched page.
; No walk/fill/read-ahead, guest mutation or trust in a CS:IP pair alone.
v2_vm_disk_match:
    cmp word [v2_segments+2], 0f000h
    jne .no
    cmp word [v2_eip], 0fe00h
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
    mov si, v2_owned_disk_bytes
    mov di, 0e00h
    mov cx, 23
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

; Register-only memory BIOS queries use the independently owned current stub.
v2_vm_memory_match:
    cmp word [v2_segments+2], 0f000h
    jne .no
    cmp word [v2_eip], 0fe40h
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
    mov si, v2_memory_rom
    mov di, 0e40h
    mov cx, 23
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

v2_vm_key_event_match:
    cmp word [v2_segments+2], 0f000h
    jne .no
    cmp word [v2_eip], 0ffb1h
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
    mov si, v2_keyboard_irq_rom
    mov di, 0fb0h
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

; Complete current BIOS16 ring service,never arbitrary host-key injection.
v2_vm_keyboard_match:
    cmp word [v2_segments+2], 0f000h
    jne .no
    cmp word [v2_eip], 0ff99h
    je .site
    cmp word [v2_eip], 0ff9fh
    je .site
    cmp word [v2_eip], 0ffa7h
    je .site
    cmp word [v2_eip], 0ffach
    jne .no
.site:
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
    mov si, v2_keyboard_rom
    mov di, 0f90h
    mov cx, 31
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

; Test USER write permissions before any media access. Publication then
; resolves each physical span, including direct video and ignored ROM.
v2_disk_bus_write:
    mov bx, 2
    jmp v2_translate_linear

; All pages' permissions/A-D are checked before source I/O. Translation
; metadata is not data staging. Later copies resolve/reacquire actual frames
; after the source operation; native late partials remain ordered and visible.
v2_disk_preflight:
    mov ax, [v2_disk_address]
    mov dx, [v2_disk_address+2]
    mov cx, [v2_disk_left]
.page:
    mov [v2_disk_probe], ax
    mov [v2_disk_probe+2], dx
    call v2_disk_bus_write
    jc .done
    mov ax, [v2_disk_probe]
    mov dx, [v2_disk_probe+2]
    mov bx, ax
    and bx, 0fffh
    neg bx
    add bx, 4096
    cmp cx, bx
    jbe .ready
    sub cx, bx
    add ax, bx
    adc dx, 0
    jmp .page
.ready:
    clc
.done:
    ret
section .data
v2_owned_disk_bytes db 0cdh,0f3h,55h,89h,0e5h,50h,9ch,58h,83h,0e0h,1
db 36h,83h,66h,6,0feh,36h,9,46h,6,58h,5dh,0cfh
