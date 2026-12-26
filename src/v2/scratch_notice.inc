; Startup only. Inspect the outer DOS directory before any scratch file is
; created. A matching name alone cannot establish who created a file.
v2_scratch_notice:
    mov ah, 2fh                  ; save the caller's DTA, including its segment
    int 21h
    push es
    push bx
    push ds
    pop es
    xor ax, ax
    mov di, v2_disk_buffer
    mov cx, 500                  ; one byte per possible numbered basename
    cld
    rep stosw
    mov dx, v2_disk_buffer+1024
    mov ah, 1ah
    int 21h
    push ds
    push cs
    pop ds
    mov dx, .mask
    mov cx, 27h                 ; include hidden, system and read-only files
    mov ah, 4eh
    int 21h
    pop ds
    jmp short .check
.next:
    mov ah, 4fh
    int 21h
.check:
    cld
    jc .done
    mov si, v2_disk_buffer+1024+30
    cmp byte [si+5], '.'
    jne .next
    cmp word [si+6], 'UI'
    jne .backing
    cmp byte [si+8], '$'
    je .number
    jmp short .next
.backing:
    cmp byte [si+6], '$'
    jne .next
%ifndef V2_BANKED_BACKING
    cmp word [si+7], '$$'
    jne .next
%else
    mov al, [si+7]
    sub al, '0'
    cmp al, 3
    ja .next
    mov al, [si+8]
    sub al, '0'
    cmp al, 9
    jbe .number
    sub al, 'A'-'0'
    cmp al, 5
    ja .next
%endif
.number:
    cmp byte [si+9], 0
    jne .next
    mov di, si
    add si, 2
    xor bx, bx
    mov cx, 3
    mov dx, 10
.digit:
    lodsb
    sub al, '0'
    cmp al, 9
    ja .next
    xor ah, ah
    xchg ax, bx
    ; Previous total times ten plus the new digit. DX is the multiplier.
    push dx
    mul dx
    pop dx
    add bx, ax
    loop .digit
    cmp bx, 386
    jb .next
    cmp byte [v2_disk_buffer+bx], 0
    jne .next
    mov byte [v2_disk_buffer+bx], 1
    push ds
    pop es
    mov si, di
    mov di, v2_disk_buffer+1100
    mov cx, 5
    rep movsb
    push ds
    push cs
    pop ds
    mov si, .message
    mov cx, .message_end-.message
    rep movsb
    pop ds
    mov dx, v2_disk_buffer+1100
    mov ah, 9
    int 21h
    jmp .next
.done:
    pop dx
    pop ax
    push ds
    mov ds, ax
    mov ah, 1ah
    int 21h
    pop ds
    push ds
    pop es
    cld
    ret
.mask db 'XT???.*',0
.message db ' scratch files found. Files left by a stopped XT386 are safe to delete.',13,10,'$'
.message_end:
