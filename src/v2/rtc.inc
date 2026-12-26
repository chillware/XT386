; Read-only virtual AT clock. Index in BL, result AL. Reuse the BIOS
; timestamp already sampled by the caller. No native 70h/71h accesses.
; The two-digit calendar starts on Saturday 1 January 00 and advances at
; observed midnight. Alarm registers start at zero. Interrupts are disabled.
%ifdef V2_SPLIT_CORE
section .cold
%else
section .text
%endif
v2_rtc_read:
    xor bh, bh
    push bx
    cmp dx, [v2_rtc_last]
    jne .tick
    cmp cx, [v2_rtc_last+2]
    je .convert
.tick:
    or byte [v2_rtc+12], 40h     ; a BIOS tick spans multiple divider periods
    mov [v2_rtc_last], dx
    mov [v2_rtc_last+2], cx
.convert:
    ; floor(ticks * 86400 / 1573040), including the last second of a day.
    mov bx, 1080
    mov ax, dx
    mul bx
    mov si, ax
    mov di, dx
    mov ax, cx
    mul bx
    ; SI is the low product. DI holds the carry from the low product.
    add ax, di
    xor dx, dx
    mov bx, 19663
    div bx
    xchg ax, si
    div bx
    mov dx, si
    mov bx, 60
    div bx
    mov cx, dx
    xor dx, dx
    div bx
    cmp [v2_rtc], cl
    jne .update
    cmp [v2_rtc+2], dl
    jne .update
    cmp [v2_rtc+4], al
    je .same
.update:
    or byte [v2_rtc+12], 10h
    mov ah, al
    or ah, dl
    or ah, cl
    jnz .same
    or byte [v2_rtc+12], 20h     ; match the midnight alarm
.same:
    mov [v2_rtc], cl
    mov [v2_rtc+2], dl
    mov [v2_rtc+4], al
    mov ax, [v2_rtc_days]
    xor dx, dx
    mov bx, 7
    add ax, 6
    adc dx, 0
    div bx
    inc dx
    mov [v2_rtc+6], dl
    mov ax, [v2_rtc_days]
    xor dx, dx
    mov bx, 36525               ; 100 years with the RTC four-year leap rule
    div bx
    xor cx, cx
.year:
    mov ax, 365
    test cl, 3
    jnz .year_length
    inc ax
.year_length:
    cmp dx, ax
    jb .month_start
    sub dx, ax
    inc cx
    jmp .year
.month_start:
    mov [v2_rtc+9], cl
    xor bx, bx
.month:
    xor ah, ah
    mov al, [v2_rtc_lengths+bx]
    inc bx
    cmp bl, 2
    jne .month_length
    test cl, 3
    jnz .month_length
    inc ax
.month_length:
    cmp dx, ax
    jb .day
    sub dx, ax
    jmp .month
.day:
    inc dx
    mov [v2_rtc+7], dl
    mov [v2_rtc+8], bl
    pop bx
    mov al, [v2_rtc+bx]
    cmp bl, 0ah
    jae .status
    aam
    mov cl, 4
    shl ah, cl
    or al, ah
    ret
.status:
    cmp bl, 0ch
    jne .done
    mov byte [v2_rtc+12], 0      ; reading C acknowledges the pending flags
.done:
    ret

section .data
v2_rtc db 0,0,0,0,0,0,7,1,1,0,26h,2,0,80h
v2_rtc_lengths db 31,28,31,30,31,30,31,31,30,31,30,31
section .bss
v2_rtc_days resw 1
v2_rtc_last resd 1
section .text
