; Outer text heartbeat. Saved pixels are restored before guest video access
; and cleanup: the UI is not guest RAM. No hot per-instruction heartbeat gate.
; Retirements, not attempts; no new native DIV/MUL, timer or interrupt policy.
section .text
v2_heartbeat_reset:
    pushf
    push ax
    mov ax, [v2_clock_previous]
    mov [v2_heartbeat_tick], ax
    mov ax, [v2_clock_previous+2]
    mov [v2_heartbeat_tick+2], ax
    mov word [v2_retired_upper], 0
    mov word [v2_heartbeat_updates], 0
    mov word [v2_heartbeat_updates+2], 0
    mov word [v2_heartbeat_last], 0
    mov word [v2_heartbeat_last+2], 0
    mov word [v2_heartbeat_rate], 0
    mov word [v2_heartbeat_rate+2], 0
    mov byte [v2_heartbeat_rate_valid], 0
    mov byte [v2_heartbeat_visible], 0
    mov byte [v2_heartbeat_partial], 0
    cmp word [v2_retired], 0
    je .done
    mov byte [v2_heartbeat_partial], 1
.done:
    pop ax
    popf
    ret

; Called only after a successful retirement with low steps WORD zero.
; Preserve all native GPR/segment/FLAGS state, including the checked cursor.
v2_heartbeat_update:
    pushf
    ; Every 65536th retirement reaches here, even with READOUT=OFF.
    cmp word [v2_retired+2], 0
    jne .readout
    inc word [v2_retired_upper]
.readout:
    cmp byte [v2_readout_enabled], 0
    jne .enabled
    popf
    ret
.enabled:
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push bp
    push ds
    push es
    cmp byte [v2_vga_graphics], 0
    jne .return                ; graphics presentation never draws heartbeat
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .text_ready
    test byte [v2_cga_mode], 1
    jz .return                 ; heartbeat fits only 80-column text
.text_ready:
%endif
    mov si, v2_heartbeat_text+2
    mov ax, [v2_retired_upper]
    call v2_heartbeat_hex
    mov ax, [v2_retired+2]
    mov [v2_heartbeat_last+2], ax
    call v2_heartbeat_hex
    mov ax, [v2_retired]
    mov [v2_heartbeat_last], ax
    call v2_heartbeat_hex
    ; Reuse the regular256-instruction host clock sample. No additional
    ; time query or instruction-quantized test-clock advancement for display.
    mov dx, [v2_clock_previous]
    mov cx, [v2_clock_previous+2]
    mov bx, dx
    mov bp, cx
    sub dx, [v2_heartbeat_tick]
    sbb cx, [v2_heartbeat_tick+2]
    jnc .delta
    add dx, 00b0h
    adc cx, 18h
.delta:
    mov [v2_heartbeat_delta], dx
    mov [v2_heartbeat_delta+2], cx
    mov [v2_heartbeat_tick], bx
    mov [v2_heartbeat_tick+2], bp
    mov word [v2_heartbeat_rate], 0
    mov word [v2_heartbeat_rate+2], 0
    mov byte [v2_heartbeat_rate_valid], 0
    mov si, v2_heartbeat_text+19
    cmp byte [v2_heartbeat_partial], 0
    jne .unknown
    mov ax, dx
    or ax, cx
    jz .unknown
    ; 65536 * (1193182 / 65536) / elapsed BIOS ticks.
    ; The cold restoring quotient uses a bounded21-bit numerator/remainder.
    mov ax, 034deh
    mov dx, 12h
    xor si, si
    xor di, di
    mov cx, 32
.divide:
    shl ax, 1
    rcl dx, 1
    rcl si, 1
    rcl di, 1
    cmp di, [v2_heartbeat_delta+2]
    jb .next
    ja .subtract
    cmp si, [v2_heartbeat_delta]
    jb .next
.subtract:
    sub si, [v2_heartbeat_delta]
    sbb di, [v2_heartbeat_delta+2]
    inc ax
.next:
    loop .divide
    mov [v2_heartbeat_rate], ax
    mov [v2_heartbeat_rate+2], dx
    mov byte [v2_heartbeat_rate_valid], 1
    mov si, v2_heartbeat_text+19
    mov di, v2_heartbeat_powers
    mov cx, 7
.decimal:
    mov bl, '0'
.digit:
    cmp dx, [di+2]
    jb .emit
    ja .take
    cmp ax, [di]
    jb .emit
.take:
    sub ax, [di]
    sbb dx, [di+2]
    inc bl
    jmp .digit
.emit:
    mov [si], bl
    inc si
    add di, 4
    loop .decimal
    jmp .ready
.unknown:
    mov cx, 7
.dash:
    mov byte [si], '-'
    inc si
    loop .dash
.ready:
    mov byte [v2_heartbeat_partial], 0
    mov byte [v2_heartbeat_visible], 1
    add word [v2_heartbeat_updates], 1
    adc word [v2_heartbeat_updates+2], 0
    call v2_heartbeat_draw
.return:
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
    ret

v2_heartbeat_hex:
    mov cx, 4
.digit:
    rol ax, 1
    rol ax, 1
    rol ax, 1
    rol ax, 1
    mov bx, ax
    and bx, 15
    mov bl, [v2_heartbeat_hex_digits+bx]
    mov [si], bl
    inc si
    loop .digit
    ret

; Restore exact underlying text bytes before any guest aperture access.
; All native registers/FLAGS including the live fetch cursor survive.
v2_heartbeat_restore:
    pushf
    push ax
    push cx
    push si
    push di
    push es
    cmp byte [v2_heartbeat_drawn], 0
    je .done
    cld
    mov ax, 0b800h
    mov es, ax
    mov si, v2_heartbeat_saved
    mov di, (80-(v2_heartbeat_text_end-v2_heartbeat_text))*2
    mov cx, v2_heartbeat_text_end-v2_heartbeat_text
    rep movsw
    mov byte [v2_heartbeat_drawn], 0
.done:
    pop es
    pop di
    pop si
    pop cx
    pop ax
    popf
    ret
v2_heartbeat_draw:
    call v2_heartbeat_restore
    cld
    mov ax, 0b800h
    mov es, ax
    mov di, (80-(v2_heartbeat_text_end-v2_heartbeat_text))*2
    mov si, v2_heartbeat_saved
    mov cx, v2_heartbeat_text_end-v2_heartbeat_text
.save:
    mov ax, [es:di]
    mov [si], ax
    add si, 2
    add di, 2
    loop .save
    mov si, v2_heartbeat_text
    mov di, (80-(v2_heartbeat_text_end-v2_heartbeat_text))*2
    mov cx, v2_heartbeat_text_end-v2_heartbeat_text
    mov ah, 07h
.copy:
    lodsb
    stosw
    loop .copy
    mov byte [v2_heartbeat_drawn], 1
    ret
section .data
v2_heartbeat_metadata db 'V2HB0001'
dw v2_heartbeat_updates,v2_heartbeat_last,v2_heartbeat_rate
dw v2_heartbeat_drawn,v2_heartbeat_saved,v2_heartbeat_restore
v2_heartbeat_text db 'R=000000000000 IPS=0000000'
v2_heartbeat_text_end:
v2_heartbeat_hex_digits db '0123456789ABCDEF'
v2_heartbeat_powers dd 1000000,100000,10000,1000,100,10,1
section .bss
v2_retired_upper resw 1
v2_heartbeat_tick resd 1
v2_heartbeat_delta resd 1
v2_heartbeat_updates resd 1
v2_heartbeat_last resd 1
v2_heartbeat_rate resd 1
v2_heartbeat_visible resb 1
v2_heartbeat_partial resb 1
v2_heartbeat_rate_valid resb 1
v2_heartbeat_drawn resb 1
v2_heartbeat_saved resw v2_heartbeat_text_end-v2_heartbeat_text
section .text
