; Original INS8250 register/board slice. IBM XT Apr1983,1-217/218/222/226..239.
; No16550 FIFO/SCR or host COM forwarding. Selected whole-character timing
; uses the existing passive PIT clock,not electrical start-bit phase proof.
; CFG selects guest inventory;default remains absent. IO callers already
; checked privilege/bitmap. AX/BX/CX/DX/SI/DI/ES/FLAGS scratch;BP/DS/SS survive.
section .text
v2_uart_reset:
    ; Original MR excludes receiver,THR and divisor latches. Cold BSS chooses
    ; their initial0;guest reset preserves them. No PIC acknowledgement here.
    mov word [v2_uart_ier], 0
    mov byte [v2_uart_mcr], 0
    mov byte [v2_uart_lsr], 60h
    mov byte [v2_uart_msr], 0
    mov byte [v2_uart_iir], 1
    mov byte [v2_uart_thre_pending], 1
    mov byte [v2_uart_irq_high], 0
    mov byte [v2_uart_tx_active], 0
    mov word [v2_uart_tx_left], 0
    mov word [v2_uart_tx_left+2], 0
    call v2_serial_reset
    call v2_mouse_guest_reset
    ret

v2_uart_match:
    cmp byte [v2_uart_binding], 0
    je .absent
    cmp ax, 3f8h
    jb .absent
    cmp ax, 3ffh
    ja .absent
    clc
    ret
.absent:
    stc
    ret

; Called ONLY after the checked CPU frame/context was fully published.
; PIC edge acknowledgement is not a UART IIR/source acknowledgement. Keep
; a pending timer,keyboard packet,shadow and all other service bits intact.
v2_uart_irq_committed:
    and byte [v2_pic_extra_irr], 0efh
    or byte [v2_irq_inservice], 10h
    call v2_pic_after_accept
    ret

; The board OUT2 gate is independent of IIR/IER and the PIC's edge latch.
; Falling device output NEVER clears an already-latched PIC request/ISR.
v2_uart_irq_update:
    mov byte [v2_uart_iir], 1
    test byte [v2_uart_ier], 4
    jz .data
    test byte [v2_uart_lsr], 1eh
    jz .data
    mov byte [v2_uart_iir], 6
    jmp .gate
.data:
    test byte [v2_uart_ier], 1
    jz .transmit
    test byte [v2_uart_lsr], 1
    jz .transmit
    mov byte [v2_uart_iir], 4
    jmp .gate
.transmit:
    test byte [v2_uart_ier], 2
    jz .modem
    cmp byte [v2_uart_thre_pending], 0
    je .modem
    mov byte [v2_uart_iir], 2
    jmp .gate
.modem:
    test byte [v2_uart_ier], 8
    jz .gate
    test byte [v2_uart_msr], 15
    jz .gate
    mov byte [v2_uart_iir], 0
.gate:
    cmp byte [v2_uart_iir], 1
    je .low
    test byte [v2_uart_mcr], 8
    jz .low
    cmp byte [v2_uart_irq_high], 0
    jne .done
    mov byte [v2_uart_irq_high], 1
    or byte [v2_pic_extra_irr], 10h
    V2_COLD_WORK_SET
    ret
.low:
    mov byte [v2_uart_irq_high], 0
.done:
    ret

; A completed decoded character from the receiver/loopback engine,not a host
; input injection or wire sampler. AL=data,AH=PE/FE/BI indications(bits2..4).
; DR/OE and source priority are produced here. The timed engine is separate.
; IBM1-231 explicitly overwrites unread RBR with the NEW character on overrun.
v2_uart_receive_complete:
    mov cx, ax
    xor bx, bx
    mov bl, [v2_uart_lcr]
    and bl, 3
    and al, [v2_uart_data_masks+bx]
    mov [v2_uart_rbr], al
    mov al, ch
    and al, 1ch
    or al, 1
    test byte [v2_uart_lsr], 1
    jz .publish
    or al, 2
.publish:
    or [v2_uart_lsr], al
    jmp v2_uart_irq_update

; Complete-frame duration in selected PIT CLK units,ceil-rounded,DX:AX.
; Original1.8432MHz oscillator,baud=osc/(16*divisor). A half-bit takes
; divisor/230400 seconds. This is bounded cold arithmetic,not an electrical
; start-phase model or a connected receiver. Divisor0 is not admitted.
v2_uart_character_period:
    mov ax, [v2_uart_divisor]
    or ax, ax
    jz .closed
    xor bx, bx
    mov bl, [v2_uart_lcr]
    and bl, 3
    add bx, 5
    shl bx, 1                  ; data half-bits
    add bx, 4                  ; start + first stop
    test byte [v2_uart_lcr], 8
    jz .stop_bits
    add bx, 2
.stop_bits:
    test byte [v2_uart_lcr], 4
    jz .multiply
    test byte [v2_uart_lcr], 3
    jnz .two_stops
    inc bx                     ; 5-bit words:1.5 stop bits
    jmp .multiply
.two_stops:
    add bx, 2
.multiply:
    mul bx                     ; divisor*half-bits,max65535*24<2^21
    mov bx, ax
    mov cx, dx
    mov si, 34deh              ;1193182=0012:34DE
    mul si
    mov [v2_uart_period_numerator], ax
    mov [v2_uart_period_numerator+2], dx
    mov word [v2_uart_period_numerator+4], 0
    mov ax, cx
    mul si
    add [v2_uart_period_numerator+2], ax
    adc [v2_uart_period_numerator+4], dx
    mov ax, bx
    mov si, 12h
    mul si
    add [v2_uart_period_numerator+2], ax
    adc [v2_uart_period_numerator+4], dx
    mov ax, cx
    mul si
    add [v2_uart_period_numerator+4], ax ; product<2^41,never overflows48bits
    xor si, si
    xor di, di                 ; unsigned remainder,always<230400
    mov word [v2_uart_period_quotient], 0
    mov word [v2_uart_period_quotient+2], 0
    mov cx, 48
.divide:
    shl word [v2_uart_period_numerator], 1
    rcl word [v2_uart_period_numerator+2], 1
    rcl word [v2_uart_period_numerator+4], 1
    rcl si, 1
    rcl di, 1
    shl word [v2_uart_period_quotient], 1
    rcl word [v2_uart_period_quotient+2], 1
    cmp di, 3
    jb .next
    ja .subtract
    cmp si, 8400h
    jb .next
.subtract:
    sub si, 8400h
    sbb di, 3
    or byte [v2_uart_period_quotient], 1
.next:
    loop .divide
    or si, di
    jz .result
    add word [v2_uart_period_quotient], 1
    adc word [v2_uart_period_quotient+2], 0
.result:
    mov ax, [v2_uart_period_quotient]
    mov dx, [v2_uart_period_quotient+2]
    clc
    ret
.closed:
    stc
    ret

; No clock read on the absent/default or inactive register-only path.
; All source failures retain their original native/event stop classification.
v2_uart_sync:
    cmp byte [v2_uart_binding], 2
    je .mouse
    cmp byte [v2_uart_tx_active], 0
    je .idle
    jmp v2_pit_sync
.mouse:
    cmp byte [v2_pit_active], 0
    je v2_pit_activate
    jmp v2_pit_sync
.idle:
    clc
    ret

; THR->TSR is a separate transition: it sets THRE,clears TSRE and may raise
; a new interrupt after a THR-write acknowledgement lowered the device pin.
; This virtual source starts an idle shift immediately;sub-bit phase is not
; claimed. Frame duration is ceil-rounded once,not once per sampled interval.
v2_uart_tx_start:
    mov al, [v2_uart_thr]
    xor bx, bx
    mov bl, [v2_uart_lcr]
    and bl, 3
    and al, [v2_uart_data_masks+bx]
    mov [v2_uart_tx_byte], al
    mov ax, [v2_uart_tx_period]
    mov [v2_uart_tx_left], ax
    mov ax, [v2_uart_tx_period+2]
    mov [v2_uart_tx_left+2], ax
    mov byte [v2_uart_tx_active], 1
    and byte [v2_uart_lsr], 0bfh
    or byte [v2_uart_lsr], 20h
    mov byte [v2_uart_thre_pending], 1
    call v2_serial_arm
    jmp v2_uart_irq_update

; DX:AX=accepted elapsed PIT CLK. At most TSR+THR(two characters) can
; complete in one call. No unbounded serial loop,no clock read or provider.
; Loopback feeds the actual receive/overrun path;disconnected TX has no sink.
v2_uart_advance:
    cmp byte [v2_uart_tx_active], 0
    je .done
    mov [v2_uart_tx_delta], ax
    mov [v2_uart_tx_delta+2], dx
.next:
    mov ax, [v2_uart_tx_delta]
    mov dx, [v2_uart_tx_delta+2]
    cmp dx, [v2_uart_tx_left+2]
    jb .within
    ja .complete
    cmp ax, [v2_uart_tx_left]
    jb .within
.complete:
    sub ax, [v2_uart_tx_left]
    sbb dx, [v2_uart_tx_left+2]
    mov [v2_uart_tx_delta], ax
    mov [v2_uart_tx_delta+2], dx
    mov byte [v2_uart_tx_active], 0
    or byte [v2_uart_lsr], 40h
    test byte [v2_uart_mcr], 16
    jz .source_ready
    xor ax, ax
    mov al, [v2_uart_tx_byte]
    call v2_uart_receive_complete
.source_ready:
    call v2_uart_irq_update
    test byte [v2_uart_lsr], 20h
    jnz .done
    call v2_uart_tx_start
    jmp .next
.within:
    sub [v2_uart_tx_left], ax
    sbb [v2_uart_tx_left+2], dx
.done:
    ret

v2_uart_in:
    push ax
    call v2_uart_sync
    pop ax
    jc .failed
    sub ax, 3f8h
    mov bx, ax
    cmp bx, 2
    jb .aliased
    cmp bx, 2
    je .iir
    cmp bx, 3
    je .lcr
    cmp bx, 4
    je .mcr
    cmp bx, 5
    je .lsr
    cmp bx, 6
    je .msr
    mov al, 0ffh               ; +7 has no register on this original8250
    jmp .ok
.aliased:
    test byte [v2_uart_lcr], 80h
    jz .normal
    mov al, [v2_uart_divisor+bx]
    jmp .ok
.normal:
    or bx, bx
    jz .receiver
    mov al, [v2_uart_ier]
    jmp .ok
.receiver:
    mov al, [v2_uart_rbr]
    and byte [v2_uart_lsr], 0feh
    mov [v2_uart_reply], al
    call v2_uart_irq_update      ; unchanged receiver acknowledgement
    cmp byte [v2_uart_binding], 2
    jne .receiver_reply
    call v2_mouse_pump           ; mouse-only consumer notification
.receiver_reply:
    mov al, [v2_uart_reply]
    jmp .ok
.iir:
    mov al, [v2_uart_iir]
    cmp al, 2
    jne .ok
    mov byte [v2_uart_thre_pending], 0
    jmp .ack
.lcr:
    mov al, [v2_uart_lcr]
    jmp .ok
.mcr:
    mov al, [v2_uart_mcr]
    jmp .ok
.lsr:
    mov al, [v2_uart_lsr]
    and byte [v2_uart_lsr], 0e1h ; errors acknowledge here;DR does not
    jmp .ack
.msr:
    mov al, [v2_uart_msr]
    and byte [v2_uart_msr], 0f0h
.ack:
    mov [v2_uart_reply], al
    call v2_uart_irq_update
    mov al, [v2_uart_reply]
.ok:
    clc
.failed:
    ret

v2_uart_out:
    push ax
    call v2_uart_sync
    pop ax
    jc .failed
    sub ax, 3f8h
    mov bx, ax
    mov al, [v2_io_output_value]
    cmp bx, 2
    jb .aliased
    cmp bx, 2
    je .ok                     ; IIR read-only;not a later FIFO-control alias
    cmp bx, 3
    je .lcr
    cmp bx, 4
    je .mcr
    cmp bx, 5
    je .lsr
    cmp bx, 6
    je .msr
    jmp .ok                    ; +7 no receiver,not a fake scratch register
.aliased:
    test byte [v2_uart_lcr], 80h
    jz .normal
    cmp byte [v2_uart_tx_active], 0
    jne .outside                ; live baud-counter reload not yet admitted
    mov [v2_uart_divisor+bx], al
    jmp .ok
.normal:
    or bx, bx
    jz .transmit
    mov ah, [v2_uart_ier]
    and al, 15
    mov [v2_uart_ier], al
    test al, 2
    jz .update
    test ah, 2
    jnz .update
    test byte [v2_uart_lsr], 20h
    jz .update
    mov byte [v2_uart_thre_pending], 1
    jmp .update
.lcr:
    cmp byte [v2_uart_tx_active], 0
    je .lcr_ready
    mov ah, [v2_uart_lcr]
    xor ah, al
    test ah, 7fh
    jnz .outside                ; live format/break changes stay explicit
.lcr_ready:
    mov [v2_uart_lcr], al
    jmp .ok
.mcr:
    cmp byte [v2_uart_tx_active], 0
    je .mcr_ready
    mov ah, [v2_uart_mcr]
    xor ah, al
    test ah, 16
    jnz .outside                ; no fabricated mid-character pin rerouting
.mcr_ready:
    and al, 31
    mov [v2_uart_mcr], al
    xor dl, dl
    test al, 16
    jz .pins
    test al, 2                 ; RTS->CTS
    jz .dsr
    or dl, 10h
.dsr:
    test al, 1                 ; DTR->DSR
    jz .ri
    or dl, 20h
.ri:
    test al, 4                 ; OUT1->RI
    jz .carrier
    or dl, 40h
.carrier:
    test al, 8                 ; OUT2->RLSD
    jz .pins
    or dl, 80h
.pins:
    mov ah, [v2_uart_msr]
    mov al, ah
    xor al, dl
    and ah, 15
    test al, 10h
    jz .dsr_delta
    or ah, 1
.dsr_delta:
    test al, 20h
    jz .ri_delta
    or ah, 2
.ri_delta:
    test byte [v2_uart_msr], 40h
    jz .carrier_delta
    test dl, 40h
    jnz .carrier_delta
    or ah, 4                   ; RI trailing edge only
.carrier_delta:
    test al, 80h
    jz .publish_modem
    or ah, 8
.publish_modem:
    or ah, dl
    mov [v2_uart_msr], ah
    call v2_mouse_modem_changed
    jc .failed
    jmp .update
.lsr:
    or al, al
    jnz .outside               ; only the documented write0 DR clear admitted
    and byte [v2_uart_lsr], 0feh
    jmp .update
.msr:
    test byte [v2_uart_mcr], 16
    jz .outside                ; diagnostic low-bit writes only in loop mode
    and al, 15
    and byte [v2_uart_msr], 0f0h
    or [v2_uart_msr], al
.update:
    call v2_uart_irq_update
.ok:
    clc
.failed:
    ret
.transmit:
    test byte [v2_uart_lcr], 40h
    jnz .outside                ; break waveform engine remains unsupported
    call v2_uart_character_period
    jc .outside                 ; no divide-by-zero or guessed baud
    mov [v2_uart_tx_period], ax
    mov [v2_uart_tx_period+2], dx
    cmp byte [v2_pit_active], 0
    jne .clock_ready
    call v2_pit_activate
    jc .failed                  ; no THR store on an unavailable time source
.clock_ready:
    mov al, [v2_io_output_value]
    mov [v2_uart_thr], al
    and byte [v2_uart_lsr], 0dfh
    mov byte [v2_uart_thre_pending], 0
    call v2_uart_irq_update
    cmp byte [v2_uart_tx_active], 0
    jne .ok
    call v2_uart_tx_start
    jmp .ok
.outside:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret

; Firmware inventory before guest entry,only for an explicit COM1 setting.
; Real constructor/provider path,not a harness patch to a DOS/Windows image.
; CFG ownership belongs to the standalone MZ,not flat helper/CPU fixtures.
%ifdef MZ_LAYOUT_ENABLED
v2_uart_bios_inventory:
    cmp byte [v2_config_uart_seen], 0
    je .ok
    xor ax, ax
    xor dx, dx
    call v2_resolve_ram
    jc .failed
    xor ax, ax
    cmp byte [v2_uart_binding], 0
    je .publish
    mov ax, 3f8h
.publish:
    mov [es:400h], ax
    mov ax, [es:410h]
    and ax, 0f1ffh
    cmp byte [v2_uart_binding], 0
    je .equipment
    or ax, 200h
.equipment:
    mov [es:410h], ax
    xor ax, ax
    xor dx, dx
    call v2_operand_written
.ok:
    clc
.failed:
    ret
%endif

section .data
v2_uart_data_masks db 1fh,3fh,7fh,0ffh
db 'V2UA0001'                   ; stop-only observation,never execution input
dw v2_uart_binding,v2_uart_ier,v2_uart_lcr,v2_uart_mcr,v2_uart_lsr
dw v2_uart_msr,v2_uart_iir,v2_uart_thre_pending,v2_uart_irq_high
dw v2_uart_rbr,v2_uart_thr,v2_uart_divisor,v2_uart_tx_active
dw v2_uart_tx_byte,v2_uart_tx_period,v2_uart_tx_left

section .bss
v2_uart_binding resb 1          ; 0absent/1disconnected UART;mouse not admitted
v2_uart_ier resb 1
v2_uart_lcr resb 1              ; adjacent IER/LCR cleared by word reset
v2_uart_mcr resb 1
v2_uart_lsr resb 1
v2_uart_msr resb 1
v2_uart_iir resb 1
v2_uart_thre_pending resb 1
v2_uart_irq_high resb 1
v2_uart_reply resb 1
v2_uart_rbr resb 1
v2_uart_thr resb 1
v2_uart_divisor resw 1
v2_uart_period_numerator resb 6 ; bounded arithmetic scratch,not guest state
v2_uart_period_quotient resd 1
v2_uart_tx_active resb 1
v2_uart_tx_byte resb 1
v2_uart_tx_period resd 1
v2_uart_tx_left resd 1
v2_uart_tx_delta resd 1
section .text
