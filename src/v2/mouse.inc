; Microsoft-compatible two-button packet arithmetic. AN519 DS00519C Table1:
; header40h|L5|R4|Y7:6 at3:2|X7:6 at1:0,thenX5:0,Y5:0. PositiveY=down.
; Selected1200baud/7N1 sender;host backend remains separate. No COM forwarding.
; Native AX/BX/CX/FLAGS scratch;DX/SI/DI/BP/DS/ES/SS preserved.
section .text
v2_mouse_encode_packet:
    mov ax, [v2_mouse_dx]
    call v2_mouse_clip_axis
    sub [v2_mouse_dx], ax
    mov bl, al
    mov ax, [v2_mouse_dy]
    call v2_mouse_clip_axis
    sub [v2_mouse_dy], ax
    mov bh, al
    mov cl, [v2_mouse_buttons]
    and cl, 1
%rep 5
    shl cl, 1
%endrep
    mov al, [v2_mouse_buttons]
    and al, 2
%rep 3
    shl al, 1
%endrep
    or cl, al
    or cl, 40h
    mov al, bl
%rep 6
    shr al, 1
%endrep
    or cl, al
    mov al, bh
%rep 4
    shr al, 1
%endrep
    and al, 0ch
    or cl, al
    mov [v2_mouse_packet], cl
    and bx, 3f3fh
    mov [v2_mouse_packet+1], bx
    ret

v2_mouse_clip_axis:
    cmp ax, 127
    jle .negative
    mov ax, 127
    ret
.negative:
    cmp ax, -128
    jge .done
    mov ax, -128
.done:
    ret

; AX=relativeX,DX=relativeY,BL=two-button state. Native input only;never a
; guest instruction or IRQ acknowledgement. Retain 31 complete packets.
; Only a full ring may merge an edge. In that case keep the newest button
; state and accumulate motion with the same signed packet limits.
; AX/BX/CX/DX/SI/DI scratch;BP/DS/ES/SS and caller FLAGS/IF preserved.
v2_mouse_enqueue:
    pushf
    cli
    mov [v2_mouse_input_dx], ax
    mov [v2_mouse_input_dy], dx
    and bl, 3
    mov [v2_mouse_input_buttons], bl
    mov cl, bl
    xor cl, [v2_mouse_host_buttons]
    or ax, dx
    jnz .event
    or cl, cl
    jz .done
.event:
    xor bx, bx
    mov bl, [v2_mouse_tail]
    mov dl, bl
    inc dl
    and dl, 31
    cmp bl, [v2_mouse_head]
    je .append
    dec bl
    and bl, 31
    call .address
    cmp dl, [v2_mouse_head]
    je .full
    cmp byte [si+3], 0          ; keep either edge in its own record
    jne .append
    or cl, cl
    jnz .append
    jmp .merge
.full:
    add word [v2_mouse_merges], 1
    adc word [v2_mouse_merges+2], 0
    or [si+3], cl
.merge:
    mov al, [v2_mouse_input_buttons]
    mov [si+2], al
    mov dx, [v2_mouse_input_dx]
    call v2_mouse_pending_add
    inc si
    mov dx, [v2_mouse_input_dy]
    call v2_mouse_pending_add
    jmp .publish
.append:
    mov bl, [v2_mouse_tail]
    call .address
    mov ax, [v2_mouse_input_dx]
    call v2_mouse_clip_axis
    mov [si], al
    mov ax, [v2_mouse_input_dy]
    call v2_mouse_clip_axis
    mov [si+1], al
    mov al, [v2_mouse_input_buttons]
    mov [si+2], al
    mov [si+3], cl
    mov [v2_mouse_tail], dl      ; complete record precedes publication
.publish:
    mov al, [v2_mouse_input_buttons]
    mov [v2_mouse_host_buttons], al
    mov byte [v2_serial_due], 1
    V2_WORK_SET
.done:
    popf
    ret
.address:
    shl bx, 1
    shl bx, 1
    lea si, [v2_mouse_queue+bx]
    ret

; CF0 publishes one complete event in dx/dy/buttons;CF1 means empty.
; The current event is removed before serial packet splitting,so the host
; producer cannot coalesce into an event the consumer is already using.
v2_mouse_dequeue:
    pushf
    cli
    mov al, [v2_mouse_head]
    cmp al, [v2_mouse_tail]
    je .empty
    xor ah, ah
    mov bx, ax
    call v2_mouse_enqueue.address
    mov al, [si]
    cbw
    mov [v2_mouse_dx], ax
    mov al, [si+1]
    cbw
    mov [v2_mouse_dy], ax
    mov al, [si+2]
    mov [v2_mouse_buttons], al
    inc byte [v2_mouse_head]
    and byte [v2_mouse_head], 31
    popf
    clc
    ret
.empty:
    popf
    stc
    ret

; Signed DX plus pending value at DS:SI,clamped without16-bit wrapping.
v2_mouse_pending_add:
    mov al, [si]
    cbw
    add ax, dx
    jno .clip
    mov ax, 127
    test dx, dx
    jns .store
    mov ax, -128
    jmp .store
.clip:
    call v2_mouse_clip_axis
.store:
    mov [si], al
    ret

; Reset does not acknowledge any IRQ or erase physical held-button state.
v2_mouse_queue_reset:
    pushf
    cli
    mov word [v2_mouse_head], 0
    mov word [v2_mouse_dx], 0
    mov word [v2_mouse_dy], 0
    mov byte [v2_mouse_buttons], 0
    popf
    ret

; Selected virtual power/identification profile:external DTR+RTS asserted,
; UART loopback off. One full1200/7N1 'M' frame follows power-on. This is not
; a claim of original mouse electrical start phase or a laterPnP identifier.
v2_mouse_modem_changed:
    cmp byte [v2_uart_binding], 2
    jne .ok
    mov al, [v2_uart_mcr]
    and al, 13h
    cmp al, 3
    jne .off
    cmp byte [v2_mouse_powered], 1
    je .ok
    call v2_mouse_guest_reset
    mov byte [v2_mouse_powered], 1
    mov byte [v2_mouse_id_pending], 1
    jmp v2_mouse_pump
.off:
    call v2_mouse_guest_reset    ; does NOT clear UART latches or PIC
.ok:
    clc
    ret

v2_mouse_guest_reset:
    mov byte [v2_mouse_powered], 0
    mov byte [v2_mouse_rx_active], 0
    mov byte [v2_mouse_id_pending], 0
    mov byte [v2_mouse_packet_active], 0
    mov byte [v2_mouse_event_active], 0
    mov byte [v2_mouse_packet_pos], 0
    mov byte [v2_mouse_last_buttons], 0
    mov word [v2_mouse_reason], 0
    call v2_mouse_queue_reset
    ret

; Start only with an empty RBR.Each byte gets a full8949 guest PIT CLK
; interval;never reuse elapsed time from before the preceding RBR read.
; The virtual mouse is paced here;INS8250 reception itself is unchanged.
v2_mouse_pump:
    cmp byte [v2_uart_binding], 2
    jne .ok
    cmp byte [v2_mouse_powered], 1
    jne .ok
    test byte [v2_uart_lsr], 1
    jnz .ok
    cmp byte [v2_mouse_rx_active], 0
    jne .arm
    cmp byte [v2_mouse_id_pending], 0
    je .packet_tail
    mov byte [v2_mouse_id_pending], 0
    mov al, 4dh
    jmp .start
.packet_tail:
    cmp byte [v2_mouse_packet_active], 0
    je .event
    xor bx, bx
    mov bl, [v2_mouse_packet_pos]
    mov al, [v2_mouse_packet+bx]
    inc byte [v2_mouse_packet_pos]
    jmp .start
.event:
    call v2_mouse_dequeue
    jnc .new_event
    mov al, [v2_mouse_host_buttons]
    cmp al, [v2_mouse_last_buttons]
    je .ok
    mov [v2_mouse_buttons], al
    mov word [v2_mouse_dx], 0
    mov word [v2_mouse_dy], 0
.new_event:
    mov ax, [v2_mouse_dx]
    or ax, [v2_mouse_dy]
    jnz .packet
    mov al, [v2_mouse_buttons]
    cmp al, [v2_mouse_last_buttons]
    je .ok
.packet:
    call v2_mouse_encode_packet
    mov byte [v2_mouse_event_active], 1
    mov byte [v2_mouse_packet_active], 1
    mov byte [v2_mouse_packet_pos], 1
    mov al, [v2_mouse_packet]
.start:
    mov [v2_mouse_rx_byte], al
    mov word [v2_mouse_rx_left], 8949
    mov word [v2_mouse_rx_left+2], 0
    mov byte [v2_mouse_rx_active], 1
.arm:
    call v2_serial_arm
.ok:
    clc
    ret

; DX:AX accepted guest PIT CLK.At most one byte transfers per call.Hold
; completed data instead of overwriting unread RBR;no future-byte backdating.
v2_mouse_advance:
    cmp byte [v2_uart_binding], 2
    jne .ok
    cmp byte [v2_mouse_powered], 1
    jne .ok
    cmp byte [v2_mouse_rx_active], 0
    je v2_mouse_pump
    cmp dx, [v2_mouse_rx_left+2]
    jb .within
    ja .complete
    cmp ax, [v2_mouse_rx_left]
    jb .within
.complete:
    test byte [v2_uart_lsr], 1
    jz .format
    mov word [v2_mouse_rx_left], 0
    mov word [v2_mouse_rx_left+2], 0
    jmp .ok
.format:
    cmp word [v2_uart_divisor], 96
    jne .framing
    mov al, [v2_uart_lcr]
    and al, 7fh
    cmp al, 2
    jne .framing
    xor ah, ah
.receive:
    mov al, [v2_mouse_rx_byte]
    call v2_uart_receive_complete
    mov byte [v2_mouse_rx_active], 0
    cmp byte [v2_mouse_packet_active], 0
    je .ok
    cmp byte [v2_mouse_packet_pos], 3
    jb .ok
    mov byte [v2_mouse_packet_active], 0
    mov byte [v2_mouse_event_active], 0
    mov al, [v2_mouse_buttons]
    mov [v2_mouse_last_buttons], al
    jmp .ok
.within:
    sub [v2_mouse_rx_left], ax
    sbb [v2_mouse_rx_left+2], dx
.ok:
    clc
    ret
.framing:
    ; Character-level receiver. Report FE on a mismatched line, leaving
    ; the masked sender byte available for a normal LSR/RBR drain.
    mov ah, 8
    jmp .receive

section .bss
v2_mouse_dx resw 1
v2_mouse_dy resw 1
v2_mouse_buttons resb 1
v2_mouse_packet resb 3
v2_mouse_head resb 1
v2_mouse_tail resb 1
v2_mouse_merges resd 1         ; lifetime count, survives guest power cycles
v2_mouse_host_buttons resb 1
v2_mouse_input_dx resw 1
v2_mouse_input_dy resw 1
v2_mouse_input_buttons resb 1
v2_mouse_queue resb 32*4        ;31 queued tuples plus the empty-slot sentinel
v2_mouse_powered resb 1
v2_mouse_rx_active resb 1
v2_mouse_rx_byte resb 1
v2_mouse_rx_left resd 1
v2_mouse_rx_delta resd 1
v2_mouse_id_pending resb 1
v2_mouse_packet_active resb 1
v2_mouse_event_active resb 1
v2_mouse_packet_pos resb 1
v2_mouse_last_buttons resb 1
v2_mouse_reason resw 1
section .text
