; Guest 8253 counter 2, binary modes 0..5, low/high count I/O. The gate
; and speaker data are the existing virtual PPI port B bits 0 and 1.
; Only accepted virtual clocks advance the counter. No host speaker I/O.
section .text
v2_pit2_reset:
    push ds
    pop es
    cld
    mov di, v2_pit2_configured
    mov cx, v2_pit2_end-v2_pit2_configured
    xor ax, ax
    rep stosb
    mov byte [v2_pit2_output], 1
    ret

v2_pit2_control:
    cmp byte [v2_pit2_read_phase], 0
    jne v2_pit_bus_closed
    and al, 0f1h              ; binary low/high programming
    cmp al, 0b0h
    jne v2_pit_bus_closed
    cmp byte [v2_pit2_ready], 0
    je .program
    call v2_pit_sync
    jc .done
.program:
    call v2_pit2_value
    push ax                    ; retain the count until a new value loads
    call v2_pit2_reset
    pop word [v2_pit2_held_count]
    mov al, [v2_io_output_value]
    and al, 0eh
    shr al, 1
    cmp al, 6
    jb .mode
    sub al, 4                    ; aliases 6 and 7
.mode:
    mov [v2_pit2_mode], al
    or al, al
    jnz .configured
    mov byte [v2_pit2_output], 0
.configured:
    mov byte [v2_pit2_configured], 1
    clc
.done:
    ret

v2_pit2_write:
    cmp byte [v2_pit2_configured], 0
    je v2_pit_bus_closed
    cmp byte [v2_pit2_read_phase], 0
    jne v2_pit_bus_closed
    mov al, [v2_io_output_value]
    cmp byte [v2_pit2_write_phase], 0
    jne .high
    mov [v2_pit2_low], al
    mov byte [v2_pit2_write_phase], 1
    clc
    ret
.high:
    mov ah, al
    mov al, [v2_pit2_low]
    mov bl, [v2_pit2_mode]
    and bl, 0feh
    cmp bl, 2
    jne .sample
    cmp ax, 1
    je v2_pit_bus_closed
.sample:
    push ax
    call v2_pit_ensure
    pop ax
    jc .done
    mov bl, [v2_pit2_mode]
    cmp bl, 1
    je .triggered
    cmp bl, 5
    je .triggered
    or bl, bl
    jz .start_load
    cmp bl, 4
    je .start_load
    test byte [v2_portB], 1
    jz .load
    cmp byte [v2_pit2_ready], 0
    je .start_load
    cmp byte [v2_pit2_load_wait], 0
    jne .start_load
    jmp .pending
.triggered:
    cmp byte [v2_pit2_running], 0
    je .load                     ; wait for a rising edge
.pending:
    mov [v2_pit2_next_reload], ax
    mov byte [v2_pit2_pending], 1
    jmp .written
.start_load:
    mov byte [v2_pit2_load_wait], 1
    mov word [v2_pit2_phase], 0
    mov byte [v2_pit2_running], 1
.load:
    mov [v2_pit2_reload], ax
    mov byte [v2_pit2_ready], 1
    mov byte [v2_pit2_pending], 0
.written:
    mov byte [v2_pit2_write_phase], 0
    clc
.done:
    ret

v2_pit2_read:
    cmp byte [v2_pit2_configured], 0
    je .read
    cmp byte [v2_pit2_write_phase], 0
    jne v2_pit_bus_closed
    cmp byte [v2_pit2_ready], 0
    je .read
    call v2_pit_sync
    jc .done
.read:
    call v2_pit2_value
    xor byte [v2_pit2_read_phase], 1
    jnz .success
    mov al, ah
.success:
    clc
.done:
    ret

; AX is the live word or the held counting element before the next load.
; Channel 2 tracks full-period phase. Mode 3 count uses phase within a half.
v2_pit2_value:
    mov ax, [v2_pit2_held_count]
    cmp byte [v2_pit2_running], 0
    je .done
    cmp byte [v2_pit2_load_wait], 0
    jne .done
    mov ax, [v2_pit2_reload]
    mov bx, [v2_pit2_phase]
    cmp byte [v2_pit2_mode], 3
    je .square
    sub ax, bx
    ret
.square:
    cmp byte [v2_pit2_output], 0
    jne .phase
    mov cx, ax
    dec cx
    shr cx, 1
    inc cx
    sub bx, cx
.phase:
    or bx, bx
    jz .done
    shl bx, 1
    sub ax, bx
    test byte [v2_pit2_reload], 1
    jz .done
    cmp byte [v2_pit2_output], 0
    je .low
    inc ax
    ret
.low:
    dec ax
.done:
    ret

; AH has the changed port B bits. The caller owns the latch write and
; keyboard handshake. Sampling precedes any change of the gating input.
v2_pit2_portb_write:
    cmp byte [v2_pit2_ready], 0
    je .no_gate_change
    test ah, 1
    jz .no_gate_change
    call v2_pit_ensure
    jc .done
    mov al, [v2_pit2_mode]
    or al, al                   ; pause/resume without reloading
    jz .no_gate_change
    cmp al, 4
    je .no_gate_change
    cmp al, 1
    je .trigger
    cmp al, 5
    jne .periodic
.trigger:
    test byte [v2_io_output_value], 1
    jz .no_gate_change           ; falling edge does not end a one-shot
    call v2_pit2_value
    jmp .restart
.periodic:
    call v2_pit2_value
    mov byte [v2_pit2_output], 1
.restart:
    mov [v2_pit2_held_count], ax
    mov byte [v2_pit2_running], 0
    mov word [v2_pit2_phase], 0
    mov byte [v2_pit2_load_wait], 0
    test byte [v2_io_output_value], 1
    jz .no_gate_change       ; falling gate inhibits and forces OUT high
    mov byte [v2_pit2_load_wait], 1
    mov byte [v2_pit2_running], 1
    cmp byte [v2_pit2_pending], 0
    je .no_gate_change
    mov ax, [v2_pit2_next_reload]
    mov [v2_pit2_reload], ax
    mov byte [v2_pit2_pending], 0
.no_gate_change:
    clc
.done:
    ret

; DX:AX is a shared accepted clock interval with no IRQ0 ownership.
; Phase is measured from the rising edge within the full period. Zero
; divisor means 65536. A complete new count takes effect at the next
; half boundary, unless a new gate trigger reloads it first.
%ifdef V2_SPLIT_CORE
v2_pit2_advance equ v2_pit2_tick_cs_in
section .cold
%else
v2_pit2_advance:
%endif
v2_pit2_tick:
    cmp byte [v2_pit2_running], 0
    je .done
    mov bx, ax
    or bx, dx
    jz .done
    cmp byte [v2_pit2_load_wait], 0
    je .reload_check
    sub ax, 1               ; first input clock loads the count
    sbb dx, 0
    mov byte [v2_pit2_load_wait], 0
    mov byte [v2_pit2_terminal], 0
    test byte [v2_portB], 1
    jnz .reload_check
    test byte [v2_pit2_mode], 1
    jnz .reload_check
    xor ax, ax                  ; modes 0/4 load while inhibited
    xor dx, dx
.reload_check:
    mov bl, [v2_pit2_mode]
    cmp bl, 3
    je .square
    cmp bl, 2
    je .rate
    ; Modes 0/1 rise at terminal count. Modes 4/5 pulse low for
    ; one clock. Continue to count through zero without retriggering.
    mov cx, [v2_pit2_reload]
    sub cx, [v2_pit2_phase]
    dec cx                      ; count zero encodes 65536
    add [v2_pit2_phase], ax
    mov byte [v2_pit2_output], 1
    cmp byte [v2_pit2_terminal], 0
    jne .done
    or dx, dx
    jnz .reached
    cmp ax, cx
    ja .reached
    cmp bl, 4
    jae .done
    mov byte [v2_pit2_output], 0
    ret
.reached:
    mov byte [v2_pit2_terminal], 1
    cmp bl, 4
    jb .done
    sub ax, 1
    sbb dx, 0
    jnz .done
    cmp ax, cx
    jne .done
    mov byte [v2_pit2_output], 0
    ret
.rate:
    cmp byte [v2_pit2_pending], 0
    je .period
    mov bx, [v2_pit2_reload]
    jmp .to_edge
.square:
    cmp byte [v2_pit2_pending], 0
    je .period
    mov bx, [v2_pit2_reload]
    cmp byte [v2_pit2_output], 0
    je .to_edge
    dec bx
    shr bx, 1
    inc bx                 ; ceil(N/2)
.to_edge:
    sub bx, [v2_pit2_phase]
    jnz .short_edge
    or dx, dx                   ; mode 2, phase 0 and reload 65536
    jz .period
    dec dx
    jmp .swap
.short_edge:
    or dx, dx
    jnz .apply_reload
    cmp ax, bx
    jb .period
.apply_reload:
    sub ax, bx
    sbb dx, 0
.swap:
    mov cx, [v2_pit2_next_reload]
    mov [v2_pit2_reload], cx
    mov byte [v2_pit2_pending], 0
    mov word [v2_pit2_phase], 0
    cmp byte [v2_pit2_mode], 2
    je .period
    cmp byte [v2_pit2_output], 0
    je .period             ; old low half ended, new phase is high
    dec cx
    shr cx, 1
    inc cx
    mov [v2_pit2_phase], cx ; old high half ended, new phase is low
.period:
    mov cx, [v2_pit2_reload]
    jcxz .wide_period
    or dx, dx
    jnz .divide
    cmp ax, cx
    jb .sum
.divide:
    cmp dx, cx
    jb .remainder
    push ax
    mov ax, dx
    xor dx, dx
    div cx
    pop ax
.remainder:
    div cx
    mov ax, dx
.sum:
    add ax, [v2_pit2_phase]
    jc .subtract
    cmp ax, cx
    jb .publish
.subtract:
    sub ax, cx
    jmp .publish
.wide_period:
    add ax, [v2_pit2_phase] ; wrapping sum is its own modulo65536
.publish:
    mov [v2_pit2_phase], ax
    dec cx
    cmp byte [v2_pit2_mode], 2
    jne .half
    mov byte [v2_pit2_output], 1
    cmp ax, cx
    jne .done
    dec byte [v2_pit2_output]
    ret
.half:
    shr cx, 1
    inc cx
    mov byte [v2_pit2_output], 1
    cmp ax, cx
    jb .done
    mov byte [v2_pit2_output], 0
.done:
    ret

section .data
db 'V2SP0001'
dw v2_pit2_configured,v2_pit2_ready,v2_pit2_low,v2_pit2_write_phase
dw v2_pit2_reload,v2_pit2_next_reload,v2_pit2_pending,v2_pit2_phase,v2_pit2_output,v2_pit2_load_wait

section .bss
v2_pit2_configured resb 1
v2_pit2_ready resb 1
v2_pit2_low resb 1
v2_pit2_write_phase resb 1
v2_pit2_reload resw 1
v2_pit2_next_reload resw 1
v2_pit2_pending resb 1
v2_pit2_phase resw 1
v2_pit2_output resb 1
v2_pit2_load_wait resb 1
v2_pit2_read_phase resb 1
v2_pit2_held_count resw 1
v2_pit2_mode resb 1
v2_pit2_running resb 1
v2_pit2_terminal resb 1
v2_pit2_end:
