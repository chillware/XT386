; Native8086 channel0 binary mode2/3 counter core. Not yet product-linked.
; Input to advance is an independently supplied oscillator delta DX:AX.
; Mode3 phase is within its current output half;mode2 phase is within N.
; N=0 encodes65536. No guest state, host PIT programming or PIC acknowledge.
section .text
v2_pit_counter_reset:
    mov byte [v2_pit_mode], 3
    mov word [v2_pit0_reload], 0
    mov word [v2_pit_phase], 0
    mov byte [v2_pit_output], 1
    mov byte [v2_pit_enabled], 1
    mov byte [v2_pit_load_wait], 0
    mov byte [v2_pit_reload_pending], 0
    mov word [v2_pit_next_reload], 0
    mov word [v2_pit_delta], 0
    mov word [v2_pit_delta+2], 0
    mov word [v2_pit_edge_count], 0
    mov word [v2_pit_edge_count+2], 0
    ret

; Current interval length DX:AX. In mode3 this is the high/low half.
v2_pit_duration:
    mov ax, [v2_pit0_reload]
    xor dx, dx
    cmp byte [v2_pit_mode], 2
    jne .square
    or ax, ax
    jnz .done
    inc dx
    ret
.square:
    cmp byte [v2_pit_output], 0
    je .low
    dec ax
    shr ax, 1
    inc ax                     ; ceil(N/2),including encoded65536
    ret
.low:
    or ax, ax
    jnz .halve
    mov ax, 8000h
    ret
.halve:
    shr ax, 1
.done:
    ret

; Stable current counter word AX. The caller owns latching/read phases.
v2_pit_counter_value:
    mov ax, [v2_pit0_reload]
    mov bx, [v2_pit_phase]
    cmp byte [v2_pit_mode], 2
    jne .square
    sub ax, bx
    ret
.square:
    or bx, bx
    jz .done                    ; odd N is reloaded at each output change
    shl bx, 1
    sub ax, bx
    test byte [v2_pit0_reload], 1
    jz .done
    cmp byte [v2_pit_output], 0
    je .low
    inc ax                     ; first high-phase clock decrements by1
    ret
.low:
    dec ax                     ; first low-phase clock decrements by3
.done:
    ret

; Reduce DX:AX modulo full N into AX. A full cycle contains a rising edge
; in either mode. Two native16-bit DIVs avoid overflow for large deltas.
v2_pit_full_periods:
    mov cx, [v2_pit0_reload]
    or cx, cx
    jnz .finite
    or dx, dx
    jz .done
    add [v2_pit_edge_count], dx
    adc word [v2_pit_edge_count+2], 0
    ret
.finite:
    or dx, dx
    jnz .has_period
    cmp ax, cx
    jb .done
.has_period:
    mov bx, ax
    mov ax, dx
    xor dx, dx
    div cx
    mov di, ax
    mov ax, bx
    div cx
    add [v2_pit_edge_count], ax
    adc [v2_pit_edge_count+2], di
    mov ax, dx
.done:
    ret

v2_pit_apply_reload:
    cmp byte [v2_pit_reload_pending], 0
    je .done
    mov ax, [v2_pit_next_reload]
    mov [v2_pit0_reload], ax
    mov byte [v2_pit_reload_pending], 0
.done:
    ret

v2_pit_advance:
    ; Valid-but-unimplemented domains are rejected before device mutation.
    cmp word [v2_pit0_reload], 1
    je .closed
    cmp byte [v2_pit_mode], 2
    je .valid
    cmp byte [v2_pit_mode], 3
    jne .closed
.valid:
    mov [v2_pit_delta], ax
    mov [v2_pit_delta+2], dx
    mov word [v2_pit_edge_count], 0
    mov word [v2_pit_edge_count+2], 0
    cmp byte [v2_pit_enabled], 0
    je .done
    mov bx, ax
    or bx, dx
    jz .done
    cmp byte [v2_pit_load_wait], 0
    je .running
    sub word [v2_pit_delta], 1
    sbb word [v2_pit_delta+2], 0
    mov byte [v2_pit_load_wait], 0
.running:
    call v2_pit_duration
    sub ax, [v2_pit_phase]
    sbb dx, 0
    mov bx, [v2_pit_delta+2]
    cmp bx, dx
    jb .within
    ja .boundary
    cmp [v2_pit_delta], ax
    jb .within
.boundary:
    sub [v2_pit_delta], ax
    sbb [v2_pit_delta+2], dx
    cmp byte [v2_pit_mode], 2
    je .rate
    xor byte [v2_pit_output], 1
    cmp byte [v2_pit_output], 0
    je .square_reload
    inc word [v2_pit_edge_count]
    adc word [v2_pit_edge_count+2], 0
.square_reload:
    ; Mode3 reloads at each half's terminal count,not only rising edges.
    call v2_pit_apply_reload
    mov ax, [v2_pit_delta]
    mov dx, [v2_pit_delta+2]
    call v2_pit_full_periods
    mov [v2_pit_delta], ax     ; remainder is strictly below full N
    call v2_pit_duration
    mov bx, [v2_pit_delta]
    cmp bx, ax
    jb .square_phase
    sub bx, ax
    xor byte [v2_pit_output], 1
    cmp byte [v2_pit_output], 0
    je .square_phase
    inc word [v2_pit_edge_count]
    adc word [v2_pit_edge_count+2], 0
.square_phase:
    mov [v2_pit_phase], bx
    jmp .edge
.rate:
    mov word [v2_pit_edge_count], 1
    call v2_pit_apply_reload
    mov ax, [v2_pit_delta]
    mov dx, [v2_pit_delta+2]
    call v2_pit_full_periods
    mov [v2_pit_phase], ax
    jmp .rate_output
.within:
    mov ax, [v2_pit_delta]
    add [v2_pit_phase], ax
    cmp byte [v2_pit_mode], 2
    jne .edge
.rate_output:
    mov ax, [v2_pit0_reload]
    dec ax
    mov byte [v2_pit_output], 1
    cmp [v2_pit_phase], ax
    jne .edge
    mov byte [v2_pit_output], 0 ; mode2's last count is the one-clock low pulse
.edge:
    mov ax, [v2_pit_edge_count]
    or ax, [v2_pit_edge_count+2]
    je .done
    jmp v2_pit_edges           ; exact edge credit plus coalesced PIC IRR
.done:
    clc
    ret
.closed:
    stc
    ret

section .bss
v2_pit_mode resb 1
v2_pit0_reload resw 1
v2_pit_phase resw 1
v2_pit_output resb 1
v2_pit_enabled resb 1
v2_pit_load_wait resb 1
v2_pit_reload_pending resb 1
v2_pit_next_reload resw 1
v2_pit_delta resd 1
v2_pit_edge_count resd 1
