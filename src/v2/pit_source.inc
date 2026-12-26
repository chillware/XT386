; Passive outer-PC time backend. NOT guest port passthrough/programming.
; Requires outer BIOS IRQ0/PIT0 mode3 binary65536,as in the owned DOS profile.
; The8253 count repeats in its two halves. Between frequent same-tick samples
; detect its wrap;after a gap choose the earlier half. Thus this is a declared
; monotonic BIOS/PIT interval policy,NOT an exact physical phase timestamp.
; An outer BIOS IRQ may still be pending during the passive CLI/latch.
; Hold ambiguous same-tick samples without publishing a guessed timestamp.
; The next accepted stamp subtracts the last accepted timestamp,retaining all
; elapsed debt. After256 consecutive holds,reason6 closes the source;that is
; an explicit sample-count health bound,not an estimate of physical time.
; No guest tick,IRR,ISR or shadow is cleared by this source policy.
; First/gapped samples retain up to a half-period ambiguity plus BIOS IRQ
; latency. Never claim silicon-cycle timing from this backend.
section .text
v2_pit_source_reset:
    push ds
    pop es
    cld
    mov di, v2_pit_source_tick
    mov cx, v2_pit_source_end-v2_pit_source_tick
    xor ax, ax
    rep stosb
    ret

; DX:AX=elapsed CLK,source_phase=current selected full-period phase.
; BP/DS/SS preserved. Only count-latch/read commands touch outer hardware.
v2_pit_source_stamp:
    push bp
    pushf
    pop word [v2_pit_source_host_flags] ; actual caller flags,not guest EFLAGS
    push word [v2_pit_source_host_flags]
    cli
    call v2_clock_native
    push cx
    push dx
    xor al, al
    out 43h, al
    in al, 40h
    mov bl, al
    in al, 40h
    mov bh, al
    pop dx
    pop cx
    popf
    pop bp
    cld
    mov byte [v2_pit_source_reason], 1
    test bl, 1
    jnz .closed               ; not the declared even-count outer source
    mov byte [v2_pit_source_reason], 2
    cmp cx, 18h
    ja .closed
    jb .valid_tick
    cmp dx, 0b0h
    jae .closed
.valid_tick:
    mov [v2_pit_now_tick], dx
    mov [v2_pit_now_tick+2], cx
    neg bx
    shr bx, 1                 ; phase modulo32768 in native mode3
    mov [v2_pit_now_mod], bx
    mov byte [v2_pit_now_half], 0
    cmp byte [v2_pit_source_valid], 0
    je .first
    mov ax, dx
    mov dx, cx
    sub ax, [v2_pit_source_tick]
    sbb dx, [v2_pit_source_tick+2]
    jnc .day
    add ax, 0b0h
    adc dx, 18h
.day:
    mov byte [v2_pit_source_reason], 3
    or dx, dx
    jnz .closed               ; no guessed >one-hour unattended interval
    mov di, ax                ; whole outer ticks in this sample interval
    or ax, ax
    jnz .new_tick
    mov al, [v2_pit_source_half]
    mov [v2_pit_now_half], al
    cmp bx, [v2_pit_source_mod]
    jae .phase
    mov byte [v2_pit_source_reason], 4
    or al, al
    jnz .defer                ; retain debt until the coarse source advances
    mov byte [v2_pit_now_half], 1
    jmp .phase
.new_tick:
    inc word [v2_pit_source_ambiguities]
.phase:
    cmp byte [v2_pit_now_half], 0
    je .phase_ready
    or bx, 8000h
.phase_ready:
    mov cx, bx                ; selected current phase
    mov ax, bx
    mov dx, di
    sub ax, [v2_pit_source_phase]
    sbb dx, 0
    mov byte [v2_pit_source_reason], 5
    jc .closed
    jmp .publish
.first:
    mov cx, bx
    xor ax, ax
    xor dx, dx
    inc word [v2_pit_source_ambiguities]
.publish:
    mov word [v2_pit_source_defer_run], 0
    mov [v2_pit_source_phase], cx
    mov bx, [v2_pit_now_tick]
    mov [v2_pit_source_tick], bx
    mov bx, [v2_pit_now_tick+2]
    mov [v2_pit_source_tick+2], bx
    mov bx, [v2_pit_now_mod]
    mov [v2_pit_source_mod], bx
    mov bl, [v2_pit_now_half]
    mov [v2_pit_source_half], bl
    mov byte [v2_pit_source_valid], 1
    mov byte [v2_pit_source_reason], 0
    test byte [v2_portB], 1
    jnz .speaker_clock
    cmp byte [v2_pit2_running], 0
    je .speaker_sampled
    cmp byte [v2_pit2_load_wait], 0
    jne .speaker_clock
    test byte [v2_pit2_mode], 1   ; triggered modes 1/5 run with gate low
    jz .speaker_sampled
.speaker_clock:
    push ax
    push dx
    call v2_pit2_advance
    pop dx
    pop ax
.speaker_sampled:
%ifdef V2_UART_CLOCK_SOURCE
    push ax
    push dx
    call v2_uart_advance         ; same accepted interval,never sampled twice
    pop dx
    pop ax
    push ax
    push dx
    call v2_mouse_advance
    pop dx
    pop ax
    jc .serial_failed
    push ax
    push dx
    call v2_serial_sampled
    pop dx
    pop ax
%endif
    clc
    ret
%ifdef V2_UART_CLOCK_SOURCE
.serial_failed:
    stc                         ; preserve the actual selected-source frontier
    ret
%endif
.defer:
    inc word [v2_pit_source_deferred]
    adc word [v2_pit_source_deferred+2], 0
    inc word [v2_pit_source_defer_run]
    cmp word [v2_pit_source_defer_run], 256
    jb .held
    mov byte [v2_pit_source_reason], 6
    jmp .closed
.held:
    xor ax, ax
    xor dx, dx
    clc
    ret
.closed:
    ; Source failure is a native/event boundary,never a guest #PF/#GP or
    ; fabricated counter byte. Prior device/PIC state remains intact.
    mov word [v2_native_error], 0fe07h
    mov word [v2_stop], V2_EVENT_FRONTIER
    stc
    ret

v2_pit_activate:
    ; Coarse BIOS credit already accounts through this last tick. Materialize
    ; only the unaccounted interval and phase,not a second copy of its edges.
    mov ax, [v2_clock_previous]
    mov [v2_pit_source_tick], ax
    mov ax, [v2_clock_previous+2]
    mov [v2_pit_source_tick+2], ax
    mov word [v2_pit_source_phase], 0
    mov word [v2_pit_source_mod], 0
    mov byte [v2_pit_source_half], 0
    mov byte [v2_pit_source_valid], 1
    inc word [v2_pit_source_ambiguities]
    call v2_pit_source_stamp
    jc .return
    mov byte [v2_pit_active], 1
    jmp v2_pit_advance         ; initial selected mode3 phase was zero
.return:
    ret

v2_pit_sync:
    call v2_pit_source_stamp
    jc .return
    call v2_pit_advance
    jnc .return
    mov word [v2_stop], V2_FRONTIER
.return:
    ret

; The standing BIOS folding contract counts actual elapsed PIT edges once.
; It still requires the exact owned IVT08/1C/stub and all old admission
; checks. A custom handler/remapped PIC declines folding as before. This
; never acknowledges or clears a real PIC request,ISR or interrupt shadow.
v2_pit_edges:
    mov ax, [v2_clock_due]
    mov dx, [v2_clock_due+2]
    cmp byte [v2_clock_pending], 0
    je .new
    cmp byte [v2_clock_covered], 0
    jne .new
    add ax, 1
    adc dx, 0
    jc .overflow
.new:
    add ax, [v2_pit_edge_count]
    adc dx, [v2_pit_edge_count+2]
    jc .overflow
    mov [v2_clock_due], ax
    mov [v2_clock_due+2], dx
    call v2_queue_irq
    mov byte [v2_clock_covered], 1
    clc
    ret
.overflow:
    mov word [v2_native_error], 0fe06h
    mov word [v2_stop], V2_EVENT_FRONTIER
    stc
    ret

section .bss
v2_pit_source_tick resd 1
v2_pit_source_host_flags resw 1
v2_pit_source_phase resw 1
v2_pit_source_mod resw 1
v2_pit_source_half resb 1
v2_pit_source_valid resb 1
v2_pit_source_reason resb 1
v2_pit_source_ambiguities resw 1
v2_pit_source_deferred resd 1
v2_pit_source_defer_run resw 1
v2_pit_now_tick resd 1
v2_pit_now_mod resw 1
v2_pit_now_half resb 1
v2_pit_source_end:
