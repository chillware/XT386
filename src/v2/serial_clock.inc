; Serial service borrows the existing retirement boundary budget. Timer
; sampling remains256 and IRQ pacing is untouched. Active wire frames get
; a conservative4-retirement poll;time/bytes come only from the real source,
; never from this instruction count.Virtual mouse sleeps on unread RBR.
section .text
v2_serial_reset:
    mov byte [v2_serial_active], 0
    mov byte [v2_serial_due], 0
    mov word [v2_serial_countdown], 0
    ret
v2_serial_arm:
    mov byte [v2_serial_active], 1
    mov byte [v2_serial_due], 0
    mov word [v2_serial_countdown], 4
    V2_WORK_SET
    ret

; AX=published retired delta;preserve all GPRs and the other countdowns.
v2_serial_account:
    cmp [v2_serial_countdown], ax
    ja .within
    mov word [v2_serial_countdown], 0
    mov byte [v2_serial_due], 1
    V2_COLD_WORK_SET
    ret
.within:
    sub [v2_serial_countdown], ax
    ret

; Reconcile source activity atomically with asynchronous host queue changes.
; Never clear work_pending,IRR,ISR,shadow or a timer count here.
v2_serial_sampled:
    pushf
    cli
    mov byte [v2_serial_due], 0
    mov byte [v2_serial_active], 0
    mov word [v2_serial_countdown], 0
    cmp byte [v2_uart_tx_active], 0
    jne .active
    ; TX/loopback above never waits for mouse receive availability.
    test byte [v2_uart_lsr], 1
    jnz .done
    cmp byte [v2_mouse_rx_active], 0
    jne .active
    cmp byte [v2_mouse_powered], 1
    jne .done
    mov al, [v2_mouse_head]
    cmp al, [v2_mouse_tail]
    je .done
    mov byte [v2_serial_due], 1
    V2_WORK_SET
    jmp .done
.active:
    mov byte [v2_serial_active], 1
    mov word [v2_serial_countdown], 4
.done:
    popf
    ret

v2_serial_poll:
    mov byte [v2_serial_due], 0
    cmp byte [v2_serial_active], 0
    jne .time
    cmp byte [v2_mouse_powered], 1
    jne .sampled
.time:
    cmp byte [v2_pit_active], 0
    jne .sync
    call v2_pit_activate
    jmp .after_time
.sync:
    call v2_pit_sync
.after_time:
    jc .failed
.sampled:
    call v2_serial_sampled
    call v2_clock_schedule
    clc
.failed:
    ret

section .bss
v2_serial_active resb 1
v2_serial_due resb 1
v2_serial_countdown resw 1
section .text
