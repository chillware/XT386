; Binary channel 0 mode 2/3 byte bus and the 8254 count-only read-back.
; v2_pit_sync supplies monotonic elapsed CLK and advances the counter core.
; v2_pit_activate initializes the existing post-BIOS mode3 source phase.
section .text
v2_pit_bus_reset:
    call v2_pit_counter_reset
    xor ax, ax
    mov [v2_pit0_low], ax       ; low byte + write phase
    mov [v2_pit_latched], ax    ; latch valid + latch read phase
    mov [v2_pit_latch_value], ax
    mov [v2_pit_active], al
    mov [v2_pit_new_mode], al
    mov [v2_pit_read_phase], al
    mov byte [v2_pit_access], 3
    ret

v2_pit_bus_read:
    cmp ax, 40h
    jne v2_pit_bus_closed      ; no readable control register on8253
    call v2_pit_ensure
    jc .return
    cmp byte [v2_pit_enabled], 0
    je v2_pit_bus_closed
    cmp byte [v2_pit_load_wait], 0
    jne v2_pit_bus_closed      ; no invented pre-first-clock count
    cmp byte [v2_pit_latched], 0
    je .live
    mov ax, [v2_pit_latch_value]
    cmp byte [v2_pit_access], 3
    jne .single_latch
    cmp byte [v2_pit_latch_phase], 0
    jne .latched_high
    mov byte [v2_pit_latch_phase], 1
    clc
    ret
.latched_high:
    mov byte [v2_pit_latch_phase], 0
    mov byte [v2_pit_latched], 0
    mov al, ah
    clc
    ret
.single_latch:
    mov byte [v2_pit_latched], 0
    cmp byte [v2_pit_access], 1
    je .success
    mov al, ah
    jmp .success
.live:
    call v2_pit_counter_value
    cmp byte [v2_pit_access], 1
    je .success
    cmp byte [v2_pit_access], 2
    je .high
    xor byte [v2_pit_read_phase], 1
    cmp byte [v2_pit_read_phase], 1
    je .success
.high:
    mov al, ah
.success:
    clc
.return:
    ret

v2_pit_ensure:
    cmp byte [v2_pit_active], 0
    je v2_pit_activate
    jmp v2_pit_sync

v2_pit_bus_write:
    cmp ax, 43h
    je .control
    cmp ax, 42h
    je v2_pit2_write
    cmp ax, 40h
    jne v2_pit_bus_closed
    cmp byte [v2_pit_latched], 0
    jne v2_pit_bus_closed
    cmp byte [v2_pit_read_phase], 0
    jne v2_pit_bus_closed      ; complete programmed read before WR
    cmp byte [v2_pit_active], 0
    je .legacy_data
    call v2_pit_sync
    jc .return
    mov al, [v2_io_output_value]
    cmp byte [v2_pit_access], 1
    je .low_only
    cmp byte [v2_pit_access], 2
    je .high_only
    cmp byte [v2_pit0_phase], 0
    jne .second
.first:
    mov [v2_pit0_low], al
    mov byte [v2_pit0_phase], 1
    clc
    ret
.second:
    mov ah, al
    mov al, [v2_pit0_low]
    jmp .complete
.low_only:
    xor ah, ah
    jmp .complete
.high_only:
    mov ah, al
    xor al, al
.complete:
    cmp ax, 1
    je v2_pit_bus_closed      ; count1 mode2/3 is not admitted
    mov byte [v2_pit0_phase], 0
    cmp byte [v2_pit_enabled], 0
    je .initial_load
    mov [v2_pit_next_reload], ax
    mov byte [v2_pit_reload_pending], 1
    clc
    ret
.initial_load:
    mov [v2_pit0_reload], ax
    mov word [v2_pit_phase], 0
    mov byte [v2_pit_output], 1
    mov byte [v2_pit_load_wait], 1
    mov byte [v2_pit_enabled], 1
    mov byte [v2_pit_reload_pending], 0
    clc
    ret
.legacy_data:
    ; Lazy phase sampling,not an alternative device: before a counter read
    ; or reprogramming,identical post-BIOS zero reloads retain the already
    ; admitted BIOS-clock path and cannot change the oscillator period.
    mov al, [v2_io_output_value]
    cmp byte [v2_pit0_phase], 0
    je .first
    mov ah, al
    mov al, [v2_pit0_low]
    or ax, ax
    jnz .activate_data
    mov byte [v2_pit0_phase], 0
    clc
    ret
.activate_data:
    cmp ax, 1
    je v2_pit_bus_closed
    push ax
    call v2_pit_activate
    pop ax
    jc .return
    jmp .complete
.control:
    mov al, [v2_io_output_value]
    cmp al, 80h
    jb .ordinary_control
    cmp al, 0c0h
    jb v2_pit2_control
    cmp al, 0d2h              ; Intel 8254 Figs. 10/13: count only, counter 0
    je .latch
    jmp v2_pit_bus_closed     ; status and other counter read-back stay closed
.ordinary_control:
    test al, 40h
    jnz v2_pit_bus_closed     ; channel 1 stays closed
    test al, 30h
    jz .latch
    test al, 1
    jnz v2_pit_bus_closed     ; BCD remains an explicit device frontier
    and al, 06h               ; modes 6/7 alias 2/3
    cmp al, 4
    je .rate
    cmp al, 6
    jne v2_pit_bus_closed
    mov byte [v2_pit_new_mode], 3
    jmp .mode
.rate:
    mov byte [v2_pit_new_mode], 2
.mode:
    cmp byte [v2_pit_latched], 0
    jne v2_pit_bus_closed
    cmp byte [v2_pit_read_phase], 0
    jne v2_pit_bus_closed
    call v2_pit_ensure
    jc .return
    mov al, [v2_pit_new_mode]
    mov [v2_pit_mode], al
    mov al, [v2_io_output_value]
    shr al, 1
    shr al, 1
    shr al, 1
    shr al, 1
    and al, 3
    mov [v2_pit_access], al
    mov byte [v2_pit_enabled], 0
    mov byte [v2_pit0_phase], 0
    mov byte [v2_pit_load_wait], 0
    mov byte [v2_pit_reload_pending], 0
    mov word [v2_pit_phase], 0
    cmp byte [v2_pit_output], 0
    jne .mode_high
    mov byte [v2_pit_output], 1
    mov word [v2_pit_edge_count], 1
    mov word [v2_pit_edge_count+2], 0
    jmp v2_pit_edges           ; real modeled output low-to-high transition
.mode_high:
    mov byte [v2_pit_output], 1
    clc
.return:
    ret
.latch:
    cmp byte [v2_pit_latched], 0
    jne .return               ; preserve the unread latch and its byte phase
    cmp byte [v2_pit_read_phase], 0
    jne v2_pit_bus_closed
    cmp byte [v2_pit0_phase], 0
    jne v2_pit_bus_closed
    call v2_pit_ensure
    jc .return
    cmp byte [v2_pit_enabled], 0
    je v2_pit_bus_closed
    cmp byte [v2_pit_load_wait], 0
    jne v2_pit_bus_closed
    call v2_pit_counter_value
    mov [v2_pit_latch_value], ax
    mov byte [v2_pit_latched], 1
    mov byte [v2_pit_latch_phase], 0
    clc
    ret

v2_pit_bus_closed:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret

section .bss
v2_pit0_low resb 1
v2_pit0_phase resb 1
v2_pit_access resb 1
v2_pit_read_phase resb 1
v2_pit_latched resb 1
v2_pit_latch_phase resb 1
v2_pit_latch_value resw 1
v2_pit_active resb 1
v2_pit_new_mode resb 1
