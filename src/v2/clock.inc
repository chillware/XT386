; Selected virtual-clock policy, not physical PIT/8259 timing.
%ifndef V2_CHECKED_COPY
V2_CLOCK_IRQ_RETIREMENTS equ 4096
%endif
%ifndef V2_CHECKED_COPY
V2_DAY_LOW equ 00b0h
%endif
%ifndef V2_CHECKED_COPY
V2_DAY_HIGH equ 0018h
%endif
%ifndef V2_SHARED_DATA_ONLY
section .text
v2_clock_reset:
    mov word [v2_clock_previous], 0
    mov word [v2_clock_previous+2], 0
    mov word [v2_clock_due], 0
    mov word [v2_clock_due+2], 0
    mov word [v2_clock_folded], 0
    mov word [v2_clock_folded+2], 0
    mov word [v2_clock_pace], 0
    mov word [v2_clock_adapt_spacing], V2_CLOCK_IRQ_RETIREMENTS
    mov word [v2_clock_adapt_active], 0
    mov byte [v2_clock_adapt_valid], 0
    mov word [v2_clock_adapt_samples], 0
    mov word [v2_clock_adapt_samples+2], 0
    mov word [v2_clock_adapt_last], 0
    mov word [v2_clock_adapt_last+2], 0
    mov word [v2_clock_adapt_saturated], 0
    mov word [v2_clock_adapt_saturated+2], 0
    mov byte [v2_clock_credit], 0
    mov byte [v2_clock_covered], 0
    mov byte [v2_clock_blocked], 0
    call v2_clock_native
    cmp cx, V2_DAY_HIGH
    ja v2_clock_sample.source_outside
    jb .valid
    cmp dx, V2_DAY_LOW
    jae v2_clock_sample.source_outside
.valid:
    mov [v2_clock_previous], dx
    mov [v2_clock_previous+2], cx
    ret
v2_clock_native:
    ; BIOS consumes the rollover flag/count that the outer DOS clock uses.
    ; Return it before admitting another IRQ0, including inside a PIT latch.
    pushf
    cli
    xor ax, ax
    int 1ah
    or al, al
    jz .ready
    push es
    push ax
    xor ax, ax
    mov es, ax
    pop ax
    add [es:0470h], al
    pop es
.ready:
    popf
    cld
    ; Keep BIOS and PIT samples in time-of-day units. Shift the two
    ; reporting origins once per observed midnight, including on reset.
    cmp cx, [v2_host_last_tick+2]
    ja .save
    jb .rollover
    cmp dx, [v2_host_last_tick]
    jae .save
.rollover:
    inc word [v2_rtc_days]
    sub word [v2_start_ticks], V2_DAY_LOW
    sbb word [v2_start_ticks+2], V2_DAY_HIGH
    sub word [v2_guest_start_ticks], V2_DAY_LOW
    sbb word [v2_guest_start_ticks+2], V2_DAY_HIGH
.save:
    mov [v2_host_last_tick], dx
    mov [v2_host_last_tick+2], cx
    ret
v2_clock_sample:
    call v2_keyboard_poll         ; nonblocking, bounded owned word frontend
%ifdef V2_HOST_BREAK_STOP
    cmp word [v2_stop], V2_HOST_BREAK_STOP
    je .pit_return
%endif
    cmp byte [v2_pit_active], 0
    jne .pit_sample
    call v2_clock_native
    cmp cx, V2_DAY_HIGH
    ja .source_outside
    jb .source_valid
    cmp dx, V2_DAY_LOW
    jae .source_outside
.source_valid:
    mov ax, dx
    mov bx, cx
    sub dx, [v2_clock_previous]
    sbb cx, [v2_clock_previous+2]
    jnc .delta
    add dx, V2_DAY_LOW
    adc cx, V2_DAY_HIGH
.delta:
    mov [v2_clock_previous], ax
    mov [v2_clock_previous+2], bx
    mov word [v2_clock_countdown], 256
    call v2_clock_schedule
    cmp byte [v2_clock_pending], 0
    je .elapsed
    cmp byte [v2_clock_covered], 0
    jne .elapsed
    add word [v2_clock_due], 1
    adc word [v2_clock_due+2], 0
    jc .overflow
    mov byte [v2_clock_covered], 1
.elapsed:
    add [v2_clock_due], dx
    adc [v2_clock_due+2], cx
    jc .overflow
    mov ax, cx
    or ax, dx
    jz v2_clock_maintain
    call v2_queue_irq
    mov byte [v2_clock_covered], 1
    jmp v2_clock_maintain
.pit_sample:
    call v2_pit_sync
    jc .pit_return
    mov ax, [v2_pit_source_tick]
    mov [v2_clock_previous], ax
    mov ax, [v2_pit_source_tick+2]
    mov [v2_clock_previous+2], ax
    mov word [v2_clock_countdown], 256
    call v2_clock_schedule
    jmp v2_clock_maintain
.pit_return:
    ret

.overflow:
    mov word [v2_native_error], 0fe06h
.source_outside:
    mov word [v2_stop], V2_EVENT_FRONTIER
    ret

; Only a device edge queues IRR. This never acknowledges or clears service.
v2_queue_irq:
    mov byte [v2_clock_pending], 1
    V2_COLD_WORK_SET             ; only clock_sample,at a checked boundary
    ret

; Called after actual guest retirement/context publication. These are clock
; credit latches, not an observer/profiler or a fabricated guest handler.
v2_clock_completed:
    call v2_clock_account
    call v2_clock_adapt_completed
.credit:
    cmp byte [v2_clock_credit], 0
    je .maintain
    cmp word [v2_segments+2], 0f000h
    jne .returned
    cmp word [v2_segments+6], 0040h
    jne .returned
    cmp word [v2_eip], 0ff0ch       ; actual unprefixed owned ADD ended here
    jne .returned
    cmp word [v2_eip+2], 0
    jne .returned
    cmp byte [v2_opcode], 83h
    jne .returned
    cmp byte [v2_modrm], 06h
    jne .returned
    mov bx, bp
    sub bx, [v2_instruction_start]
    cmp bx, 5
    jne .returned
    mov ax, [v2_clock_due]
    or ax, [v2_clock_due+2]
    jz .consumed
    sub word [v2_clock_due], 1
    sbb word [v2_clock_due+2], 0
.consumed:
    mov byte [v2_clock_credit], 0
    jmp .maintain
.returned:
    mov ax, [v2_segments+2]
    cmp ax, [v2_clock_return_cs]
    jne .maintain
    mov ax, [v2_segments+4]
    cmp ax, [v2_clock_return_ss]
    jne .maintain
    mov ax, [v2_eip]
    cmp ax, [v2_clock_return_ip]
    jne .maintain
    mov ax, [v2_eip+2]
    cmp ax, [v2_clock_return_ip+2]
    jne .maintain
    mov ax, [v2_regs+16]
    cmp ax, [v2_clock_return_sp]
    jne .maintain
    mov ax, [v2_regs+18]
    cmp ax, [v2_clock_return_sp+2]
    jne .maintain
    mov byte [v2_clock_credit], 0
.maintain:
    mov ax, [v2_clock_due]
    or ax, [v2_clock_due+2]
    jz .done
    jmp v2_clock_maintain
.done:
    ret

v2_clock_origin:
    call v2_clock_adapt_origin
    cmp byte [v2_clock_credit], 0
    jne .done
    mov ax, [v2_segments+2]
    mov [v2_clock_return_cs], ax
    mov ax, [v2_segments+4]
    mov [v2_clock_return_ss], ax
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    mov [v2_clock_return_ip], ax
    mov [v2_clock_return_ip+2], dx
    mov ax, [v2_regs+16]
    mov dx, [v2_regs+18]
    mov [v2_clock_return_sp], ax
    mov [v2_clock_return_sp+2], dx
.done:
    ret
v2_clock_irq_committed:
    V2_COLD_WORK_SET             ; event/VMentry is already a cold transition
    mov ax, [v2_clock_adapt_spacing]
    mov [v2_clock_pace], ax
    call v2_clock_adapt_commit
    call v2_clock_schedule
    cmp byte [v2_clock_covered], 0
    je .done
    cmp byte [v2_clock_credit], 0
    je .credit
    mov byte [v2_clock_blocked], 1 ; early nesting: coalesced slow time, no fold
.credit:
    mov byte [v2_clock_credit], 1
    mov byte [v2_clock_covered], 0
.done:
    ret

; Deterministic virtual pacing policy,not a new PIT source or IRQ shortcut.
; Measure through the actual return to the interrupted context,independently
; of the BIOS ADD credit (which completes earlier inside a reflected IRQ).
; No hot instruction hook and no guest/PIC/IRR write exists in this tracker.
; The word scheduler bounds spacing at65535;report saturation explicitly.
v2_clock_adapt_origin:
    mov byte [v2_clock_adapt_prepared], 1
    cmp byte [v2_clock_adapt_active], 0
    jne .done
%assign I 0
%rep 2
    mov ax, [v2_segments+2+I*2]
    mov [v2_clock_adapt_context+I*2], ax
%assign I I+1
%endrep
%assign I 0
%rep 2
    mov ax, [v2_eip+I*2]
    mov [v2_clock_adapt_context+4+I*2], ax
    mov ax, [v2_regs+16+I*2]
    mov [v2_clock_adapt_context+8+I*2], ax
    mov ax, [v2_segment_bases+4+I*2]
    mov [v2_clock_adapt_context+12+I*2], ax
    mov ax, [v2_segment_bases+8+I*2]
    mov [v2_clock_adapt_context+16+I*2], ax
    mov ax, [v2_retired+I*2]
    mov [v2_clock_adapt_start+I*2], ax
%assign I I+1
%endrep
    mov ax, [v2_cr0]
    and ax, 1
    mov [v2_clock_adapt_context+20], ax
    mov ax, [v2_eflags+2]
    and ax, 2
    mov [v2_clock_adapt_context+22], ax
    mov al, [v2_cpl]
    mov [v2_clock_adapt_context+24], al
    mov al, [v2_code32]
    mov [v2_clock_adapt_context+25], al
.done:
    ret

v2_clock_adapt_commit:
    cmp byte [v2_clock_adapt_prepared], 0
    je .uncertain               ; PIC polling has no interrupted CPU context
    mov byte [v2_clock_adapt_prepared], 0
    cmp byte [v2_clock_adapt_active], 0
    jne .uncertain              ; nested intervals are not a single ISR cost
    mov byte [v2_clock_adapt_active], 1
    mov byte [v2_clock_adapt_valid], 1
    ret
.uncertain:
    mov byte [v2_clock_adapt_valid], 0
    ret

v2_clock_adapt_completed:
    cmp byte [v2_clock_adapt_active], 0
    je .done
%assign I 0
%rep 2
    mov ax, [v2_segments+2+I*2]
    cmp ax, [v2_clock_adapt_context+I*2]
    jne .done
%assign I I+1
%endrep
%assign I 0
%rep 2
    mov ax, [v2_eip+I*2]
    cmp ax, [v2_clock_adapt_context+4+I*2]
    jne .done
    mov ax, [v2_regs+16+I*2]
    cmp ax, [v2_clock_adapt_context+8+I*2]
    jne .done
    mov ax, [v2_segment_bases+4+I*2]
    cmp ax, [v2_clock_adapt_context+12+I*2]
    jne .done
    mov ax, [v2_segment_bases+8+I*2]
    cmp ax, [v2_clock_adapt_context+16+I*2]
    jne .done
%assign I I+1
%endrep
    mov ax, [v2_cr0]
    and ax, 1
    cmp ax, [v2_clock_adapt_context+20]
    jne .done
    mov ax, [v2_eflags+2]
    and ax, 2
    cmp ax, [v2_clock_adapt_context+22]
    jne .done
    mov al, [v2_cpl]
    cmp al, [v2_clock_adapt_context+24]
    jne .done
    mov al, [v2_code32]
    cmp al, [v2_clock_adapt_context+25]
    jne .done
    mov byte [v2_clock_adapt_active], 0
    cmp byte [v2_clock_adapt_valid], 0
    je .done
    mov byte [v2_clock_adapt_valid], 0
    push cx
    push dx
    mov ax, [v2_retired]
    mov dx, [v2_retired+2]
    sub ax, [v2_clock_adapt_start]
    sbb dx, [v2_clock_adapt_start+2]
    mov [v2_clock_adapt_last], ax
    mov [v2_clock_adapt_last+2], dx
    mov cx, ax
    or cx, dx
    jz .restored
    add word [v2_clock_adapt_samples], 1
    adc word [v2_clock_adapt_samples+2], 0
    or dx, dx
    jnz .saturated
    mov cx, ax
    cmp ax, 3276
    ja .saturated
%rep 2
    shl ax, 1
%endrep
    mov dx, ax
%rep 2
    shl ax, 1
%endrep
    add ax, dx                  ;20H targets a5% instruction share
    cmp ax, V2_CLOCK_IRQ_RETIREMENTS
    jae .spacing
    mov ax, V2_CLOCK_IRQ_RETIREMENTS
.spacing:
    mov [v2_clock_adapt_spacing], ax
    sub ax, cx                  ; interval starts at acceptance,not return
    jmp .remaining
.saturated:
    add word [v2_clock_adapt_saturated], 1
    adc word [v2_clock_adapt_saturated+2], 0
    mov word [v2_clock_adapt_spacing], 0ffffh
    mov ax, 0ffffh
    cmp word [v2_clock_adapt_last+2], 0
    jne .elapsed
    sub ax, [v2_clock_adapt_last]
    jmp .remaining
.elapsed:
    xor ax, ax
.remaining:
    mov [v2_clock_pace], ax
    call v2_clock_schedule
.restored:
    pop dx
    pop cx
.done:
    ret

; The memory retirement counter is always current. Reconcile elapsed ticks
; only at a cold boundary, including a nonretiring stop. A sample or pace
; deadline is at most256 retirements away, so low-word subtraction is exact
; even across65536. No register-owned interval, per-transition export, or
; delayed eligible IRQ. These helpers preserve the checked fetch cursor BP.
v2_clock_account:
    ; AX/CX are already volatile. Prove the window is due before saving
    ; registers or calling any traffic-accounting helper. The full subtract
    ; retains the existing modulo-32-bit count at low and high word wrap.
    mov ax, [v2_retired]
    mov cx, [v2_retired+2]
    sub ax, [v2_memory_window_last_end]
    sbb cx, [v2_memory_window_last_end+2]
    cmp cx, V2_MEMORY_WINDOW_INSTRUCTIONS >> 16
    jb .traffic_ready
    ja .traffic_due
    cmp ax, V2_MEMORY_WINDOW_INSTRUCTIONS & 0ffffh
    jb .traffic_ready
.traffic_due:
    push dx
    mov dx, cx
    call v2_memory_window_due
    pop dx
.traffic_ready:
    mov ax, [v2_retired]
    mov cx, ax
    sub ax, [v2_clock_accounted]
    mov [v2_clock_accounted], cx
    cmp byte [v2_serial_active], 0
    je .serial_ready
    call v2_serial_account
.serial_ready:
%ifdef V2_TEMPLATE_TRANSLATION
    ; Measured blocks sample at exit and may cross the byte boundary by N-1.
    ; Saturate due instead of wrapping the full-width scheduling countdown.
    cmp [v2_clock_countdown], ax
    ja .subtract_sample
    mov word [v2_clock_countdown], 0
    jmp .sample_accounted
.subtract_sample:
%endif
    sub [v2_clock_countdown], ax
%ifdef V2_TEMPLATE_TRANSLATION
.sample_accounted:
%endif
    cmp word [v2_clock_pace], 0
    je v2_clock_schedule
    cmp [v2_clock_pace], ax
    ja .pace
    mov word [v2_clock_pace], 0
    jmp v2_clock_schedule
.pace:
    sub [v2_clock_pace], ax
v2_clock_schedule:
    mov ax, [v2_clock_countdown]
    cmp word [v2_clock_pace], 0
    je .serial_budget
    cmp ax, [v2_clock_pace]
    jbe .serial_budget
    mov ax, [v2_clock_pace]
.serial_budget:
    cmp byte [v2_serial_active], 0
    je .store
    cmp ax, [v2_serial_countdown]
    jbe .store
    mov ax, [v2_serial_countdown]
.store:
    mov [v2_sample_countdown], al ; zero encodes256 or an already due boundary
    ret

; Probe actual resident physical pages without filling, reference-bit mutation,
; native I/O or guest publication. No paging/V86 shortcut is claimed here.
v2_clock_maintain:
    V2_REQUIRE_BIOS_TIMER_PIC .done
    cmp byte [v2_clock_blocked], 0
    jne .custom
    test word [v2_cr0], 1
    jnz .done
    test word [v2_eflags+2], 3
    jnz .done
    test word [v2_eflags], 0200h
    jz .done
    test word [v2_eflags], 4100h
    jnz .done
    cmp byte [v2_interrupt_shadow], 0
    jne .done
    cmp byte [v2_irq_inservice], 0
    jne .done
    test byte [v2_pic_mask], 1
    jnz .done                   ; no synthetic BIOS ticks while IRQ0 is masked
    cmp byte [v2_clock_credit], 0
    jne .done
    ; A reserved pending tick is for the real handler. There is no catch-up
    ; work until the queue exceeds it: do not recompare59 ROM bytes on every
    ; instruction while pacing holds that single edge.
    xor ax, ax
    mov al, [v2_clock_pending]
    mov [v2_clock_reserved], ax
    cmp word [v2_clock_due+2], 0
    jne .probe
    cmp [v2_clock_due], ax
    jbe .done
.probe:
    mov ax, [v2_physical_frames]
    or ax, ax
    jz .done
    mov [v2_clock_bda_frame], ax
    mov es, ax
    cmp word [es:20h], 0ff00h
    jne .custom
    cmp word [es:22h], 0f000h
    jne .custom
    cmp word [es:70h], 0ff80h
    jne .custom
    cmp word [es:72h], 0f000h
    jne .custom
    cmp word [es:46eh], V2_DAY_HIGH
    ja .custom
    jb .rom
    cmp word [es:46ch], V2_DAY_LOW
    jae .custom
.rom:
    mov ax, [v2_physical_frames+0ffh*2]
    or ax, ax
    jz .done
    mov es, ax
    cmp byte [es:0f80h], 0cfh
    jne .custom
    mov si, v2_timer_rom
    mov di, 0f00h
    mov cx, 59
    cld
    repe cmpsb
    jne .custom
    mov dx, [v2_clock_due]
    mov cx, [v2_clock_due+2]
    sub dx, [v2_clock_reserved]
    sbb cx, 0
    jc .done
    mov ax, cx
    or ax, dx
    jz .done
    add [v2_clock_folded], dx
    adc [v2_clock_folded+2], cx
    mov es, [v2_clock_bda_frame]
    mov bl, [es:470h]
.days:
    cmp cx, V2_DAY_HIGH
    jb .add
    ja .day
    cmp dx, V2_DAY_LOW
    jb .add
.day:
    sub dx, V2_DAY_LOW
    sbb cx, V2_DAY_HIGH
    inc bl
    jmp .days
.add:
    add dx, [es:46ch]
    adc cx, [es:46eh]
    cmp cx, V2_DAY_HIGH
    jb .store
    ja .midnight
    cmp dx, V2_DAY_LOW
    jb .store
.midnight:
    sub dx, V2_DAY_LOW
    sbb cx, V2_DAY_HIGH
    inc bl
.store:
    mov [es:46ch], dx
    mov [es:46eh], cx
    mov [es:470h], bl
    mov ax, [v2_clock_reserved]
    mov [v2_clock_due], ax
    mov word [v2_clock_due+2], 0
    mov ax, 46ch
    xor dx, dx
    call v2_operand_written        ; actual dirty byte/code-alias publication
.done:
    ret
.custom:
    mov word [v2_clock_due], 0     ; coalesced slow time; never clear real IRR
    mov word [v2_clock_due+2], 0
    mov byte [v2_clock_covered], 0
    ret

%endif ; shared cold implementation

%ifndef V2_CHECKED_COPY
section .bss
v2_clock_previous resd 1
v2_clock_due resd 1
v2_clock_folded resd 1
v2_clock_pace resw 1
v2_clock_credit resb 1
v2_clock_covered resb 1
v2_clock_blocked resb 1
v2_clock_bda_frame resw 1
v2_clock_reserved resw 1
v2_clock_return_cs resw 1
v2_clock_return_ss resw 1
v2_clock_return_ip resd 1
v2_clock_return_sp resd 1
v2_clock_adapt_spacing resw 1
v2_clock_adapt_active resb 1
v2_clock_adapt_prepared resb 1
v2_clock_adapt_valid resb 1
v2_clock_adapt_start resd 1
v2_clock_adapt_context resb 26
v2_clock_adapt_last resd 1
v2_clock_adapt_samples resd 1
v2_clock_adapt_saturated resd 1
%endif ; shared native data
