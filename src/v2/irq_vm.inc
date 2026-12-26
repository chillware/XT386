; Configured IRQ0 from VM through the real guest gate/TSS/handler.
; Same transactional entry as software/faults,distinct origin/frame/count/PIC.
; Failed acknowledgment ordering is an explicit virtual-device boundary.
section .text
v2_vm_irq_selected:
    mov ax, [v2_event_vector_index]
    shr ax, 1
    shr ax, 1
    sub al, [v2_pic_state]
    cmp al, 1
    jbe .source_ready
    cmp al, 4
    jne .outside
.source_ready:
    mov [v2_pic_selected_irq], al
.vector_ready:
    cmp byte [v2_cpl], 3
    jne .outside
    mov ax, [v2_eflags+2]
    and ax, 0fffeh              ; external acceptance is not RF completion
    cmp ax, 2                   ; admit VM with RF0/1,other high bits closed
    jne .outside
    test word [v2_eflags], 0200h
    jz .outside
    cmp byte [v2_interrupt_shadow], 0
    jne .outside
    cmp byte [v2_pic_selected_irq], 4
    je .origin_ready             ; UART source is not timer or keyboard data
    cmp byte [v2_pic_selected_irq], 1
    je .keyboard
    cmp byte [v2_clock_pending], 1
    jne .outside
    call v2_clock_origin         ; snapshot timer origin,not keyboard context
    jmp .origin_ready
.keyboard:
    cmp byte [v2_keyboard_phase], 1
    je .origin_ready
    cmp byte [v2_keyboard_phase], 3
    jne .outside
.origin_ready:
    mov byte [v2_event_external], 1
    mov byte [v2_decoded_length], 0
    mov bp, v2_fetch_window
    mov [v2_instruction_start], bp
    mov word [v2_buffer_safe_end], v2_fetch_window-1
    mov byte [v2_ve_kind], 2      ; no next-IP decode,RF fault bit or error slot
    mov word [v2_ve_frame_bytes], 36
    mov ax, [v2_event_vector_index]
    shr ax, 1
    shr ax, 1
    call v2_vm_gate_vector
    mov byte [v2_ve_kind], 0
    mov byte [v2_event_external], 0
    cmp word [v2_stop], V2_RUN
    jne .failed
    ; CPU entry completed. No failing helper remains before PIC publication.
    cmp byte [v2_pic_selected_irq], 4
    jne .old_source_commit
    call v2_uart_irq_committed
    ret
.old_source_commit:
    cmp byte [v2_pic_selected_irq], 1
    je .keyboard_commit
    mov byte [v2_clock_pending], 0
    or byte [v2_irq_inservice], 1
    add word [v2_irq_acceptances], 1
    adc word [v2_irq_acceptances+2], 0
    call v2_clock_irq_committed
    call v2_pic_after_accept
    ret                         ; external acceptance retires0 instructions
.keyboard_commit:
    inc byte [v2_keyboard_phase] ; make1->2 or break3->4 only after CPU entry
    or byte [v2_irq_inservice], 2
    add word [v2_keyboard_irqs], 1
    adc word [v2_keyboard_irqs+2], 0
    call v2_pic_after_accept
    ret
.failed:
    jmp v2_pm_irq_selected.failed
.outside:
    mov word [v2_stop], V2_EVENT_FRONTIER
.done:
    ret

; Same-CPL0 external entry shares the checked word/dword frame writer.
; CPU publication must finish before the unchanged PIC acknowledgment path.
v2_pm_irq_selected:
    cmp byte [v2_cpl], 0
    je .origin_mode
    cmp byte [v2_cpl], 3
    jne .outside
.origin_mode:
    test word [v2_eflags+2], 0fffeh ; RF does not mask INTR at CPL0 or CPL3
    jnz .outside                    ; VM and other high domains stay separate
    ; The gate saves NT and clears it in the live handler flags.
    cmp byte [v2_pic_selected_irq], 1
    jbe .source_ready
    cmp byte [v2_pic_selected_irq], 4
    jne .outside
.source_ready:
    cmp byte [v2_pic_selected_irq], 0
    jne .origin
    call v2_clock_origin
.origin:
    mov byte [v2_event_external], 1
    mov byte [v2_decoded_length], 0
    mov bp, v2_fetch_window
    mov [v2_instruction_start], bp
    mov word [v2_buffer_safe_end], v2_fetch_window-1
    mov ax, [v2_event_vector_index]
    shl ax, 1                    ; existing vector index is vector*4
    mov [v2_ve_idt_index], ax
    cmp byte [v2_cpl], 3
    je .user_entry
    call v2_protected_irq_entry
    jmp .entry_done
.user_entry:
    mov byte [v2_ve_kind], 6      ; normalPM3 external,NOT VM segment frame
    mov word [v2_ve_frame_bytes], 20
    mov ax, [v2_event_vector_index]
    shr ax, 1
    shr ax, 1
    call v2_vm_gate_vector
.entry_done:
    mov byte [v2_ve_kind], 0
    mov byte [v2_event_external], 0
    cmp word [v2_stop], V2_RUN
    jne .failed
    cmp byte [v2_pic_selected_irq], 4
    jne .old_source_commit
    call v2_uart_irq_committed
    ret
.old_source_commit:
    cmp byte [v2_pic_selected_irq], 1
    je .keyboard
    mov byte [v2_clock_pending], 0
    or byte [v2_irq_inservice], 1
    add word [v2_irq_acceptances], 1
    adc word [v2_irq_acceptances+2], 0
    call v2_clock_irq_committed
    call v2_pic_after_accept
    ret
.keyboard:
    inc byte [v2_keyboard_phase]
    or byte [v2_irq_inservice], 2
    add word [v2_keyboard_irqs], 1
    adc word [v2_keyboard_irqs+2], 0
    call v2_pic_after_accept
    ret
.failed:
    cmp word [v2_stop], V2_NATIVE_ERROR
    je .done
    mov ax, [v2_stop]
    mov [v2_irq_entry_failure], ax
    cmp ax, 5
    je v2_gp_dispatch             ; entry fault before PIC acknowledgement
.outside:
    mov word [v2_stop], V2_EVENT_FRONTIER
.done:
    ret
