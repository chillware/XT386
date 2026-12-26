; Real INT/INT3/INTO. Original IDTR pointers and 6/12-byte frame interpretation.
; Architectural snapshots/addresses only: no old span records, near RAM copy,
; native handler callback or guest patch. No allocation after stores begin.
section .text
v2_real_interrupt:
    test word [v2_eflags+2], 2
    jnz .vm
    test word [v2_cr0], 1
    jnz .protected
    mov byte [v2_event_external], 0
    cmp byte [v2_opcode], 0cdh
    je .immediate
    mov al, 3
    cmp byte [v2_opcode], 0ceh
    jne .vector
    test word [v2_eflags], 0800h
    jz v2_retire                  ; no vector/stack access for untaken INTO
    inc al
    jmp .vector
.immediate:
    V2_FETCH8 v2_step_return
    cmp al, 0f5h
    je .memory
    cmp al, 0f1h
    je .keyboard
    cmp al, 0f4h
    je .video
    cmp al, 0f2h
    je .keyboard_event
    cmp al, 0f3h
    jne .vector
    cmp word [v2_segments+2], 0f000h
    jne .vector
    cmp word [v2_eip], 0fe00h
    jne .vector
    cmp word [v2_eip+2], 0
    jne .vector
    cmp word [v2_segment_bases+4], 0
    jne .vector
    cmp word [v2_segment_bases+6], 0fh
%ifdef V2_COMPLEX_COPY
    je v2_use_checked
%else
    je v2_bios_disk
%endif
    jmp .vector
.protected:
    cmp byte [v2_cpl], 0
    je .protected_decode
    cmp byte [v2_cpl], 3
    jne v2_event_frontier
.protected_decode:
    mov al, 3
    cmp byte [v2_opcode], 0cdh
    je .protected_immediate
    cmp byte [v2_opcode], 0ceh
    jne .protected_vector
    test word [v2_eflags], 0800h
    jz v2_retire
    inc al
    jmp .protected_vector
.protected_immediate:
    V2_FETCH8 v2_step_return
.protected_vector:
    cmp byte [v2_cpl], 3
    je v2_user_software_vector
    xor ah, ah
    mov bx, ax
    shl bx, 1
    shl bx, 1
    shl bx, 1
    mov [v2_ve_idt_index], bx
    jmp v2_protected_interrupt
.keyboard_event:
    cmp word [v2_segments+2], 0f000h
    jne .vector
    cmp word [v2_eip], 0ffb1h
    jne .vector
    cmp word [v2_eip+2], 0
    jne .vector
    cmp word [v2_segment_bases+4], 0
    jne .vector
    cmp word [v2_segment_bases+6], 0fh
    jne .vector
    call v2_keyboard_event_service
    jc v2_step_return
    jmp v2_retire
.vm:
    cmp byte [v2_opcode], 0cdh
    jne .vm_non_int
    V2_FETCH8 v2_step_return
    ; Exact owned-ROM markers are a virtual-firmware ABI,not guest INTn.
    ; Wrong origins/signatures retain the ordinary IOPL check below.
    cmp al, 0f2h
    je .vm_key_event
    cmp al, 0f1h
    je .vm_keyboard
    cmp al, 0f4h
    je .vm_video
    cmp al, 0f5h
    je .vm_memory
    cmp al, 0f3h
    jne .vm_vector
%ifdef V2_COMPLEX_COPY
    jmp v2_use_checked           ; before any service/guest side effect
%else
    call v2_vm_disk_match
    jnc v2_bios_disk
%endif
    jmp .vm_vector
.vm_memory:
%ifdef V2_COMPLEX_COPY
    jmp v2_use_checked
%else
    call v2_vm_memory_match
    jnc v2_bios_memory
%endif
    jmp .vm_vector
.vm_video:
%ifdef V2_COMPLEX_COPY
    jmp v2_use_checked
%else
    call v2_vm_video_match
    jnc v2_bios_video
%endif
    jmp .vm_vector
.vm_keyboard:
%ifdef V2_COMPLEX_COPY
    jmp v2_use_checked
%else
    call v2_vm_keyboard_match
    jnc v2_bios_keyboard
%endif
    jmp .vm_vector
.vm_key_event:
    ; Match the owned firmware before applying the guest INT privilege rule.
%ifdef V2_COMPLEX_COPY
    jmp v2_use_checked
%else
    call v2_vm_key_event_match
    jc .vm_vector
    call v2_keyboard_event_service
    jc v2_step_return
    test al, al
    jz v2_retire
    mov ax, 60h
    call v2_vm_io_bitmap
    jc v2_step_return
    jz v2_retire
    ; The monitor owns the virtual scan byte. Both IRQ prologues push AX.
    ; Continue at the pinned GLaBIOS IN so its guest I/O, translation and
    ; BIOS ring writes run in the calling VM and use its keyboard state.
    mov word [v2_decode_ip], 0e988h
    mov word [v2_decode_ip+2], 0
    jmp v2_retire_target
%endif
.vm_vector:
    call v2_vm_require_iopl
    jc v2_step_return
    jmp v2_vm_software_vector
.vm_non_int:
    cmp byte [v2_opcode], 0ceh
    jne .vm_INT3
    test word [v2_eflags], 0800h
    jz v2_retire
    mov al, 4
    jmp v2_vm_software_vector
.vm_INT3:
    mov al, 3
    jmp v2_vm_software_vector
.video:
    cmp word [v2_segments+2], 0f000h
    jne .vector
    cmp word [v2_eip], 0fe21h
    jne .vector
    cmp word [v2_eip+2], 0
    jne .vector
    cmp word [v2_segment_bases+4], 0
    jne .vector
    cmp word [v2_segment_bases+6], 0fh
    je v2_bios_video
    jmp .vector
.keyboard:
    cmp word [v2_segments+2], 0f000h
    jne .vector
    cmp word [v2_eip+2], 0
    jne .vector
    cmp word [v2_segment_bases+4], 0
    jne .vector
    cmp word [v2_segment_bases+6], 0fh
    jne .vector
    mov cx, [v2_eip]
    cmp cx, 0ff99h
    je v2_bios_keyboard
    cmp cx, 0ff9fh
    je v2_bios_keyboard
    cmp cx, 0ffa7h
    je v2_bios_keyboard
    cmp cx, 0ffach
    je v2_bios_keyboard
    jmp .vector
.memory:
    cmp word [v2_segments+2], 0f000h
    jne .vector
    cmp word [v2_eip], 0fe40h
    jne .vector
    cmp word [v2_eip+2], 0
    jne .vector
    cmp word [v2_segment_bases+4], 0
    jne .vector
    cmp word [v2_segment_bases+6], 0fh
    je v2_bios_memory
    jmp .vector
.vector:
    xor ah, ah
    shl ax, 1
    shl ax, 1
    mov [v2_event_vector_index], ax
v2_event_entry:
    test word [v2_cr0], 1
    jnz v2_event_frontier
    cmp byte [v2_event_external], 0
    jne .return_ready
    call v2_decode_next_ip
.return_ready:
    test byte [v2_segment_attributes+2], 40h
    jnz v2_mode_frontier
    call v2_stack_width
    mov ax, [v2_regs+16]
    xor cx, cx
    mov cl, [v2_operand_width]
    sub ax, cx
    mov [v2_event_slots], ax
    sub ax, cx
    mov [v2_event_slots+2], ax
    sub ax, cx
    mov [v2_event_slots+4], ax
    mov word [v2_event_index], 0
.logical:
    mov bx, [v2_event_index]
    mov ax, [v2_event_slots+bx]
    call v2_return_logical
    jc v2_step_return
    add word [v2_event_index], 2
    cmp word [v2_event_index], 6
    jb .logical
    mov ax, [v2_event_vector_index]
    add ax, 3
    cmp ax, [v2_idtr]
    ja v2_mode_frontier
    mov ax, [v2_event_vector_index]
    xor dx, dx
    add ax, [v2_idtr+2]
    adc dx, [v2_idtr+4]
    jc v2_mode_frontier
    mov [v2_event_ivt], ax
    mov [v2_event_ivt+2], dx
    add ax, 3
    adc dx, 0
    jc v2_mode_frontier
    mov word [v2_event_byte], 0
.vector_read:
    mov ax, [v2_event_ivt]
    mov dx, [v2_event_ivt+2]
    add ax, [v2_event_byte]
    adc dx, 0
    call v2_map_physical
    jc v2_event_native_error
    call v2_resolve_ram
    jc v2_event_native_error
    mov al, [es:si]
    mov bx, [v2_event_byte]
    mov [v2_event_vector+bx], al
    inc word [v2_event_byte]
    cmp word [v2_event_byte], 4
    jb .vector_read

    ; The vector observes earlier logical pushes, even though no physical
    ; stack byte is written until validation/residency are complete.
    mov word [v2_event_index], 0
.forward_slot:
    call v2_event_push_value
    mov word [v2_event_byte], 0
.forward_byte:
    call v2_event_address
    jc v2_step_return
    call v2_operand_rom
    jz .forward_next
    mov [v2_operand_first], ax
    mov [v2_operand_first+2], dx
    xor cx, cx
.vector_alias:
    mov ax, [v2_event_ivt]
    mov dx, [v2_event_ivt+2]
    add ax, cx
    adc dx, 0
    call v2_map_physical
    jc v2_event_native_error
    cmp ax, [v2_operand_first]
    jne .alias_next
    cmp dx, [v2_operand_first+2]
    jne .alias_next
    mov bx, [v2_event_byte]
    mov al, [v2_operand_value+bx]
    mov bx, cx
    mov [v2_event_vector+bx], al
.alias_next:
    inc cx
    cmp cx, 4
    jb .vector_alias
.forward_next:
    inc word [v2_event_byte]
    xor ax, ax
    mov al, [v2_operand_width]
    cmp [v2_event_byte], ax
    jb .forward_byte
    add word [v2_event_index], 2
    cmp word [v2_event_index], 6
    jb .forward_slot
    mov ax, [v2_event_vector]
    cmp byte [v2_operand32], 0
    je .memory_width_checked
    cmp word [v2_event_vector+2], 0f000h
    jne .memory_width_checked
    cmp ax, 0fe40h
    je v2_mode_frontier
.memory_width_checked:
    cmp word [v2_segment_limits+6], 0
    jne .prepare
    cmp ax, [v2_segment_limits+4]
    ja v2_mode_frontier
.prepare:
    ; A real16 stack occupies at most two physical pages for these three
    ; checked slots. Two bounded passes resolve the second-chance survivor;
    ; then every final pointer is checked without allocating.
    mov byte [v2_event_pass], 2
.pass:
    mov word [v2_event_index], 0
.prepare_slot:
    mov bx, [v2_event_index]
    mov ax, [v2_event_slots+bx]
    mov [v2_immediate], ax
    mov word [v2_immediate+2], 0
    mov byte [v2_data_segment], 2
    mov byte [v2_operand_write], 2
    call v2_operand_ready
    jc v2_step_return
    add word [v2_event_index], 2
    cmp word [v2_event_index], 6
    jb .prepare_slot
    dec byte [v2_event_pass]
    jnz .pass
    mov byte [v2_event_pass], 0     ; verify, then execute directly in place
.bytes_pass:
    mov word [v2_event_index], 0
.bytes_slot:
    call v2_event_push_value
    mov word [v2_event_byte], 0
.byte:
    call v2_event_address
    jc v2_step_return
    call v2_operand_rom
    jz .next_byte
    call v2_physical_lookup        ; pure lookup; never allocate after stores
    jc .ownership
    cmp byte [v2_event_pass], 0
    je .next_byte
    mov bx, [v2_event_byte]
    mov cl, [v2_operand_value+bx]
    mov [es:si], cl
    call v2_operand_written
.next_byte:
    inc word [v2_event_byte]
    xor ax, ax
    mov al, [v2_operand_width]
    cmp [v2_event_byte], ax
    jb .byte
    add word [v2_event_index], 2
    cmp word [v2_event_index], 6
    jb .bytes_slot
    inc byte [v2_event_pass]
    cmp byte [v2_event_pass], 2
    jb .bytes_pass
    call v2_scalar_publish        ; last successful explicit SS interval
    mov ax, [v2_event_vector+2]
    mov bx, 2
    call v2_publish_real_segment
    mov ax, [v2_event_slots+4]
    mov [v2_regs+16], ax
    mov ax, [v2_event_vector]
    mov [v2_decode_ip], ax
    mov word [v2_decode_ip+2], 0
    mov byte [v2_trace_sample], 0
    and word [v2_eflags], 0fcffh   ; clear stored IF/TF, not native controls
    V2_WORK_SET
    cmp byte [v2_event_external], 0
    je .software
    cmp byte [v2_event_external], 2
    je .accepted_fault
    jmp .accepted_irq
.software:
    jmp v2_retire_target
.accepted_fault:
    mov ax, [v2_decode_ip]
    mov dx, [v2_decode_ip+2]
    mov [v2_eip], ax
    mov [v2_eip+2], dx
    ret                            ; fault entry, no retirement/PIC effects
.accepted_irq:
    mov ax, [v2_decode_ip]
    mov dx, [v2_decode_ip+2]
    mov [v2_eip], ax
    mov [v2_eip+2], dx
    cmp byte [v2_pic_selected_irq], 4
    jne .accepted_old_source
    call v2_uart_irq_committed
    ret
.accepted_old_source:
    cmp byte [v2_pic_selected_irq], 1
    jne .accepted_timer
    inc byte [v2_keyboard_phase]  ; only after full frame/context publication
    or byte [v2_irq_inservice], 2
    inc word [v2_keyboard_irqs]
    jnz .keyboard_done
    inc word [v2_keyboard_irqs+2]
.keyboard_done:
    call v2_pic_after_accept
    ret
.accepted_timer:
    mov byte [v2_clock_pending], 0 ; only a fully successful acceptance consumes
    or byte [v2_irq_inservice], 1  ; retain an interrupted keyboard service
    inc word [v2_irq_acceptances]
    jnz .accepted
    inc word [v2_irq_acceptances+2]
.accepted:
    call v2_clock_irq_committed
    call v2_pic_after_accept
    ret                            ; asynchronous entry retires zero instructions
.ownership:
    mov ax, 0fe02h
    jmp v2_event_native_error

; AX:DX=actual mapped byte address for current old-SS slot, no memory effects.
v2_event_address:
    mov bx, [v2_event_index]
    mov ax, [v2_event_slots+bx]
    xor dx, dx
    add ax, [v2_event_byte]
    adc dx, 0
    add ax, [v2_segment_bases+8]
    adc dx, [v2_segment_bases+10]
    jc .outside
    call v2_map_physical
    jc v2_event_native_error
    clc
    ret
.outside:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret

; Implicit architectural push sources, sampled before context publication.
v2_event_push_value:
    xor dx, dx
    cmp word [v2_event_index], 0
    jne .cs
    mov ax, [v2_eflags]
    and ax, 7fd5h
    or ax, 2
    mov dx, [v2_eflags+2]
    jmp .value
.cs:
    cmp word [v2_event_index], 2
    jne .ip
    mov ax, [v2_segments+2]
    jmp .value
.ip:
    mov ax, [v2_decode_ip]
    mov dx, [v2_decode_ip+2]
.value:
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    ret
v2_event_native_error:
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    stc
    ret

; Called only at an eligible real boundary (IF1/no shadow/no ISR/pending1).
; No physical8259 timing/error acknowledgment claim is made. Failed validation
; is an explicit undelivered IRQ-entry frontier, with pending/ISR unchanged.
v2_irq_accept:
    xor ax, ax
    mov al, [v2_pic_state]
    shl ax, 1
    shl ax, 1
    mov [v2_event_vector_index], ax
    mov byte [v2_pic_selected_irq], 0
v2_irq_selected:
    cmp word [v2_eip+2], 0
    jne .outside                  ; no truncated wider real current-EIP claim
    mov byte [v2_event_external], 1
    mov byte [v2_operand32], 0      ; IRQ8 is not software INT or exception #DF
    cmp byte [v2_pic_selected_irq], 0
    jne .origin_ready
    call v2_clock_origin
.origin_ready:
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    mov bp, v2_fetch_window        ; asynchronous entry has no fetched opcode
    mov [v2_instruction_start], bp
    mov word [v2_buffer_safe_end], v2_fetch_window-1
    mov byte [v2_decoded_length], 0
    call v2_event_entry
    cmp word [v2_stop], V2_FRONTIER
    jne .done
.outside:
    mov word [v2_irq_entry_failure], V2_FRONTIER
    mov word [v2_stop], V2_EVENT_FRONTIER
.done:
    mov byte [v2_event_external], 0
    ret

; Byte OUT decoder shared by the one-bit PIC and selected KBC/A20 protocol.
; Unknown ports/programming/widths remain explicit frontiers.
%ifndef V2_COMPLEX_COPY
v2_port_eoi:
    cmp byte [v2_opcode], 0e6h
    jne .dx
    V2_FETCH8 v2_step_return
    xor ah, ah
    jmp .port
.dx:
    mov ax, [v2_regs+8]
.port:
    call v2_vm_io_permission
    jc v2_step_return
    call v2_io_write_effect
    jc v2_step_return
    jmp v2_retire
%endif ; one careful byte OUT body

%ifndef V2_CHECKED_COPY
section .bss
v2_event_vector_index resw 1
v2_event_slots resw 3
v2_event_ivt resd 1
v2_event_vector resd 1
v2_event_index resw 1
v2_event_byte resw 1
v2_event_pass resb 1
v2_event_external resb 1
v2_irq_acceptances resd 1
v2_irq_entry_failure resw 1
%endif ; shared native data
