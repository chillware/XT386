; Local cold tail of v2_gp_dispatch. Original386 INT9.5, #UD9.8.6 and #PF9.8.14.
; Same-privilege16/32-bit interrupt/trap gates. VM->0 uses the existing TSS
; route above. Task gates/other protected privilege switches stay explicit.
; Save the first-prefix IP for a fault. Only #PF adds an error slot here.
; Neither fault retires an instruction or acknowledges the PIC.
.protected_common:
    mov byte [v2_event_pass], 0
    mov ax, [v2_ve_idt_index]
    add ax, 7
    cmp [v2_idtr], ax
    jb .UD_IDT_GP
    mov ax, [v2_idtr+2]
    mov dx, [v2_idtr+4]
    add ax, [v2_ve_idt_index]
    adc dx, 0
    jc .UD_outside
    mov cx, 8
    mov di, v2_ve_gate
    call v2_ve_read
    jc .UD_failed
    mov al, [v2_ve_gate+5]
    and al, 1fh
    cmp al, 5
    je .UD_present
    cmp al, 6
    je .UD_present
    cmp al, 7
    je .UD_present
    cmp al, 0eh
    je .UD_present
    cmp al, 0fh
    jne .UD_IDT_GP
.UD_present:
    cmp byte [v2_ve_kind], 4
    jne .UD_presence
    mov ah, [v2_ve_gate+5]
    and ah, 60h
%rep 5
    shr ah, 1
%endrep
    cmp ah, [v2_cpl]
    jb .UD_IDT_GP
.UD_presence:
    test byte [v2_ve_gate+5], 80h
    jz .UD_IDT_NP
    cmp al, 5
    je .UD_outside               ; valid task gate,not an invalid opcode
    cmp byte [v2_ve_gate+4], 0
    jne .UD_outside
    mov word [v2_ve_frame_bytes], 6
    test al, 8
    jz .UD_word_gate
    mov word [v2_ve_frame_bytes], 12
    cmp byte [v2_ve_kind], 9
    jne .UD_selector
    add word [v2_ve_frame_bytes], 4
    jmp .UD_selector
.UD_word_gate:
    cmp word [v2_ve_gate+6], 0
    jne .UD_outside              ; original reserved high offset field
    cmp byte [v2_ve_kind], 9
    jne .UD_selector
    add word [v2_ve_frame_bytes], 2
.UD_selector:
    mov ax, [v2_ve_gate+2]
    and ax, 0fffch
    mov [v2_ve_selectors], ax
    mov byte [v2_ve_phase], 0
    call v2_ve_descriptor
    jc .UD_failed
    mov al, [v2_pm_descriptor+5]
    and al, 18h
    cmp al, 18h
    jne .UD_selector_GP
    test byte [v2_pm_descriptor+5], 80h
    jz .UD_selector_NP
    mov al, [v2_pm_descriptor+5]
    and al, 60h
%rep 5
    shr al, 1
%endrep
    cmp al, [v2_cpl]
    ja .UD_selector_GP
    test byte [v2_pm_descriptor+5], 4
    jnz .UD_privilege_valid
    cmp al, [v2_cpl]
    jne .UD_outside              ; required TSS switch is not bypassed
.UD_privilege_valid:
    call v2_ve_decode
    jc .UD_failed
    mov di, v2_ve_code
    call v2_ve_save_cache
    mov ax, [v2_pm_descriptor_address]
    mov dx, [v2_pm_descriptor_address+2]
    mov [v2_ve_A_linear], ax
    mov [v2_ve_A_linear+2], dx
    mov al, [v2_pm_descriptor+5]
    mov [v2_ve_A_old], al
    mov byte [v2_operand_write], 2
    mov bx, 2
    call v2_pm_memory_rights
    jc .UD_failed
    mov ax, [v2_regs+16]
    xor dx, dx
    test byte [v2_segment_attributes+2], 40h
    jz .UD_stack_width
    mov dx, [v2_regs+18]
.UD_stack_width:
    sub ax, [v2_ve_frame_bytes]
    sbb dx, 0
    jc .UD_outside               ; wrapped compound frame remains closed
    mov [v2_ve_start], ax
    mov [v2_ve_start+2], dx
    mov cx, [v2_ve_frame_bytes]
    dec cx
    V2_CURRENT_STACK_DOWN .UD_stack_SS, .UD_target
    add ax, cx
    adc dx, 0
    cmp dx, [v2_segment_limits+10]
    ja .UD_stack_SS
    jb .UD_target
    cmp ax, [v2_segment_limits+8]
    ja .UD_stack_SS
.UD_target:
    mov ax, [v2_ve_gate]
    mov dx, [v2_ve_gate+6]
    cmp dx, [v2_ve_code+2]
    ja .UD_target_GP
    jb .UD_ready
    cmp ax, [v2_ve_code]
    ja .UD_target_GP
.UD_ready:
    mov ax, [v2_ve_start]
    mov dx, [v2_ve_start+2]
    add ax, [v2_segment_bases+8]
    adc dx, [v2_segment_bases+10]
    jc .UD_outside
    mov cx, [v2_ve_frame_bytes]
    mov [v2_operand_width], cl
    dec cx
    mov byte [v2_operand_write], 2
    V2_IMPLICIT_PROOF_BARRIER
    call v2_operand_ready.linear_ready ; current-stack access at CURRENT CPL
    jc .UD_failed
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    mov [v2_ve_first], ax
    mov [v2_ve_first+2], dx
    mov ax, [v2_operand_last]
    and ax, 0f000h
    mov dx, [v2_operand_last+2]
    mov [v2_ve_second], ax
    mov [v2_ve_second+2], dx
    mov ax, [v2_operand_first_count]
    mov [v2_ve_first_count], ax
    mov byte [v2_ve_A_pending], 0
    test byte [v2_ve_A_old], 1
    jnz .UD_frame
    mov ax, [v2_ve_A_linear]
    mov dx, [v2_ve_A_linear+2]
    add ax, 5
    adc dx, 0
    mov byte [v2_operand_width], 1
    mov byte [v2_operand_write], 2
    xor cx, cx
    mov byte [v2_page_system], 1
    call v2_operand_ready.linear_ready
    mov byte [v2_page_system], 0
    jc .UD_failed
    cmp word [v2_operand_first_frame], 0
    je .UD_frame                 ; retained ignored-ROM accessed store policy
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    mov [v2_ve_A_physical], ax
    mov [v2_ve_A_physical+2], dx
    xor bx, bx
.UD_alias:
    call v2_ve_frame_address
    cmp ax, [v2_ve_A_physical]
    jne .UD_alias_next
    cmp dx, [v2_ve_A_physical+2]
    je .UD_outside               ; no guessed descriptor/frame alias ordering
.UD_alias_next:
    inc bx
    cmp bx, [v2_ve_frame_bytes]
    jb .UD_alias
    mov byte [v2_ve_A_pending], 1
.UD_frame:
    cmp byte [v2_ve_kind], 4
    jne .UD_fault_IP
    call v2_decode_next_ip
    mov ax, [v2_decode_ip]
    mov dx, [v2_decode_ip+2]
    jmp .UD_saved_IP
.UD_fault_IP:
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
.UD_saved_IP:
    mov [v2_ve_frame], ax
    test byte [v2_ve_gate+5], 8
    jz .UD_word_frame
    mov [v2_ve_frame+2], dx
    mov ax, [v2_segments+2]
    mov [v2_ve_frame+4], ax
    mov word [v2_ve_frame+6], 0
    mov ax, [v2_eflags]
    and ax, 7fd5h
    or ax, 2
    mov [v2_ve_frame+8], ax
    mov ax, [v2_eflags+2]
    cmp byte [v2_ve_kind], 4
    jne .UD_fault_RF
    and ax, 0fffeh
    jmp .UD_saved_RF
.UD_fault_RF:
    cmp byte [v2_ve_kind], 5
    je .UD_saved_RF              ; external RF0 remains0,not faultRF1
    cmp word [v2_ve_idt_index], 8
    je .UD_saved_RF               ; single step is a trap
    or ax, 1                     ; fault's savedRF1,not live RF assignment
.UD_saved_RF:
    mov [v2_ve_frame+10], ax
    jmp .UD_push
.UD_word_frame:
    mov ax, [v2_segments+2]
    mov [v2_ve_frame+2], ax
    mov ax, [v2_eflags]
    and ax, 7fd5h
    or ax, 2
    mov [v2_ve_frame+4], ax
.UD_push:
    mov byte [v2_event_pass], 2
    mov ax, [v2_ve_frame_bytes]
    cmp byte [v2_ve_kind], 9
    jne .UD_payload_bytes
    sub ax, 2
    test byte [v2_ve_gate+5], 8
    jz .UD_payload_bytes
    sub ax, 2
.UD_payload_bytes:
    mov [v2_ve_index], ax
    call v2_ve_resident_frame
    jc .UD_slot
    mov cx, 2
    test byte [v2_ve_gate+5], 8
    jz .UD_resident_width
    mov cx, 4
.UD_resident_width:
    xor dx, dx
    cmp byte [v2_ve_kind], 9
    jne .UD_resident_slots
    mov dx, cx
    add di, cx
.UD_resident_slots:
    mov bx, [v2_ve_index]
.UD_resident_slot:
    sub bx, cx
    mov ax, [v2_ve_frame+bx]
    mov [es:bx+di], ax
    cmp cx, 2
    je .UD_resident_next
    mov ax, [v2_ve_frame+bx+2]
    mov [es:bx+di+2], ax
.UD_resident_next:
    test bx, bx
    jnz .UD_resident_slot
    or dx, dx
    jz .UD_resident_written
    sub di, dx
    mov ax, [v2_pm_fault_error]
    mov [es:di], ax
    cmp cx, 2
    je .UD_resident_written
    mov word [es:di+2], 0
.UD_resident_written:
    mov ax, [v2_ve_first]
    mov dx, [v2_ve_first+2]
    call v2_operand_written
    jmp .UD_error_done
.UD_slot:
    sub word [v2_ve_index], 2
    test byte [v2_ve_gate+5], 8
    jz .UD_slot_ready
    sub word [v2_ve_index], 2
.UD_slot_ready:
    mov byte [v2_ve_byte], 0
.UD_byte:
    mov bx, [v2_ve_index]
    xor ax, ax
    mov al, [v2_ve_byte]
    add bx, ax
    mov al, [v2_ve_frame+bx]
    mov [v2_ve_value], al
    cmp byte [v2_ve_kind], 9
    jne .UD_payload_address
    add bx, 2
    test byte [v2_ve_gate+5], 8
    jz .UD_payload_address
    add bx, 2
.UD_payload_address:
    call v2_ve_frame_address
    call v2_ve_store             ; late transport failure keeps earlier stores
    jc .UD_failed
    inc byte [v2_ve_byte]
    mov al, 2
    test byte [v2_ve_gate+5], 8
    jz .UD_byte_count
    mov al, 4
.UD_byte_count:
    cmp [v2_ve_byte], al
    jb .UD_byte
    cmp word [v2_ve_index], 0
    jne .UD_slot
    cmp byte [v2_ve_kind], 9
    jne .UD_error_done
    xor bx, bx
.UD_error_byte:
    xor ax, ax
    cmp bx, 2
    jae .UD_error_value
    mov al, [v2_pm_fault_error+bx]
.UD_error_value:
    mov [v2_ve_value], al
    call v2_ve_frame_address
    push bx
    call v2_ve_store
    pop bx
    jc .UD_failed
    inc bx
    mov ax, 2
    test byte [v2_ve_gate+5], 8
    jz .UD_error_count
    mov ax, 4
.UD_error_count:
    cmp bx, ax
    jb .UD_error_byte
.UD_error_done:
    cmp byte [v2_ve_A_pending], 0
    je .UD_publish
    mov al, [v2_ve_A_old]
    or al, 1
    mov [v2_ve_value], al
    mov ax, [v2_ve_A_physical]
    mov dx, [v2_ve_A_physical+2]
    call v2_ve_store
    jc .UD_failed
.UD_publish:
    mov byte [v2_event_pass], 0
    mov si, v2_ve_code
    call v2_ve_load_cache
    mov ax, [v2_ve_selectors]
    xor dx, dx
    mov dl, [v2_cpl]
    or ax, dx
    mov [v2_pm_selector], ax
    mov word [v2_pm_destination], 2
    call v2_protected_commit
    mov ax, [v2_ve_start]
    mov [v2_regs+16], ax
    test byte [v2_segment_attributes+2], 40h
    jz .UD_flags
    mov ax, [v2_ve_start+2]
    mov [v2_regs+18], ax
.UD_flags:
    mov byte [v2_trace_sample], 0
    and word [v2_eflags], 0beffh
    cmp byte [v2_ve_kind], 4
    jne .UD_gate_flags
    and word [v2_eflags+2], 0fffeh
.UD_gate_flags:
    test byte [v2_ve_gate+5], 1
    jnz .UD_IP
    and word [v2_eflags], 0fdffh
.UD_IP:
    mov ax, [v2_ve_gate]
    mov dx, [v2_ve_gate+6]
    mov [v2_eip], ax
    mov [v2_eip+2], dx
    cmp byte [v2_ve_kind], 5
    je .UD_async_complete
    cmp byte [v2_ve_kind], 4
    jne .UD_fault_complete
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    V2_WORK_SET
    jmp v2_retire_target
.UD_async_complete:
    mov word [v2_stop], V2_RUN
    V2_WORK_SET
    clc
    ret                          ; no guest retirement or GP count
.UD_fault_complete:
    mov word [v2_gp_depth], 0
    add word [v2_gp_count], 1
    adc word [v2_gp_count+2], 0
    mov word [v2_stop], V2_RUN
    V2_WORK_SET
    clc
    ret
.UD_IDT_GP:
    mov al, 13
    jmp .UD_IDT_fault
.UD_IDT_NP:
    mov al, 11
.UD_IDT_fault:
    mov dx, [v2_ve_idt_index]
    or dx, 2
    cmp byte [v2_ve_kind], 5
    jne .UD_IDT_origin
    or dx, 1                     ; external diagnostic provenance
.UD_IDT_origin:
    jmp .UD_fault
.UD_selector_GP:
    mov al, 13
    jmp .UD_selector_fault
.UD_selector_NP:
    mov al, 11
.UD_selector_fault:
    mov dx, [v2_pm_selector]
    and dx, 0fffch
    jmp .UD_fault
.UD_stack_SS:
    mov al, 12
    jmp .UD_zero
.UD_target_GP:
    mov al, 13
.UD_zero:
    xor dx, dx
.UD_fault:
    call v2_pm_fault
    jmp .UD_failed
.UD_outside:
    mov word [v2_stop], V2_FRONTIER
.UD_failed:
    mov byte [v2_event_pass], 0
    mov byte [v2_page_system], 0
    cmp byte [v2_ve_kind], 5
    jne .UD_failed_dispatch
    stc
    ret                          ; caller retains pending;no nested fakeGP
.UD_failed_dispatch:
    jmp v2_step_return           ; preserves primary and records nested failure
