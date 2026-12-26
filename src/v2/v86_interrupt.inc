; Original386 software VM->PL0 gate.
; Architectural frame/cache snapshots, no generic span journal or host callback.
section .text
v2_vm_software_vector:
    mov byte [v2_ve_kind], 0
    mov word [v2_ve_frame_bytes], 36
    jmp v2_vm_gate_vector

; Ordinary protected CPL3 uses a five-slot frame and retains data caches.
v2_user_software_vector:
    mov byte [v2_ve_kind], 7
    mov word [v2_ve_frame_bytes], 20
    jmp v2_vm_gate_vector
v2_user_fault_vector:
    mov ax, [v2_pm_fault_vector]
    mov byte [v2_ve_kind], 8
    mov word [v2_ve_frame_bytes], 20
    cmp ax, 7
    jbe v2_vm_gate_vector        ; #DE, #UD, #NM have no error code
    mov byte [v2_ve_kind], 9
    mov word [v2_ve_frame_bytes], 24
    jmp v2_vm_gate_vector

v2_vm_fault_vector:
    mov ax, [v2_pm_fault_vector]
    mov byte [v2_ve_kind], 3
    mov word [v2_ve_frame_bytes], 36
    cmp ax, 7
    jbe v2_vm_gate_vector
    mov byte [v2_ve_kind], 1
    mov word [v2_ve_frame_bytes], 40
v2_vm_gate_vector:
    mov byte [v2_event_pass], 0
    xor ah, ah
    shl ax, 1
    shl ax, 1
    shl ax, 1
    mov [v2_ve_idt_index], ax
    mov dx, ax
    add dx, 7
    cmp dx, [v2_idtr]
    ja .IDT_GP
    xor dx, dx
    add ax, [v2_idtr+2]
    adc dx, [v2_idtr+4]
    jc .outside
    mov cx, 8
    mov di, v2_ve_gate
    call v2_ve_read
    jc .failed
    mov al, [v2_ve_gate+5]
    mov ah, al
    and ah, 1fh
    cmp ah, 5
    je .category
    cmp ah, 6
    je .category
    cmp ah, 7
    je .category
    cmp ah, 0eh
    je .category
    cmp ah, 0fh
    jne .IDT_GP
.category:
    cmp byte [v2_ve_kind], 0
    je .software_DPL
    cmp byte [v2_ve_kind], 7
    jne .gate_presence            ; processor exception ignores gate DPL
.software_DPL:
    and al, 60h
    cmp al, 60h                   ; every admitted origin is software/CPL3
    jne .IDT_GP
.gate_presence:
    test byte [v2_ve_gate+5], 80h
    jz .IDT_NP
    cmp ah, 0eh
    jae .gate_width_valid
    cmp byte [v2_ve_kind], 6
    je .user_IRQ_word
    cmp byte [v2_ve_kind], 7
    jb .outside                   ; VM/IRQ16 admission unchanged
.word_type:
    cmp ah, 6
    je .gate_word
    cmp ah, 7
    jne .outside                  ; task gate remains explicit
    jmp .gate_word
.user_IRQ_word:
    ; DOSX protected word IRQs use PG0/CS16/SS16 and a full word IP and SP.
    test word [v2_cr0+2], 8000h
    jnz .outside
    test byte [v2_segment_attributes+1], 40h
    jnz .outside
    test byte [v2_segment_attributes+2], 40h
    jnz .outside
    cmp word [v2_eip+2], 0
    jne .outside
    cmp word [v2_regs+18], 0
    jne .outside
    jmp .word_type
.gate_word:
    cmp word [v2_ve_gate+6], 0
    jne .outside
.gate_width_valid:
    cmp byte [v2_ve_gate+4], 0
    jne .outside
    mov ax, [v2_ve_gate+2]
    and ax, 0fffch                ; gate CS.RPL ignored, actual new CPL0
    mov [v2_ve_selectors], ax
    mov byte [v2_ve_phase], 0
    call v2_ve_descriptor
    jc .failed
    mov al, [v2_pm_descriptor+5]
    and al, 18h                   ; code type precedes presence
    cmp al, 18h
    jne .selector_GP
    test byte [v2_pm_descriptor+5], 80h
    jz .selector_NP
    cmp byte [v2_ve_kind], 6
    jb .inner_target
    ja .check_user_target
    test byte [v2_ve_gate+5], 8
    jnz .inner_target             ; new same-ring admission is word-only
.check_user_target:
    mov al, [v2_pm_descriptor+5]
    and al, 64h
    cmp al, 60h
    je .user_same_target          ; nonconforming current-CPL3 gate
.inner_target:
    test byte [v2_ve_gate+5], 8
    jz .inner_word_gate
    cmp byte [v2_ve_kind], 6
    jb .VM_destination
    test byte [v2_pm_descriptor+5], 64h
    jnz .user_target_outside      ; valid same/conforming/PL1/2,not fake GP
    jmp .destination_valid
.inner_word_gate:
    cmp byte [v2_ve_kind], 6
    je .inner_word_target
    cmp byte [v2_ve_kind], 7
    je .inner_word_origin
    cmp byte [v2_ve_kind], 9      ; #UD and protected faults with an error code
    ja .outside
.inner_word_origin:
    ; DOSX software entry and faults use PG0/CS16/SS16.
    test word [v2_cr0+2], 8000h
    jnz .outside
    test byte [v2_segment_attributes+1], 40h
    jnz .outside
    test byte [v2_segment_attributes+2], 40h
    jnz .outside
    mov ax, [v2_eip+2]
    or ax, [v2_regs+18]
    jne .outside
.inner_word_target:
    test byte [v2_pm_descriptor+5], 64h
    jnz .user_target_outside
    test byte [v2_pm_descriptor+6], 40h
    jnz .outside
    mov word [v2_ve_frame_bytes], 10
    cmp byte [v2_ve_kind], 9
    jne .destination_valid
    add word [v2_ve_frame_bytes], 2  ; a word error code follows saved IP
    jmp .destination_valid
.user_same_target:
    test byte [v2_pm_descriptor+5], 2
    jz .outside
    mov word [v2_ve_frame_bytes], 6
    test byte [v2_ve_gate+5], 8
    jz .user_same_width
    mov word [v2_ve_frame_bytes], 12
.user_same_width:
    cmp byte [v2_ve_kind], 6
    je .user_same_IRQ
    cmp byte [v2_ve_kind], 7
    jne .user_same_fault
    mov byte [v2_ve_kind], 4      ; same-privilege software path,not VM/TSS
    jmp v2_gp_dispatch.UD_privilege_valid
.user_same_IRQ:
    test byte [v2_pm_descriptor+6], 40h
    jnz .outside
    mov byte [v2_ve_kind], 5      ; external same-ring frame, no fault or retirement
    jmp v2_gp_dispatch.UD_privilege_valid
.user_same_fault:
    cmp byte [v2_ve_kind], 8
    jne .user_same_error
    mov byte [v2_ve_kind], 3      ; same-privilege UD has no error slot
    jmp v2_gp_dispatch.UD_privilege_valid
.user_same_error:
    add word [v2_ve_frame_bytes], 2
    test byte [v2_ve_gate+5], 8
    jz .user_same_ready
    add word [v2_ve_frame_bytes], 2
.user_same_ready:
    jmp v2_gp_dispatch.UD_privilege_valid
.VM_destination:
    test byte [v2_pm_descriptor+5], 64h
    jnz .selector_GP              ; present VM destination: nonconforming PL0
.destination_valid:
    test byte [v2_pm_descriptor+5], 2
    jz .outside                   ; retained v1 execute-only frontier
    call v2_ve_decode
    jc .failed
    cmp byte [v2_ve_descriptor_cached], 0
    jne .code_cached
    call v2_descriptor_publish
.code_cached:
    mov di, v2_ve_code
    call v2_ve_save_cache
    mov ax, [v2_pm_descriptor_address]
    mov dx, [v2_pm_descriptor_address+2]
    mov [v2_ve_A_linear], ax
    mov [v2_ve_A_linear+2], dx
    mov al, [v2_pm_descriptor+5]
    mov [v2_ve_A_old], al

    cmp byte [v2_system_TR+12], 1
    jne .outside
    mov al, [v2_system_TR+10]
    and al, 1fh
    cmp word [v2_ve_frame_bytes], 12
    jbe .legacy_TSS
    cmp al, 0bh
    jne .outside
    cmp word [v2_system_TR+8], 0
    jne .TSS_valid
    cmp word [v2_system_TR+6], 103
    jb .outside                   ; retained short-TSS frontier, not fake TS
.TSS_valid:
    mov ax, [v2_system_TR+2]
    mov dx, [v2_system_TR+4]
    add ax, 4
    adc dx, 0
    jc .outside
    mov cx, 6
    mov di, v2_ve_TSS
    call v2_ve_read                ; ESP0 DWORD thenSS0 WORD
    jc .failed
    mov ax, [v2_ve_TSS]
    mov dx, [v2_ve_TSS+2]
    mov [v2_ve_sp], ax
    mov [v2_ve_sp+2], dx
    mov ax, [v2_ve_TSS+4]
    jmp .stack_selector
.legacy_TSS:
    cmp al, 3
    jne .outside
    cmp word [v2_system_TR+6], 43
    jb .outside
    mov ax, [v2_system_TR+2]
    mov dx, [v2_system_TR+4]
    add ax, 2
    adc dx, 0
    jc .outside
    mov cx, 4
    mov di, v2_ve_TSS
    call v2_ve_read               ; SP0 and SS0 from the loaded 286-format TSS
    jc .failed
    mov ax, [v2_ve_TSS]
    mov [v2_ve_sp], ax
    mov word [v2_ve_sp+2], 0
    mov ax, [v2_ve_TSS+2]
.stack_selector:
    mov [v2_ve_selectors+2], ax
    mov ax, [v2_ve_selectors+2]
    mov byte [v2_ve_phase], 1
    call v2_ve_descriptor
    jc .failed
    mov al, [v2_pm_descriptor+5]
    and al, 7eh                   ; S,writable data,DPL0,non-expand-down later
    cmp al, 12h
    je .stack_type
    cmp al, 16h                   ; valid expand-down outside profile
    jne .selector_TS
.stack_type:
    test byte [v2_ve_selectors+2], 3
    jnz .selector_TS
    test byte [v2_pm_descriptor+5], 80h
    jz .selector_SS
    test byte [v2_pm_descriptor+5], 4
    jnz .outside
    cmp word [v2_ve_frame_bytes], 12
    ja .decode_stack
    test byte [v2_pm_descriptor+6], 40h
    jnz .outside
.decode_stack:
    call v2_ve_decode
    jc .failed
    cmp byte [v2_ve_descriptor_cached], 0
    jne .stack_cached
    call v2_descriptor_publish
.stack_cached:
    mov di, v2_ve_stack
    call v2_ve_save_cache
    mov ax, [v2_pm_descriptor_address]
    mov dx, [v2_pm_descriptor_address+2]
    mov [v2_ve_A_linear+4], ax
    mov [v2_ve_A_linear+6], dx
    mov al, [v2_pm_descriptor+5]
    mov [v2_ve_A_old+1], al
    mov ax, [v2_ve_sp]
    mov dx, [v2_ve_sp+2]
    test byte [v2_ve_stack+9], 40h
    jnz .stack_width
    xor dx, dx
.stack_width:
    sub ax, [v2_ve_frame_bytes]
    sbb dx, 0
    jc .outside                   ; wrapped frame admission explicitly closed
    mov [v2_ve_start], ax
    mov [v2_ve_start+2], dx
    mov cx, [v2_ve_frame_bytes]
    dec cx
    add ax, cx
    adc dx, 0
    cmp dx, [v2_ve_stack+2]
    ja .stack_SS
    jb .stack_limit_valid
    cmp ax, [v2_ve_stack]
    ja .stack_SS
.stack_limit_valid:
    test byte [v2_ve_stack+9], 40h
    jnz .target
    or dx, dx
    jnz .outside
.target:
    mov ax, [v2_ve_gate+6]
    cmp ax, [v2_ve_code+2]
    ja .target_GP
    jb .target_valid
    mov ax, [v2_ve_gate]
    cmp ax, [v2_ve_code]
    ja .target_GP
.target_valid:
    ; All logical checks complete. Destination stack uses supervisor access,
    ; while guest CPL/VM/segments stay completely unpublished.
    mov ax, [v2_ve_start]
    mov dx, [v2_ve_start+2]
    add ax, [v2_ve_stack+4]
    adc dx, [v2_ve_stack+6]
    jc .outside
    mov cx, [v2_ve_frame_bytes]
    mov [v2_operand_width], cl
    mov byte [v2_operand_write], 2
    mov cx, [v2_ve_frame_bytes]
    dec cx
    V2_IMPLICIT_PROOF_BARRIER
    mov byte [v2_page_system], 1
    call v2_operand_ready.linear_ready
    mov byte [v2_page_system], 0
    jc .failed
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
    xor si, si
.A_prepare:
    mov byte [v2_ve_A_pending+si], 0
    test byte [v2_ve_A_old+si], 1
    jnz .A_next
    push si
    shl si, 1
    shl si, 1
    mov ax, [v2_ve_A_linear+si]
    mov dx, [v2_ve_A_linear+si+2]
    add ax, 5
    adc dx, 0
    mov byte [v2_operand_width], 1
    mov byte [v2_operand_write], 2
    xor cx, cx
    V2_IMPLICIT_PROOF_BARRIER
    mov byte [v2_page_system], 1
    call v2_operand_ready.linear_ready
    mov byte [v2_page_system], 0
    pop si
    jc .failed
    cmp word [v2_operand_first_frame], 0
    je .A_next                    ; selected ignored ROM store
    mov byte [v2_ve_A_pending+si], 1
    mov di, si
    shl di, 1
    shl di, 1
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    mov [v2_ve_A_physical+di], ax
    mov [v2_ve_A_physical+di+2], dx
    xor bx, bx
.A_alias:
    call v2_ve_frame_address
    cmp ax, [v2_ve_A_physical+di]
    jne .A_not_alias
    cmp dx, [v2_ve_A_physical+di+2]
    je .outside                   ; A0/frame alias outside retained policy
.A_not_alias:
    inc bx
    cmp bx, [v2_ve_frame_bytes]
    jb .A_alias
.A_next:
    inc si
    cmp si, 2
    jb .A_prepare
    cmp word [v2_ve_frame_bytes], 12
    jbe .word_frame
    cmp byte [v2_ve_kind], 0
    je .software_IP
    cmp byte [v2_ve_kind], 7
    jne .current_IP
.software_IP:
    call v2_decode_next_ip
    jmp .return_IP
.current_IP:
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
.return_IP:
    mov [v2_ve_frame], ax
    mov [v2_ve_frame+2], dx
    mov ax, [v2_segments+2]
    mov [v2_ve_frame+4], ax
    mov word [v2_ve_frame+6], 0
    mov ax, [v2_eflags]
    and ax, 7fd5h
    or ax, 2
    mov [v2_ve_frame+8], ax
    mov ax, [v2_eflags+2]
    cmp byte [v2_ve_kind], 1
    je .fault_RF
    cmp byte [v2_ve_kind], 3
    je .fault_RF
    cmp byte [v2_ve_kind], 8
    jb .saved_flags
.fault_RF:
    cmp word [v2_ve_idt_index], 8
    je .saved_flags               ; single step is a trap
    or ax, 1                     ; faults save RF1, not live assignment
.saved_flags:
    mov [v2_ve_frame+10], ax
    mov ax, [v2_regs+16]
    mov dx, [v2_regs+18]
    mov [v2_ve_frame+12], ax
    mov [v2_ve_frame+14], dx
    mov ax, [v2_segments+4]
    mov [v2_ve_frame+16], ax
    mov word [v2_ve_frame+18], 0
    cmp byte [v2_ve_kind], 6
    jae .protected_user_frame
    mov ax, [v2_segments]
    mov [v2_ve_frame+20], ax
    mov word [v2_ve_frame+22], 0
    mov ax, [v2_segments+6]
    mov [v2_ve_frame+24], ax
    mov word [v2_ve_frame+26], 0
    mov ax, [v2_segments+8]
    mov [v2_ve_frame+28], ax
    mov word [v2_ve_frame+30], 0
    mov ax, [v2_segments+10]
    mov [v2_ve_frame+32], ax
    mov word [v2_ve_frame+34], 0
    mov word [v2_ve_index], 32
    jmp .frame_order_ready
.protected_user_frame:
    mov word [v2_ve_index], 16    ; five DWORDs,retained PM data segment caches
.frame_order_ready:
    mov byte [v2_event_pass], 2    ; native transport fixture's actual commit phase
    call v2_ve_resident_frame
    jc .push
    xor dx, dx
    cmp byte [v2_ve_kind], 1
    je .resident_error
    cmp byte [v2_ve_kind], 9
    jne .resident_dwords
.resident_error:
    mov dx, 4
    add di, 4                   ; error code is pushed last, below saved IP
.resident_dwords:
    mov bx, [v2_ve_index]
.resident_dword:
    mov ax, [v2_ve_frame+bx]
    mov [es:bx+di], ax
    mov ax, [v2_ve_frame+bx+2]
    mov [es:bx+di+2], ax
    sub bx, 4
    jnc .resident_dword
    or dx, dx
    jz .resident_written
    mov ax, [v2_pm_fault_error]
    mov [es:di-4], ax
    mov word [es:di-2], 0
    jmp .resident_written
.push:
    mov byte [v2_ve_byte], 0
.byte:
    mov bx, [v2_ve_index]
    xor ax, ax
    mov al, [v2_ve_byte]
    add bx, ax
    mov al, [v2_ve_frame+bx]
    mov [v2_ve_value], al
    cmp byte [v2_ve_kind], 1
    je .error_offset
    cmp byte [v2_ve_kind], 9
    jne .frame_byte
.error_offset:
    add bx, 4
.frame_byte:
    call v2_ve_frame_address
    call v2_ve_store
    jc .failed
    inc byte [v2_ve_byte]
    cmp byte [v2_ve_byte], 4
    jb .byte
    sub word [v2_ve_index], 4
    jnc .push
    cmp byte [v2_ve_kind], 1
    je .error_start
    cmp byte [v2_ve_kind], 9
    jne .error_done
.error_start:
    xor bx, bx
.error_byte:
    xor ax, ax
    cmp bx, 2
    jae .error_zero
    mov al, [v2_pm_fault_error+bx]
.error_zero:
    mov [v2_ve_value], al
    call v2_ve_frame_address
    push bx
    call v2_ve_store
    pop bx
    jc .failed
    inc bx
    cmp bx, 4
    jb .error_byte
    jmp .error_done
.word_frame:
    cmp byte [v2_ve_kind], 7
    jne .word_current_IP
    call v2_decode_next_ip
    jmp .word_saved_IP
.word_current_IP:
    mov ax, [v2_eip]
.word_saved_IP:
    xor bx, bx
    cmp byte [v2_ve_kind], 9
    jne .word_return_frame
    mov dx, [v2_pm_fault_error]
    mov [v2_ve_frame], dx
    mov bx, 2
.word_return_frame:
    mov [v2_ve_frame+bx], ax
    mov ax, [v2_segments+2]
    mov [v2_ve_frame+bx+2], ax
    mov ax, [v2_eflags]
    and ax, 7fd5h
    or ax, 2
    mov [v2_ve_frame+bx+4], ax
    mov ax, [v2_regs+16]
    mov [v2_ve_frame+bx+6], ax
    mov ax, [v2_segments+4]
    mov [v2_ve_frame+bx+8], ax
    mov byte [v2_event_pass], 2
    add bx, 8
    mov [v2_ve_index], bx
    call v2_ve_resident_frame
    jc .word_slot
    mov bx, [v2_ve_index]
.resident_word:
    mov ax, [v2_ve_frame+bx]
    mov [es:bx+di], ax
    sub bx, 2
    jnc .resident_word
    jmp .resident_written
.word_slot:
    mov byte [v2_ve_byte], 0
.word_byte:
    mov bx, [v2_ve_index]
    xor ax, ax
    mov al, [v2_ve_byte]
    add bx, ax
    mov al, [v2_ve_frame+bx]
    mov [v2_ve_value], al
    call v2_ve_frame_address
    call v2_ve_store
    jc .failed
    inc byte [v2_ve_byte]
    cmp byte [v2_ve_byte], 2
    jb .word_byte
    sub word [v2_ve_index], 2
    jnc .word_slot
    jmp .error_done
.resident_written:
    mov ax, [v2_ve_first]
    mov dx, [v2_ve_first+2]
    call v2_operand_written      ; a single exact physical page was written
.error_done:
    mov word [v2_ve_index], 1     ; stack A before code A, old snapshots OR1
.A_commit:
    mov bx, [v2_ve_index]
    cmp byte [v2_ve_A_pending+bx], 0
    je .A_done
    mov al, [v2_ve_A_old+bx]
    or al, 1
    mov [v2_ve_value], al
    shl bx, 1
    shl bx, 1
    mov ax, [v2_ve_A_physical+bx]
    mov dx, [v2_ve_A_physical+bx+2]
    call v2_ve_store
    jc .failed
.A_done:
    dec word [v2_ve_index]
    jns .A_commit
    mov byte [v2_event_pass], 0
    ; No failing helper after publication begins.
    mov al, [v2_interrupt_shadow]
    mov [v2_ve_old_shadow], al
    mov si, v2_ve_stack
    call v2_ve_load_cache
    mov ax, [v2_ve_selectors+2]
    mov [v2_pm_selector], ax
    mov word [v2_pm_destination], 4
    call v2_protected_commit
    mov ax, [v2_ve_start]
    mov dx, [v2_ve_start+2]
    test byte [v2_ve_stack+9], 40h
    jnz .ESP
    mov dx, [v2_ve_sp+2]          ; preserve high half for SS16 address size
.ESP:
    mov [v2_regs+16], ax
    mov [v2_regs+18], dx
    mov si, v2_ve_code
    call v2_ve_load_cache
    mov ax, [v2_ve_selectors]
    mov [v2_pm_selector], ax
    mov word [v2_pm_destination], 2
    call v2_protected_commit
    cmp byte [v2_ve_kind], 6
    jae .data_ready               ; only VM exit nulls ES/DS/FS/GS
    xor bx, bx
.null_data:
    cmp bx, 1
    je .next_data
    cmp bx, 2
    je .next_data
    mov byte [v2_segment_access+bx], 0
    mov byte [v2_segment_attributes+bx], 0
    mov si, bx
    shl si, 1
    mov word [v2_segments+si], 0
    shl si, 1
    mov word [v2_segment_bases+si], 0
    mov word [v2_segment_bases+si+2], 0
    mov word [v2_segment_limits+si], 0
    mov word [v2_segment_limits+si+2], 0
.next_data:
    inc bx
    cmp bx, 6
    jb .null_data
.data_ready:
    mov ax, [v2_ve_frame+8]
    cmp word [v2_ve_frame_bytes], 12
    ja .live_flags
    mov ax, [v2_ve_frame+4]
    jne .live_flags
    mov ax, [v2_ve_frame+6]
.live_flags:
    mov byte [v2_trace_sample], 0
    and ax, 0beffh               ; NT/TF clear, IOPL kept
    test byte [v2_ve_gate+5], 1
    jnz .flags
    and ax, 0fdffh               ; interrupt gate clears IF; trap preserves
.flags:
    mov [v2_eflags], ax
    mov ax, [v2_eflags+2]
    and ax, 1                    ; preserve incoming live RF for a fault
    cmp byte [v2_ve_kind], 0
    je .clear_RF
    cmp byte [v2_ve_kind], 7
    jne .live_RF
.clear_RF:
    xor ax, ax                   ; successful software INT clears RF
.live_RF:
    mov [v2_eflags+2], ax         ; VM cleared independently
    mov byte [v2_cpl], 0
    mov al, [v2_ve_old_shadow]
    mov [v2_interrupt_shadow], al
    call v2_mapping_changed       ; preserve page translations and rights
    mov ax, [v2_ve_gate]
    mov dx, [v2_ve_gate+6]
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    V2_WORK_SET
    cmp byte [v2_ve_kind], 0
    je .software_complete
    cmp byte [v2_ve_kind], 7
    jne .fault_complete
.software_complete:
    add word [v2_ve_count], 1
    adc word [v2_ve_count+2], 0
    jmp v2_retire_target
.fault_complete:
    mov ax, [v2_decode_ip]
    mov dx, [v2_decode_ip+2]
    mov [v2_eip], ax
    mov [v2_eip+2], dx
    cmp byte [v2_ve_kind], 2
    je .async_done
    cmp byte [v2_ve_kind], 6
    je .async_done
    mov word [v2_gp_depth], 0
    add word [v2_gp_count], 1
    adc word [v2_gp_count+2], 0
.async_done:
    mov word [v2_stop], V2_RUN
    clc
    ret                           ; fault delivery retires ZERO instructions
.IDT_GP:
    mov al, 13
    jmp .IDT_fault
.IDT_NP:
    mov al, 11
.IDT_fault:
    mov dx, [v2_ve_idt_index]
    or dx, 2                    ; IDT1 EXT0, software origin
    cmp byte [v2_ve_kind], 2
    je .IDT_external
    cmp byte [v2_ve_kind], 6
    jne .IDT_origin
.IDT_external:
    or dx, 1                    ; external IRQ: provenance,not delivered error
.IDT_origin:
    call v2_pm_fault
    jmp .failed
.selector_GP:
    mov al, 13
    jmp .selector_fault
.selector_NP:
    mov al, 11
    jmp .selector_fault
.selector_TS:
    mov al, 10
    jmp .selector_fault
.selector_SS:
    mov al, 12
.selector_fault:
    mov dx, [v2_pm_selector]
    and dx, 0fffch
    cmp byte [v2_ve_kind], 6
    jne .selector_origin
    or dx, 1                     ; original INT EXT on normal user IRQ faults
.selector_origin:
    call v2_pm_fault
    jmp .failed
.stack_SS:
    mov al, 12
    jmp .zero_fault
.target_GP:
    mov al, 13
.zero_fault:
    xor dx, dx
    call v2_pm_fault
    jmp .failed
.user_target_outside:
    xor ax, ax
    call v2_pm_outside            ; clear stale fault provenance for valid target
    jmp .failed
.outside:
    mov word [v2_stop], V2_FRONTIER
.failed:
    mov byte [v2_event_pass], 0
    mov byte [v2_page_system], 0
    cmp byte [v2_ve_kind], 2
    je .IRQ_failed              ; caller retains PIC and closes failed entry
    cmp byte [v2_ve_kind], 6
    je .IRQ_failed
    jmp v2_step_return
.IRQ_failed:
    stc
    ret

; Reacquire the already checked page after all descriptor preparation. No
; provider call here: a crossing, device, ROM or missing frame takes the
; byte-store path, including its existing error and partial-write ordering.
v2_ve_resident_frame:
    mov cx, [v2_ve_first_count]
    cmp cx, [v2_ve_frame_bytes]
    jne .resident_miss
    mov dx, [v2_ve_first+2]
    cmp dx, 0ah
    jb .resident_ram
    cmp dx, 10h
    jb .resident_miss
.resident_ram:
    mov ax, [v2_ve_first]
    call v2_physical_lookup
    jc .resident_miss
    mov di, si
    ret
.resident_miss:
    stc
    ret

; One architectural descriptor, no destination cache publication.
v2_ve_descriptor:
    mov [v2_pm_selector], ax
    and ax, 0fffch
    jz .null
    test al, 4
    jnz .LDT
    and ax, 0fff8h
    mov dx, ax
    add dx, 7
    jc .index
    cmp dx, [v2_gdtr]
    ja .index
    xor dx, dx
    add ax, [v2_gdtr+2]
    adc dx, [v2_gdtr+4]
    jc .outside
    jmp .read
.LDT:
    ; Original INT uses the selector's descriptor table. The loaded LDTR
    ; cache owns its base/limit;do not reread its GDT descriptor. Admit the
    ; observed normalCPL3 code target;VM/innerSS/CPL0 expansions stay closed.
    cmp byte [v2_cpl], 3
    jne .outside
    test word [v2_eflags+2], 2
    jnz .outside
    cmp byte [v2_ve_phase], 0
    jne .outside
    cmp byte [v2_system_LDTR+12], 0
    je .index
    and ax, 0fff8h
    mov dx, ax
    add dx, 7
    jc .index
    cmp word [v2_system_LDTR+8], 0
    jne .LDT_base
    cmp dx, [v2_system_LDTR+6]
    ja .index
.LDT_base:
    xor dx, dx
    add ax, [v2_system_LDTR+2]
    adc dx, [v2_system_LDTR+4]
    jc .outside
.read:
    mov [v2_pm_descriptor_address], ax
    mov [v2_pm_descriptor_address+2], dx
    ; This namespace is distinct from normal loads/returns. A hit only
    ; supplies the bytes; each caller still checks gate-specific rights.
    mov byte [v2_pm_outer_return], 4 ; 0..3 are ordinary loads and returns
    xor bx, bx
    mov bl, [v2_ve_phase]
    shl bx, 1
    add bx, 2
    mov [v2_pm_destination], bx
    mov byte [v2_ve_descriptor_cached], 0
    call v2_descriptor_lookup
    jc .read_checked
    mov byte [v2_ve_descriptor_cached], 1
    ret
.read_checked:
    mov ax, [v2_pm_descriptor_address]
    mov dx, [v2_pm_descriptor_address+2]
    mov cx, 8
    mov di, v2_pm_descriptor
    jmp v2_ve_read
.index:
    mov al, 13
    cmp byte [v2_ve_phase], 0
    je .fault
    mov al, 10
.fault:
    mov dx, [v2_pm_selector]
    and dx, 0fffch
    cmp byte [v2_ve_kind], 6
    jne .fault_origin
    or dx, 1
.fault_origin:
    jmp v2_pm_fault
.null:
    xor dx, dx
    cmp byte [v2_ve_kind], 6
    jne .null_origin
    inc dx
.null_origin:
    mov al, 13
    jmp v2_pm_fault
.outside:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret
v2_ve_decode:
    test byte [v2_pm_descriptor+6], 20h
    jnz v2_ve_descriptor.outside
    jmp v2_protected_validate_entry.decode

; Explicit architectural cache tuple: limit,base,AR,attributes. The existing
; shared descriptor scalars are not contiguous in this order.
v2_ve_save_cache:
    mov ax, [v2_pm_new_limit]
    mov dx, [v2_pm_new_limit+2]
    mov [di], ax
    mov [di+2], dx
    mov ax, [v2_pm_new_base]
    mov dx, [v2_pm_new_base+2]
    mov [di+4], ax
    mov [di+6], dx
    mov al, [v2_pm_new_access]
    mov ah, [v2_pm_new_attributes]
    mov [di+8], ax
    ret
v2_ve_load_cache:
    mov ax, [si]
    mov dx, [si+2]
    mov [v2_pm_new_limit], ax
    mov [v2_pm_new_limit+2], dx
    mov ax, [si+4]
    mov dx, [si+6]
    mov [v2_pm_new_base], ax
    mov [v2_pm_new_base+2], dx
    mov ax, [si+8]
    mov [v2_pm_new_access], al
    mov [v2_pm_new_attributes], ah
    ret

; DX:AX linear, CX2/6/8, DI near architectural tuple. Scoped supervisor.
v2_ve_read:
    push di
    mov [v2_operand_width], cl
    shr cx, 1
    mov [v2_ve_words], cx
    shl cx, 1
    dec cx
    mov byte [v2_operand_write], 0
    V2_IMPLICIT_PROOF_BARRIER
    mov byte [v2_page_system], 1
    call v2_operand_ready.linear_ready
    mov byte [v2_page_system], 0
    pop di
    jc .done
    mov es, [v2_operand_first_frame]
    mov si, [v2_operand_first]
    and si, 0fffh
    mov cx, [v2_ve_words]
.word:
    call v2_pointer_word
    mov [di], ax
    add di, 2
    loop .word
    clc
.done:
    ret

; BX=frame byte offset0..35 -> DX:AX physical; BX/SI/DI survive.
v2_ve_frame_address:
    mov ax, bx
    xor dx, dx
    cmp ax, [v2_ve_first_count]
    jb .first
    sub ax, [v2_ve_first_count]
    add ax, [v2_ve_second]
    adc dx, [v2_ve_second+2]
    ret
.first:
    add ax, [v2_ve_first]
    adc dx, [v2_ve_first+2]
    ret

; Actual byte store. Physical coordinate survives any late allocating helper.
v2_ve_store:
    mov [v2_ve_io], ax
    mov [v2_ve_io+2], dx
    call v2_operand_rom
    jz .done
    call v2_resolve_ram
    jc v2_page_native_error
    mov al, [v2_ve_value]
    mov [es:si], al
    mov ax, [v2_ve_io]
    mov dx, [v2_ve_io+2]
    call v2_operand_written
.done:
    clc
    ret

; Only after native helpers have actually returned. Never discard native SP.
v2_protected_interrupt:
    mov byte [v2_ve_kind], 4       ; software trap,not a fault or IRQ acceptance
    jmp v2_gp_dispatch.protected_common
v2_protected_irq_entry:
    mov byte [v2_ve_kind], 5       ; external currentIP,not fault nor software
    jmp v2_gp_dispatch.protected_common
v2_gp_dispatch:
    cmp word [v2_stop], 5
    jne .stop
    cmp word [v2_gp_depth], 0
    jne .nested
    test word [v2_cr0], 1
    jz .stop
    cmp byte [v2_cpl], 0
    je .vector
    cmp byte [v2_cpl], 3
    jne .stop
.vector:
    mov ax, [v2_pm_fault_vector]
    cmp ax, 1
    jbe .record
    cmp ax, 5
    jb .stop
    cmp ax, 7
    jbe .record
    cmp ax, 10
    jb .stop
    cmp ax, 14
    ja .stop
.record:
    mov ax, [v2_pm_fault_vector]
    mov [v2_gp_primary_vector], ax
    mov ax, [v2_pm_fault_error]
    mov [v2_gp_primary_error], ax
    xor ax, ax
    mov al, [v2_decoded_length]
    mov [v2_gp_first_length], ax
    mov word [v2_gp_secondary_vector], 0ffffh
    mov word [v2_gp_secondary_error], 0
    mov word [v2_gp_nested_class], 0
    mov word [v2_gp_depth], 1
.deliver:
    mov ax, [v2_pm_fault_vector]
    mov [v2_gp_active_vector], ax
    mov word [v2_stop], V2_RUN
    test word [v2_eflags+2], 2
    jnz v2_vm_fault_vector       ; all admitted vectors, including #SS(0)
    cmp byte [v2_cpl], 3
    je v2_user_fault_vector
    shl ax, 1
    shl ax, 1
    shl ax, 1
    mov [v2_ve_idt_index], ax
    mov byte [v2_ve_kind], 3       ; #DE, #UD or #NM
    cmp ax, 7*8
    jbe .protected_common
    mov byte [v2_ve_kind], 9       ; same-privilege fault with error code
    jmp .protected_common
.nested:
    ; Keep the original pair for reporting. A new delivery is possible
    ; only after the failed entry has unwound, before CPU publication.
    mov bx, [v2_gp_active_vector]
    cmp bx, 8
    je .restore                     ; fault entering #DF is terminal
    mov ax, [v2_pm_fault_vector]
    cmp word [v2_gp_nested_class], 0
    jne .classify
    mov [v2_gp_secondary_vector], ax
    mov dx, [v2_pm_fault_error]
    mov [v2_gp_secondary_error], dx
    inc word [v2_gp_nested_class]
.classify:
    ; A benign fault can be superseded. #DE and #TS..#GP are
    ; contributory. #PF can supersede either, but never another #PF.
    cmp bx, 14
    je .double_fault
    cmp ax, 14
    je .deliver
    or bx, bx
    jz .double_fault
    cmp bx, 10
    jb .deliver
.double_fault:
    mov word [v2_gp_nested_class], 2
    mov word [v2_pm_fault_vector], 8
    mov word [v2_pm_fault_error], 0
    jmp .deliver
.restore:
    mov ax, [v2_gp_primary_vector]
    mov [v2_pm_fault_vector], ax
    mov ax, [v2_gp_primary_error]
    mov [v2_pm_fault_error], ax
.stop:
    stc
    ret
%include "src/v2/ud_protected.inc"
v2_gp_reset:
    mov word [v2_gp_count], 0
    mov word [v2_gp_count+2], 0
    mov word [v2_gp_depth], 0
    mov word [v2_gp_primary_vector], 0ffffh
    mov word [v2_gp_primary_error], 0
    mov word [v2_gp_secondary_vector], 0ffffh
    mov word [v2_gp_secondary_error], 0
    mov word [v2_gp_nested_class], 0
    mov word [v2_gp_first_length], 0
    ret
%ifndef V2_CHECKED_COPY
section .data
v2_gp_metadata db 'V2GF0001'
dw v2_gp_count
v2_ve_metadata db 'V2VE0001'
dw v2_ve_count
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_gp_active_vector resw 1
v2_gp_count resd 1
v2_gp_depth resw 1
v2_gp_primary_vector resw 1
v2_gp_primary_error resw 1
v2_gp_secondary_vector resw 1
v2_gp_secondary_error resw 1
v2_gp_nested_class resw 1
v2_gp_first_length resw 1
v2_ve_kind resb 1
v2_ve_frame_bytes resw 1
v2_ve_count resd 1
v2_ve_gate resb 8
v2_ve_idt_index resw 1
v2_ve_code resb 10
v2_ve_stack resb 10
v2_ve_sp resd 1
v2_ve_selectors resw 2
v2_ve_TSS resb 6
v2_ve_start resd 1
v2_ve_A_linear resd 2
v2_ve_A_physical resd 2
v2_ve_A_old resb 2
v2_ve_A_pending resb 2
v2_ve_descriptor_cached resb 1
v2_ve_phase resb 1
v2_ve_words resw 1
v2_ve_first resd 1
v2_ve_second resd 1
v2_ve_first_count resw 1
v2_ve_frame resb 70               ; 31 word call parameters plus four linkage words
v2_ve_index resw 1
v2_ve_byte resb 1
v2_ve_value resb 1
v2_ve_io resd 1
v2_ve_old_shadow resb 1
%endif ; shared native data
