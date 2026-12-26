; Included within v2_protected_far_call in both decoder bodies. A word gate
; uses the loaded TSS format for the inner stack and copies word parameters.
.gate16:
    cmp byte [v2_cpl], 3
    jne .gate_outside
    cmp byte [v2_operand32], 0
    jne .gate_outside
    test byte [v2_pm_descriptor+4], 0e0h
    jne .gate_outside
    cmp word [v2_pm_descriptor+6], 0
    jne .gate_outside
    xor ax, ax
    mov al, [v2_pm_descriptor+4]
    shl ax, 1
    mov [v2_call_gate_args], ax
    add ax, 8
    mov [v2_ve_frame_bytes], ax

    mov ax, [v2_pm_descriptor]
    mov [v2_ve_gate], ax          ; gate supplies IP, not the CALL operand
    mov ax, [v2_pm_descriptor+2]
    mov [v2_ve_selectors], ax
    mov byte [v2_ve_kind], 0      ; instruction, error-code EXT=0
    mov byte [v2_ve_phase], 0
    call v2_ve_descriptor
    jc .gate_failed
    mov al, [v2_pm_descriptor+5]
    and al, 18h
    cmp al, 18h
    jne .gate_code_GP
    test byte [v2_pm_descriptor+5], 80h
    jz .gate_code_NP
    test byte [v2_pm_descriptor+5], 64h
    jnz .gate_outside             ; same-level/conforming and other rings
    test byte [v2_pm_descriptor+6], 40h
    jnz .gate_outside
    call v2_ve_decode
    jc .gate_failed
    mov di, v2_ve_code
    xor bx, bx
    call .gate_save_descriptor

    cmp byte [v2_system_TR+12], 1
    jne .gate_outside
    mov al, [v2_system_TR+10]
    and al, 1fh
    cmp al, 0bh
    je .gate_TSS386
    cmp al, 3
    jne .gate_outside
    cmp word [v2_system_TR+6], 43
    jb .gate_outside
    mov ax, [v2_system_TR+2]
    mov dx, [v2_system_TR+4]
    add ax, 2                    ; 286 TSS: SP0 then SS0
    adc dx, 0
    jc .gate_outside
    mov cx, 4
    mov di, v2_ve_TSS
    call v2_ve_read
    jc .gate_failed
    mov ax, [v2_ve_TSS]
    mov [v2_ve_sp], ax
    mov word [v2_ve_sp+2], 0
    mov ax, [v2_ve_TSS+2]
    jmp .gate_new_stack
.gate_TSS386:
    cmp word [v2_system_TR+8], 0
    jne .gate_TSS386_read
    cmp word [v2_system_TR+6], 103
    jb .gate_outside
.gate_TSS386_read:
    mov ax, [v2_system_TR+2]
    mov dx, [v2_system_TR+4]
    add ax, 4                    ; 386 TSS: ESP0 followed by SS0
    adc dx, 0
    jc .gate_outside
    mov cx, 6
    mov di, v2_ve_TSS
    call v2_ve_read
    jc .gate_failed
    mov ax, [v2_ve_TSS]
    mov dx, [v2_ve_TSS+2]
    mov [v2_ve_sp], ax
    mov [v2_ve_sp+2], dx
    mov ax, [v2_ve_TSS+4]
.gate_new_stack:
    mov [v2_ve_selectors+2], ax
    mov [v2_pm_selector], ax
    test ax, 0fffch
    jz .gate_stack_TS
    mov byte [v2_ve_phase], 1
    call v2_ve_descriptor
    jc .gate_failed
    test byte [v2_ve_selectors+2], 3
    jnz .gate_stack_TS
    mov al, [v2_pm_descriptor+5]
    and al, 7eh
    cmp al, 16h
    je .gate_outside             ; expand-down stack retains its frontier
    cmp al, 12h
    jne .gate_stack_TS
    test byte [v2_pm_descriptor+5], 80h
    jz .gate_stack_selector_SS
    call v2_ve_decode
    jc .gate_failed
    mov di, v2_ve_stack
    mov bx, 1
    call .gate_save_descriptor

    mov ax, [v2_ve_sp]
    xor dx, dx
    test byte [v2_ve_stack+9], 40h
    jnz .gate_inner_ESP
    sub ax, [v2_ve_frame_bytes]
    jc .gate_outside             ; wrapped destination SS16 is closed
    jmp .gate_inner_start
.gate_inner_ESP:
    mov dx, [v2_ve_sp+2]
    sub ax, [v2_ve_frame_bytes]
    sbb dx, 0
    jc .gate_outside
.gate_inner_start:
    mov [v2_ve_start], ax
    mov [v2_ve_start+2], dx
    mov cx, [v2_ve_frame_bytes]
    dec cx
    add ax, cx
    adc dx, 0
    cmp dx, [v2_ve_stack+2]
    ja .gate_stack_SS
    jb .gate_code_limit
    cmp ax, [v2_ve_stack]
    ja .gate_stack_SS
.gate_code_limit:
    cmp word [v2_ve_code+2], 0
    jne .gate_frame_prepare
    mov ax, [v2_ve_gate]
    cmp ax, [v2_ve_code]
    ja .gate_target_GP
.gate_frame_prepare:
    cmp word [v2_call_gate_args], 0
    je .gate_destination
    test byte [v2_segment_access+2], 4
    jnz .gate_outside             ; expand-down source is outside this profile
    mov ax, [v2_regs+16]
    xor dx, dx
    mov bx, ax
    xor cx, cx
    mov si, [v2_call_gate_args]
    dec si
    test byte [v2_segment_attributes+2], 40h
    jnz .gate_caller_ESP
    add bx, si
    jc .gate_stack_SS
    jmp .gate_caller_limit
.gate_caller_ESP:
    mov dx, [v2_regs+18]
    mov cx, dx
    add bx, si
    adc cx, 0
    jc .gate_stack_SS
.gate_caller_limit:
    cmp cx, [v2_segment_limits+10]
    ja .gate_stack_SS
    jb .gate_source_linear
    cmp bx, [v2_segment_limits+8]
    ja .gate_stack_SS
.gate_source_linear:
    add ax, [v2_segment_bases+8]
    adc dx, [v2_segment_bases+10]
    jc .gate_outside
    mov [v2_call_gate_source], ax
    mov [v2_call_gate_source+2], dx
.gate_destination:
    mov ax, [v2_ve_start]
    mov dx, [v2_ve_start+2]
    add ax, [v2_ve_stack+4]
    adc dx, [v2_ve_stack+6]
    jc .gate_outside
    cmp word [v2_call_gate_args], 0
    je .gate_resolve_destination
    test word [v2_cr0+2], 8000h
    jnz .gate_resolve_destination ; paged reads and writes use their respective access modes
    cmp byte [v2_a20], 0
    jne .gate_resolve_destination
    cmp dx, 10h
    jae .gate_outside
    mov bx, ax
    add bx, [v2_ve_frame_bytes]
    jnc .gate_resolve_destination
    cmp dx, 0fh
    je .gate_outside
.gate_resolve_destination:
    mov cx, [v2_ve_frame_bytes]
    mov [v2_operand_width], cl
    mov byte [v2_operand_write], 2
    dec cx
    call v2_scalar_clear
    mov byte [v2_page_system], 1
    call v2_operand_ready.linear_ready
    mov byte [v2_page_system], 0
    jc .gate_failed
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
    cmp word [v2_call_gate_args], 0
    je .gate_descriptors
    test word [v2_cr0+2], 8000h
    jnz .gate_descriptors        ; source slots are read in push order through the caller's stack
    ; PG0 with A20 enabled has a contiguous physical range. With A20 off,
    ; admit only ranges entirely inside the first MiB. Keep real aliases
    ; outside this domain before writing either frame.
    mov ax, [v2_call_gate_source]
    mov dx, [v2_call_gate_source+2]
    add ax, [v2_call_gate_args]
    adc dx, 0
    jc .gate_outside
    mov bx, [v2_ve_first]
    mov cx, [v2_ve_first+2]
    add bx, [v2_ve_frame_bytes]
    adc cx, 0
    cmp byte [v2_a20], 0
    jne .gate_overlap
    cmp dx, 10h
    jae .gate_outside
    cmp cx, 10h
    jae .gate_outside
.gate_overlap:
    cmp dx, [v2_ve_first+2]
    jb .gate_descriptors
    ja .gate_check_destination_end
    cmp ax, [v2_ve_first]
    jbe .gate_descriptors
.gate_check_destination_end:
    cmp cx, [v2_call_gate_source+2]
    jb .gate_descriptors
    ja .gate_outside
    cmp bx, [v2_call_gate_source]
    ja .gate_outside

.gate_descriptors:
    mov word [v2_ve_index], 0
.gate_A_prepare:
    call .gate_load_descriptor
    call v2_protected_accessed_prepare
    jc .gate_failed
    mov bx, [v2_ve_index]
    mov al, [v2_pm_accessed_pending]
    mov [v2_ve_A_pending+bx], al
    or al, al
    jz .gate_A_next
    shl bx, 1
    shl bx, 1
    mov di, bx
    mov ax, [v2_pm_accessed_physical]
    mov dx, [v2_pm_accessed_physical+2]
    mov [v2_ve_A_physical+di], ax
    mov [v2_ve_A_physical+di+2], dx
    xor bx, bx
.gate_A_alias:
    call v2_ve_frame_address
    cmp ax, [v2_ve_A_physical+di]
    jne .gate_A_continue
    cmp dx, [v2_ve_A_physical+di+2]
    je .gate_outside             ; same alias boundary as inner INT
.gate_A_continue:
    inc bx
    cmp bx, [v2_ve_frame_bytes]
    jb .gate_A_alias
.gate_A_next:
    inc word [v2_ve_index]
    cmp word [v2_ve_index], 2
    jb .gate_A_prepare

    call v2_decode_next_ip
    mov [v2_ve_frame], ax
    mov ax, [v2_segments+2]
    mov [v2_ve_frame+2], ax
    mov bx, [v2_call_gate_args]
    mov ax, [v2_regs+16]
    mov [v2_ve_frame+bx+4], ax
    mov ax, [v2_segments+4]
    mov [v2_ve_frame+bx+6], ax
    mov byte [v2_event_pass], 2
    add bx, 6
    mov [v2_ve_index], bx
    cmp word [v2_call_gate_args], 0
    jne .gate_push               ; a later source read may evict the frame
    call v2_ve_resident_frame
    jc .gate_push
    mov bx, [v2_ve_index]
.gate_resident_slot:
    mov ax, [v2_ve_frame+bx]
    mov [es:bx+di], ax
    sub bx, 2
    jnc .gate_resident_slot
    mov ax, [v2_ve_first]
    mov dx, [v2_ve_first+2]
    call v2_operand_written
    jmp .gate_frame_written
.gate_push:
    mov bx, [v2_ve_index]
    cmp bx, 4
    jb .gate_store_word
    sub bx, 4
    cmp bx, [v2_call_gate_args]
    jae .gate_ready_word
    ; Read one caller word after the higher slots have been written. A late
    ; source/provider error retains those writes, with no CPU publication.
    mov ax, [v2_regs+16]
    mov dx, [v2_regs+18]
    add ax, bx
    adc dx, 0
    mov byte [v2_operand_width], 2
    call v2_return_read
    jc .gate_failed
    mov bx, [v2_ve_index]
    mov [v2_ve_frame+bx], ax
    jmp .gate_store_word
.gate_ready_word:
    add bx, 4
.gate_store_word:
    call .gate_store_frame_byte
    jc .gate_failed
    mov bx, [v2_ve_index]
    inc bx
    call .gate_store_frame_byte
    jc .gate_failed
    sub word [v2_ve_index], 2
    jnc .gate_push

.gate_frame_written:
    mov word [v2_ve_index], 1
.gate_A_store:
    mov bx, [v2_ve_index]
    cmp byte [v2_ve_A_pending+bx], 0
    je .gate_A_stored
    mov al, [v2_ve_A_old+bx]
    or al, 1
    mov [v2_ve_value], al
    shl bx, 1
    shl bx, 1
    mov ax, [v2_ve_A_physical+bx]
    mov dx, [v2_ve_A_physical+bx+2]
    call v2_ve_store
    jc .gate_failed
.gate_A_stored:
    dec word [v2_ve_index]
    jns .gate_A_store

    mov byte [v2_event_pass], 0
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
    jnz .gate_publish_ESP
    mov dx, [v2_ve_sp+2]
.gate_publish_ESP:
    mov [v2_regs+16], ax
    mov [v2_regs+18], dx
    mov si, v2_ve_code
    call v2_ve_load_cache
    mov ax, [v2_ve_selectors]
    and ax, 0fffch
    mov [v2_pm_selector], ax
    mov word [v2_pm_destination], 2
    call v2_protected_commit
    mov al, [v2_ve_old_shadow]
    mov [v2_interrupt_shadow], al ; this stack switch is not MOV SS
    mov byte [v2_cpl], 0
    call v2_mapping_changed
    mov ax, [v2_ve_gate]
    xor dx, dx
    jmp v2_retire_publish

.gate_save_descriptor:
    call v2_ve_save_cache
    mov al, [v2_pm_descriptor+5]
    mov [v2_ve_A_old+bx], al
    shl bx, 1
    shl bx, 1
    mov ax, [v2_pm_descriptor_address]
    mov dx, [v2_pm_descriptor_address+2]
    mov [v2_ve_A_linear+bx], ax
    mov [v2_ve_A_linear+bx+2], dx
    ret
.gate_load_descriptor:
    mov si, v2_ve_code
    mov bx, [v2_ve_index]
    or bx, bx
    jz .gate_load_cache
    mov si, v2_ve_stack
.gate_load_cache:
    call v2_ve_load_cache
    mov al, [v2_ve_A_old+bx]
    mov [v2_pm_descriptor+5], al
    shl bx, 1
    shl bx, 1
    mov ax, [v2_ve_A_linear+bx]
    mov dx, [v2_ve_A_linear+bx+2]
    mov [v2_pm_descriptor_address], ax
    mov [v2_pm_descriptor_address+2], dx
    ret
.gate_store_frame_byte:
    mov al, [v2_ve_frame+bx]
    mov [v2_ve_value], al
    call v2_ve_frame_address
    jmp v2_ve_store
.gate_code_GP:
    mov al, 13
    jmp .gate_selector_fault
.gate_code_NP:
    mov al, 11
    jmp .gate_selector_fault
.gate_stack_TS:
    mov al, 10
    jmp .gate_selector_fault
.gate_stack_selector_SS:
    mov al, 12
.gate_selector_fault:
    mov dx, [v2_pm_selector]
    and dx, 0fffch
    jmp .gate_fault
.gate_stack_SS:
    mov al, 12
    jmp .gate_zero_fault
.gate_target_GP:
    mov al, 13
.gate_zero_fault:
    xor dx, dx
.gate_fault:
    call v2_pm_fault
    jmp .gate_failed
.gate_outside:
    mov al, 3
    call v2_pm_outside
.gate_failed:
    mov byte [v2_event_pass], 0
    mov byte [v2_page_system], 0
    jmp v2_step_return

%ifndef V2_CHECKED_COPY
section .bss
v2_far_gate_request resb 1
v2_call_gate_args resw 1
v2_call_gate_source resd 1
section .text
%endif
