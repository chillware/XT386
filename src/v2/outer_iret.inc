; CPL0 -> CPL3 return. RETF word frames use each stack's address size.
; The checked IRETD path also admits both stack widths.
section .text
v2_outer_retf16:
    mov ax, [v2_far_offset]
    mov [v2_vm_frame], ax
    mov word [v2_vm_frame+2], 0
    mov ax, [v2_far_selector]
    mov [v2_vm_frame+4], ax
    mov ax, [v2_regs+16]
    mov [v2_vm_stack], ax
    xor dx, dx
    test byte [v2_segment_attributes+2], 40h
    jz .stack_pointer
    mov dx, [v2_regs+18]
.stack_pointer:
    mov [v2_vm_stack+2], dx
    mov cx, 8
    add cx, [v2_stack_adjust]
    jc .bad_span
    jmp v2_outer_return_span
.bad_span:
    mov al, 12
    xor dx, dx
    call v2_pm_fault
    jmp v2_step_return
v2_outer_iret:
    test word [v2_vm_frame+10], 0fffeh
    jnz v2_event_frontier          ; RF only; VM path was already separated
    mov cx, 20
    cmp byte [v2_operand32], 1
    je v2_outer_return_span
    mov cx, 10
v2_outer_return_span:
    call v2_vm_span
    jc v2_step_return
    mov ax, [v2_vm_frame+4]
    mov bx, 2
    call v2_protected_validate_outer
    jc v2_step_return
    test byte [v2_pm_new_access], 4
    jnz v2_event_frontier          ; contradictory conforming-outer source closed
    mov di, v2_ve_code
    call v2_ve_save_cache
    mov ax, [v2_pm_descriptor_address]
    mov dx, [v2_pm_descriptor_address+2]
    mov [v2_ve_A_linear], ax
    mov [v2_ve_A_linear+2], dx
    mov al, [v2_pm_descriptor+5]
    mov [v2_ve_A_old], al
    cmp byte [v2_operand32], 0
    je .word_stack
    mov word [v2_vm_index], 12
    call v2_vm_slot
    jc v2_step_return
    call v2_vm_slot
    jc v2_step_return
    jmp .stack_selector
.word_stack:
    mov byte [v2_operand_width], 2
    mov ax, [v2_vm_stack]
    mov dx, [v2_vm_stack+2]
    add ax, 4
    adc dx, 0
    cmp byte [v2_opcode], 0cbh
    je .word_sp
    cmp byte [v2_opcode], 0cah
    jne .IRET_word_sp
    add ax, [v2_stack_adjust]     ; skip copied arguments on the inner stack
    adc dx, 0
    jmp .word_sp
.IRET_word_sp:
    add ax, 2                    ; IRET has a FLAGS slot between CS and SP
    adc dx, 0
.word_sp:
    mov [v2_vm_stack], ax
    mov [v2_vm_stack+2], dx
    call v2_return_read
    jc v2_step_return
    mov [v2_vm_frame+12], ax
    mov word [v2_vm_frame+14], 0
    mov ax, [v2_vm_stack]
    mov dx, [v2_vm_stack+2]
    add ax, 2
    adc dx, 0
    call v2_return_read
    jc v2_step_return
    mov [v2_vm_frame+16], ax
.stack_selector:
    mov ax, [v2_vm_frame+16]
    mov bx, 4
    mov byte [v2_pm_outer_return], 3
    call v2_protected_validate_entry
    jc v2_step_return
    cmp byte [v2_operand32], 1
    je .stack_cache
    test byte [v2_pm_new_attributes], 40h
    jnz .stack_cache              ; SS32 loads the zero-extended popped word
    ; Loading SP on SS16 preserves the high half left by the inner pops.
    mov dx, [v2_regs+18]
    test byte [v2_segment_attributes+2], 40h
    jz .save_inner_high
    mov ax, [v2_vm_stack]        ; address of the saved SP, followed by SS
    add ax, 4
    mov dx, [v2_vm_stack+2]
    adc dx, 0
.save_inner_high:
    mov [v2_vm_frame+14], dx
.stack_cache:
    mov di, v2_ve_stack
    call v2_ve_save_cache
    mov ax, [v2_pm_descriptor_address]
    mov dx, [v2_pm_descriptor_address+2]
    mov [v2_ve_A_linear+4], ax
    mov [v2_ve_A_linear+6], dx
    mov al, [v2_pm_descriptor+5]
    mov [v2_ve_A_old+1], al
    ; Source order is newSS validation BEFORE target IP limit check.
    mov ax, [v2_vm_frame+2]
    cmp ax, [v2_ve_code+2]
    ja .GP
    jb .accessed
    mov ax, [v2_vm_frame]
    cmp ax, [v2_ve_code]
    ja .GP
.accessed:
    mov word [v2_ve_index], 0
.accessed_next:
    mov bx, [v2_ve_index]
    mov si, v2_ve_code
    or bx, bx
    jz .accessed_cache
    mov si, v2_ve_stack
.accessed_cache:
    call v2_ve_load_cache
    mov bx, [v2_ve_index]
    mov al, [v2_ve_A_old+bx]
    mov [v2_pm_descriptor+5], al
    shl bx, 1
    shl bx, 1
    mov ax, [v2_ve_A_linear+bx]
    mov dx, [v2_ve_A_linear+bx+2]
    mov [v2_pm_descriptor_address], ax
    mov [v2_pm_descriptor_address+2], dx
    call v2_protected_accessed
    jc v2_step_return
    inc word [v2_ve_index]
    cmp word [v2_ve_index], 2
    jb .accessed_next
    ; No allocation/provider/check may fail beyond this publication point.
    mov al, [v2_interrupt_shadow]
    mov [v2_ve_old_shadow], al
    mov si, v2_ve_code
    call v2_ve_load_cache
    mov ax, [v2_vm_frame+4]
    mov [v2_pm_selector], ax
    mov word [v2_pm_destination], 2
    call v2_protected_commit
    mov si, v2_ve_stack
    call v2_ve_load_cache
    mov ax, [v2_vm_frame+16]
    mov [v2_pm_selector], ax
    mov word [v2_pm_destination], 4
    call v2_protected_commit
    mov al, [v2_ve_old_shadow]
    mov [v2_interrupt_shadow], al  ; a return stack switch is not MOV SS
    mov ax, [v2_vm_frame+12]
    mov dx, [v2_vm_frame+14]
    cmp byte [v2_opcode], 0cah
    jne .return_stack
    test byte [v2_ve_stack+9], 40h
    jnz .return_stack32
    add ax, [v2_stack_adjust]     ; discard the caller's arguments as well
    jmp .return_stack
.return_stack32:
    add ax, [v2_stack_adjust]
    adc dx, 0
.return_stack:
    mov [v2_regs+16], ax
    mov [v2_regs+18], dx
    cmp byte [v2_opcode], 0cbh
    je .publish_cpl              ; RETF has no FLAGS image
    cmp byte [v2_opcode], 0cah
    je .publish_cpl
    mov ax, [v2_vm_frame+8]
    and ax, 7fd5h
    or ax, 2
    mov [v2_eflags], ax
    mov ax, [v2_vm_frame+10]
    mov [v2_eflags+2], ax
.publish_cpl:
    mov byte [v2_cpl], 3
    ; Pure cached data validity; no descriptor reread after publication.
    xor bx, bx
.data_next:
    cmp bx, 1
    je .data_skip
    cmp bx, 2
    je .data_skip
    call .data_valid
.data_skip:
    inc bx
    cmp bx, 6
    jb .data_next
    call v2_mapping_changed       ; expire pointers/memos,retain stale TLB tags
    mov ax, [v2_vm_frame]
    mov dx, [v2_vm_frame+2]
    jmp v2_retire_publish         ; one retirement;next boundary owns IRQ/frontier
.GP:
    mov al, 13
    xor dx, dx
    call v2_pm_fault
    jmp v2_step_return
.data_valid:
    mov si, bx
    shl si, 1
    mov ax, [v2_segments+si]
    and ax, 0fffch
    jz .data_clear
    test byte [v2_segment_attributes+bx], 1
    jz .data_clear
    and ax, 0fff8h
    add ax, 7
    test byte [v2_segments+si], 4
    jnz .data_LDT
    cmp ax, [v2_gdtr]
    ja .data_clear
    jmp .data_rights
.data_LDT:
    cmp byte [v2_system_LDTR+12], 0
    je .data_clear
    cmp word [v2_system_LDTR+8], 0
    jne .data_rights
    cmp ax, [v2_system_LDTR+6]
    ja .data_clear
.data_rights:
    mov al, [v2_segment_access+bx]
    test al, 10h
    jz .data_clear
    test al, 8
    jz .data_DPL
    test al, 2
    jz .data_clear
    test al, 4
    jnz .data_done               ; readable conforming data-cache use
.data_DPL:
    and al, 60h
    cmp al, 60h                  ; newCPL3=max(CPL,RPL) for all selector RPLs
    je .data_done
.data_clear:
    mov word [v2_segments+si], 0
    shl si, 1
    mov word [v2_segment_bases+si], 0
    mov word [v2_segment_bases+si+2], 0
    mov word [v2_segment_limits+si], 0
    mov word [v2_segment_limits+si+2], 0
    mov byte [v2_segment_access+bx], 0
    mov byte [v2_segment_attributes+bx], 0
.data_done:
    ret
