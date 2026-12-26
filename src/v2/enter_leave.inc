; Original386 ENTER/LEAVE. Architectural pointer/value latches,not RAM staging.
; All logical intervals precede memory; ordered sources observe earlier writes.
section .text
v2_enter_leave:
    V2_STACK_MODE v2_mode_frontier
    call v2_stack_width
    cmp byte [v2_opcode], 0c9h
    je .leave
    V2_FETCH8 v2_step_return
    mov [v2_enter_allocate], al
    V2_FETCH8 v2_step_return
    mov [v2_enter_allocate+1], al
    V2_FETCH8 v2_step_return
    and al, 31
    mov [v2_enter_level], al
    mov ax, [v2_regs+16]
    xor dx, dx
    cmp byte [v2_stack_address32], 0
    je .old_sp
    mov dx, [v2_regs+18]
.old_sp:
    mov [v2_enter_sp], ax
    mov [v2_enter_sp+2], dx
    mov [v2_enter_probe], ax
    mov [v2_enter_probe+2], dx
    mov al, [v2_enter_level]
    or al, al
    jz .count
    inc al
.count:
    or al, al
    jnz .count_ready
    inc al
.count_ready:
    mov [v2_enter_count], al
.logical_push:
    mov ax, [v2_enter_probe]
    mov dx, [v2_enter_probe+2]
    xor cx, cx
    mov cl, [v2_operand_width]
    sub ax, cx
    sbb dx, 0
    cmp byte [v2_stack_address32], 0
    jne .probe
    xor dx, dx
.probe:
    mov [v2_enter_probe], ax
    mov [v2_enter_probe+2], dx
    call v2_return_logical
    jc v2_step_return
    dec byte [v2_enter_count]
    jnz .logical_push
    mov ax, [v2_enter_probe]
    mov dx, [v2_enter_probe+2]
    sub ax, [v2_enter_allocate]
    sbb dx, 0
    cmp byte [v2_stack_address32], 0
    jne .allocation
    xor dx, dx
.allocation:
    mov [v2_stack_new_sp], ax
    mov [v2_stack_new_sp+2], dx
    ; The allocation changes the pointer without reading the local storage.
    xor cx, cx
    V2_CURRENT_STACK_DOWN .SS, .chain_start
    cmp dx, [v2_segment_limits+10]
    ja .SS
    jb .chain_start
    cmp ax, [v2_segment_limits+8]
    ja .SS
.chain_start:
    mov ax, [v2_regs+20]
    mov dx, [v2_regs+22]
    cmp byte [v2_operand_width], 4
    je .chain_pointer
    xor dx, dx
.chain_pointer:
    mov [v2_enter_bp], ax
    mov [v2_enter_bp+2], dx
    mov [v2_enter_probe], ax
    mov [v2_enter_probe+2], dx
    mov al, [v2_enter_level]
    or al, al
    jz .execute
    dec al
    mov [v2_enter_count], al
    jz .execute
.logical_source:
    mov ax, [v2_enter_probe]
    mov dx, [v2_enter_probe+2]
    xor cx, cx
    mov cl, [v2_operand_width]
    sub ax, cx
    sbb dx, 0
    cmp byte [v2_operand_width], 4
    je .source_probe
    xor dx, dx
.source_probe:
    mov [v2_enter_probe], ax
    mov [v2_enter_probe+2], dx
    ; The FRAME-CHAIN address uses operand size,not SS.B. In particular an
    ; ENTER32 source above64KiB must not be truncated by SS16 slot helpers.
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    V2_CURRENT_STACK_DOWN .SS, .source_valid
    add ax, cx
    adc dx, 0
    jc .SS
    cmp dx, [v2_segment_limits+10]
    ja .SS
    jb .source_valid
    cmp ax, [v2_segment_limits+8]
    ja .SS
.source_valid:
    dec byte [v2_enter_count]
    jnz .logical_source
.execute:
    mov ax, [v2_regs+20]
    mov dx, [v2_regs+22]
    call .push
    jc v2_step_return
    mov ax, [v2_enter_sp]
    mov dx, [v2_enter_sp+2]
    mov [v2_enter_frame], ax
    mov [v2_enter_frame+2], dx
    mov al, [v2_enter_level]
    or al, al
    jz .publish
    dec al
    mov [v2_enter_count], al
    jz .frame
.chain:
    mov ax, [v2_enter_bp]
    mov dx, [v2_enter_bp+2]
    xor cx, cx
    mov cl, [v2_operand_width]
    sub ax, cx
    sbb dx, 0
    cmp byte [v2_operand_width], 4
    je .source
    xor dx, dx
.source:
    mov [v2_enter_bp], ax
    mov [v2_enter_bp+2], dx
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    mov byte [v2_data_segment], 2
    mov byte [v2_operand_write], 0
    call v2_scalar_prepare
    jc v2_step_return
    call v2_scalar_read
    call .push
    jc v2_step_return
    dec byte [v2_enter_count]
    jnz .chain
.frame:
    mov ax, [v2_enter_frame]
    mov dx, [v2_enter_frame+2]
    call .push
    jc v2_step_return
.publish:
    V2_STACK_PUBLISH
    mov ax, [v2_enter_frame]
    mov dx, [v2_enter_frame+2]
    mov bx, 20
    call v2_write_register
    jmp v2_retire
.SS:
    test word [v2_cr0], 1
    jz v2_mode_frontier
    mov al, 12
    xor dx, dx
    call v2_pm_fault
    jmp v2_step_return
.push:
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    mov ax, [v2_enter_sp]
    mov dx, [v2_enter_sp+2]
    xor cx, cx
    mov cl, [v2_operand_width]
    sub ax, cx
    sbb dx, 0
    cmp byte [v2_stack_address32], 0
    jne .push_pointer
    xor dx, dx
.push_pointer:
    mov [v2_enter_sp], ax
    mov [v2_enter_sp+2], dx
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    mov byte [v2_data_segment], 2
    mov byte [v2_operand_write], 2
    call v2_scalar_prepare
    jc .push_failed
    mov ax, [v2_operand_value]
    mov dx, [v2_operand_value+2]
    call v2_scalar_write
    clc
.push_failed:
    ret
.leave:
    mov ax, [v2_regs+20]
    xor dx, dx
    cmp byte [v2_stack_address32], 0
    je .leave_pointer
    mov dx, [v2_regs+22]
.leave_pointer:
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    xor cx, cx
    mov cl, [v2_operand_width]
    add ax, cx
    adc dx, 0
    mov [v2_stack_new_sp], ax
    mov [v2_stack_new_sp+2], dx
    mov byte [v2_data_segment], 2
    mov byte [v2_operand_write], 0
    call v2_scalar_prepare
    jc v2_step_return
    call v2_scalar_read
    V2_STACK_PUBLISH
    mov bx, 20
    call v2_write_register
    jmp v2_retire

%ifndef V2_CHECKED_COPY
section .bss
v2_enter_allocate resw 1
v2_enter_level resb 1
v2_enter_count resb 1
v2_enter_sp resd 1
v2_enter_frame resd 1
v2_enter_bp resd 1
v2_enter_probe resd 1
%endif
