; Real IRET16/32. Architectural return latches only, not a span/value staging
; layer: all logical old-SS slots pass before the first read; all sources and
; target/FLAGS checks pass before context publication. No memory writes.
; Qualified original INT/IRET/RF contract is in the DEV28 source chain.
section .text
v2_far_return:
    mov word [v2_stack_adjust], 0
    cmp byte [v2_opcode], 0cah
    jne .read
    V2_FETCH8 v2_step_return
    mov [v2_stack_adjust], al
    V2_FETCH8 v2_step_return
    mov [v2_stack_adjust+1], al
.read:
    V2_STACK_MODE v2_mode_frontier
    call v2_stack_width
    cmp byte [v2_stack_address32], 0
    je .frame_valid
    shl byte [v2_operand_width], 1
    V2_STACK_OFFSET 0
    call v2_return_logical
    jc v2_step_return
    call v2_stack_width
.frame_valid:
    test word [v2_eflags+2], 2
    jz .vm_span_valid
    xor cx, cx
    mov cl, [v2_operand_width]
    shl cx, 1
    dec cx
    add cx, [v2_regs+16]
    jc v2_mode_frontier           ; no invented wrapped compound VM return
.vm_span_valid:
    V2_STACK_OFFSET 0
    call v2_return_logical
    jc v2_step_return
    V2_STACK_OFFSET 1
    call v2_return_logical
    jc v2_step_return
    V2_STACK_OFFSET 0
    call v2_return_read
    jc v2_step_return
    mov [v2_far_offset], ax
    mov [v2_far_offset+2], dx
    V2_STACK_OFFSET 1
    call v2_return_read
    jc v2_step_return
    mov [v2_far_selector], ax   ; full padded slot read, low selector published
    test word [v2_eflags+2], 2
    jnz .vm_target
    test word [v2_cr0], 1
    jnz v2_protected_far_return
.vm_target:
    mov ax, [v2_far_offset]
    mov dx, [v2_far_offset+2]
    call V2_CHECK_CS
    jc v2_step_return
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    mov ax, [v2_far_selector]
    mov bx, 2
    call v2_publish_real_segment
    xor ax, ax
    mov al, [v2_operand_width]
    shl ax, 1
    add ax, [v2_stack_adjust]
    add [v2_regs+16], ax         ; wrapped lowSP, no carry into upperESP
    jmp v2_retire_target

v2_iret:
    test word [v2_eflags+2], 2
    jnz .vm
    test word [v2_cr0], 1
    jnz v2_v86_iret
    jmp .read
.vm:
    call v2_vm_require_iopl
    jc v2_step_return
    ; Check all three slots before a V86 stack read can wrap.
    mov ax, 0fffah
    cmp byte [v2_operand32], 0
    je .limit
    sub ax, 6
.limit:
    cmp [v2_regs+16], ax
    jbe .read
    mov al, 12
    xor dx, dx
    call v2_pm_fault
    jmp v2_step_return
.read:
    test byte [v2_segment_attributes+2], 40h
    jnz v2_mode_frontier
    call v2_stack_width
    mov ax, [v2_regs+16]
    call v2_return_logical
    jc v2_step_return
    mov ax, [v2_regs+16]
    xor cx, cx
    mov cl, [v2_operand_width]
    add ax, cx
    call v2_return_logical
    jc v2_step_return
    mov ax, [v2_regs+16]
    xor cx, cx
    mov cl, [v2_operand_width]
    add ax, cx
    add ax, cx
    call v2_return_logical
    jc v2_step_return

    mov ax, [v2_regs+16]
    call v2_return_read
    jc v2_step_return
    mov [v2_far_offset], ax
    mov [v2_far_offset+2], dx
    mov ax, [v2_regs+16]
    xor cx, cx
    mov cl, [v2_operand_width]
    add ax, cx
    call v2_return_read
    jc v2_step_return
    mov [v2_far_selector], ax       ; full padded slot checked/read, low selector
    mov ax, [v2_regs+16]
    xor cx, cx
    mov cl, [v2_operand_width]
    add ax, cx
    add ax, cx
    call v2_return_read
    jc v2_step_return
    and ax, 7fd5h
    or ax, 2
    test word [v2_eflags+2], 2
    jz .vm_flags_valid
    and ax, 0cfffh
    mov cx, [v2_eflags]
    and cx, 3000h
    or ax, cx
.vm_flags_valid:
    mov [v2_return_flags], ax
    cmp byte [v2_operand_width], 4
    je .wide_flags
    mov dx, [v2_eflags+2]          ; IRET16 preserves original RF high state
    jmp .flags_ready
.wide_flags:
    and dx, 1                    ; restore RF, normalize reserved high bits
    test word [v2_eflags+2], 2
    jz .flags_ready
    or dl, 2                     ; IRETD inside V86 cannot leave V86
.flags_ready:
    mov [v2_return_flags+2], dx
    mov ax, [v2_far_offset]
    mov dx, [v2_far_offset+2]
    call V2_CHECK_CS
    jc v2_step_return
    mov ax, [v2_far_selector]
    mov bx, 2
    call v2_publish_real_segment
    mov ax, [v2_far_offset]
    mov dx, [v2_far_offset+2]
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    mov ax, [v2_return_flags]
    mov dx, [v2_return_flags+2]
    mov [v2_eflags], ax
    mov [v2_eflags+2], dx
    V2_WORK_SET
    xor ax, ax
    mov al, [v2_operand_width]
    mov bx, ax
    shl ax, 1
    add ax, bx
    add [v2_regs+16], ax          ; SS16 movement preserves highESP
    jmp v2_retire_target

; AX=SS16 offset. Pure logical preflight, no allocation/read/write or context
; change. Each slot wraps at its start, never across the cached segment limit.
v2_return_logical:
    test byte [v2_segment_attributes+2], 40h
    jnz .pointer
    xor dx, dx
.pointer:
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    V2_CURRENT_STACK_DOWN .outside, .valid
    add ax, cx
    adc dx, 0
    jc .outside
    cmp dx, [v2_segment_limits+10]
    ja .outside
    jb .valid
    cmp ax, [v2_segment_limits+8]
    ja .outside
.valid:
    clc
    ret
.outside:
    test word [v2_cr0], 1
    jz .real
    mov al, 12
    xor dx, dx
    jmp v2_pm_fault
.real:
    cmp byte [v2_event_external], 2
    je .undeliverable             ; the fault frame itself cannot fit
    mov byte [v2_segment_limit_fault], 12
    stc
    ret
.undeliverable:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret
v2_return_read:
    mov [v2_immediate], ax
    test byte [v2_segment_attributes+2], 40h
    jnz .pointer
    xor dx, dx
.pointer:
    mov [v2_immediate+2], dx
    mov byte [v2_data_segment], 2
    mov byte [v2_operand_write], 0
    call v2_operand_ready
    jc .failed
    call v2_operand_read
    push ax
    push dx
    call v2_scalar_publish        ; checked return read can warm the SS memo
    pop dx
    pop ax
    clc
.failed:
    ret

%ifndef V2_CHECKED_COPY
section .bss
v2_return_flags resd 1
%endif ; shared native data
