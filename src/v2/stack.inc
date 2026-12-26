; SS.B chooses SP/ESP independently of operand size. Capture its OLD role,
; especially across POP SS. AX/DX values survive pointer publication.
%unmacro V2_STACK_MODE 1
%macro V2_STACK_MODE 1
    mov byte [v2_stack_address32], 0
    test byte [v2_segment_attributes+2], 40h
    jz %%ready
    test word [v2_cr0], 1
    jz %1
    test word [v2_eflags+2], 2
    jnz %1
    cmp byte [v2_cpl], 0
    je %%protected_ready
    cmp byte [v2_cpl], 3
    jne %1
%%protected_ready:
    mov byte [v2_stack_address32], 1
%%ready:
%endmacro
; Full old stack pointer plus an operand-slot index,wrapping starts only SS16.
%unmacro V2_STACK_OFFSET 1
%macro V2_STACK_OFFSET 1
    mov ax, [v2_regs+16]
    xor dx, dx
    test byte [v2_segment_attributes+2], 40h
    jz %%pointer
    mov dx, [v2_regs+18]
%%pointer:
%rep %1
    xor cx, cx
    mov cl, [v2_operand_width]
    add ax, cx
    adc dx, 0
%endrep
    test byte [v2_segment_attributes+2], 40h
    jnz %%done
    xor dx, dx
%%done:
%endmacro
%unmacro V2_STACK_PUBLISH 0
%macro V2_STACK_PUBLISH 0
    mov cx, [v2_stack_new_sp]
    mov [v2_regs+16], cx
    cmp byte [v2_stack_address32], 0
    je %%done
    mov cx, [v2_stack_new_sp+2]
    mov [v2_regs+18], cx
%%done:
%endmacro
section .text
v2_stack_segment_legacy:
    xor bx, bx
    mov bl, al
    sub bl, 6
    and bl, 18h
    shr bx, 1
    shr bx, 1
    jmp v2_stack_segment
v2_stack_segment_extended:
    mov bx, 8
    test al, 8
    jz v2_stack_segment
    mov bx, 10
v2_stack_segment:
    mov [v2_stack_destination], bx
    call v2_stack_width
    test al, 1
    jnz .pop
    mov ax, [v2_segments+bx]
    mov [v2_operand_value], ax
    mov word [v2_operand_value+2], 0 ; selected v1 zero-extension policy
    mov byte [v2_stack_call], 0
    jmp v2_stack_push
.pop:
    call v2_stack_read               ; complete slot from OLD SS before change
    jc v2_step_return
    mov bx, [v2_stack_destination]
    call v2_publish_real_segment
    jc v2_step_return
    V2_STACK_PUBLISH
    jmp v2_retire
v2_stack_width:
    mov byte [v2_operand_width], 2
    cmp byte [v2_operand32], 0
    je .done
    mov byte [v2_operand_width], 4
.done:
    ret
v2_stack_register:
    call v2_stack_width
    mov al, [v2_opcode]
    call v2_register_offset
    mov [v2_stack_destination], bx
    cmp byte [v2_opcode], 58h
    jae v2_stack_pop
    call v2_read_register            ; PUSHSP snapshots the old386 SP/ESP
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    mov byte [v2_stack_call], 0
    jmp v2_stack_push
v2_stack_immediate:
    call v2_stack_width
    V2_FETCH8 v2_step_return
    cmp byte [v2_opcode], 6ah
    jne .wide
    cbw
    cwd
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    jmp .push
.wide:
    mov [v2_operand_value], al
    V2_FETCH8 v2_step_return
    mov [v2_operand_value+1], al
    cmp byte [v2_operand_width], 4
    jne .push
    V2_FETCH8 v2_step_return
    mov [v2_operand_value+2], al
    V2_FETCH8 v2_step_return
    mov [v2_operand_value+3], al
.push:
    mov byte [v2_stack_call], 0
    jmp v2_stack_push
v2_flags_stack:
    call v2_vm_require_iopl
    jc v2_step_return
    call v2_stack_width
    cmp byte [v2_opcode], 9dh
    je .pop
    mov ax, [v2_eflags]
    and ax, 7fd5h
    or ax, 2
    xor dx, dx                   ; PUSHFD clears RF and VM in the image
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    mov byte [v2_stack_call], 0
    jmp v2_stack_push
.pop:
    call v2_stack_read              ; includes the complete checked high word
    jc v2_step_return
    and ax, 7fd5h
    or ax, 2
    test word [v2_eflags+2], 2
    jnz .VM_flags
    test word [v2_cr0], 1
    jz .flags_valid
    cmp byte [v2_cpl], 0
    je .flags_valid
    ; POPF outside PL0 preserves IOPL; IF changes only when CPL<=old IOPL.
    and ax, 0cfffh
    mov dx, [v2_eflags]
    and dx, 3000h
    or ax, dx
%rep 12
    shr dx, 1
%endrep
    cmp dl, [v2_cpl]
    jae .flags_valid
    and ax, 0fdffh
    mov dx, [v2_eflags]
    and dx, 0200h
    or ax, dx
    jmp .flags_valid
.VM_flags:
    and ax, 0cfffh
    mov dx, [v2_eflags]
    and dx, 3000h
    or ax, dx
.flags_valid:
    V2_STACK_PUBLISH
    mov [v2_eflags], ax             ; instruction-specific RF/VM unaffected
    V2_COLD_WORK_SET               ; POPF is checked;retirement gates reentry
    jmp v2_retire
v2_near_call:
    mov [v2_stack_target], ax
    mov [v2_stack_target+2], dx
    call v2_decode_next_ip
    call v2_stack_width
    mov ax, [v2_decode_ip]
    mov dx, [v2_decode_ip+2]
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    mov byte [v2_stack_call], 1
v2_stack_push:
    V2_STACK_MODE v2_mode_frontier
    mov ax, [v2_regs+16]
    xor dx, dx
    cmp byte [v2_stack_address32], 0
    je .pointer
    mov dx, [v2_regs+18]
.pointer:
    xor cx, cx
    mov cl, [v2_operand_width]
    sub ax, cx                      ; SS16 wraps SP before checking the slot
    sbb dx, 0
    cmp byte [v2_stack_address32], 0
    jne .new_pointer
    xor dx, dx
.new_pointer:
    mov [v2_stack_new_sp], ax
    mov [v2_stack_new_sp+2], dx
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    mov byte [v2_data_segment], 2
    mov byte [v2_operand_write], 2
    call v2_scalar_prepare
    jc v2_step_return
    mov ax, [v2_operand_value]
    mov dx, [v2_operand_value+2]
    call v2_scalar_write
    V2_STACK_PUBLISH
    cmp byte [v2_stack_call], 0
    je v2_retire
    mov ax, [v2_stack_target]
    mov dx, [v2_stack_target+2]
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    jmp v2_retire_target

v2_stack_pop:
    call v2_stack_read
    jc v2_step_return
    V2_STACK_PUBLISH                ; POPSP/ESP destination overwrites increment
    mov bx, [v2_stack_destination]
    call v2_write_register
    jmp v2_retire
v2_stack_pop_rm:
    V2_STACK_MODE v2_mode_frontier
    call v2_stack_width
    V2_FETCH8 v2_step_return
    test al, 38h
    jnz v2_mode_frontier           ; only8F /0, before EA accesses
    mov [v2_modrm], al
    call v2_modrm_after_byte
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    jne .memory
    mov bx, [v2_modrm_rm_pointer]
    mov [v2_stack_destination], bx
    jmp v2_stack_pop
.memory:
    cmp byte [v2_address32], 0
    je .destination
    cmp byte [v2_ea32_base], 4      ; only an actual ESP base, not SIB index4
    jne .destination
    cmp byte [v2_stack_address32], 0
    je .SS16_destination
    xor ax, ax
    mov al, [v2_operand_width]
    add [v2_immediate], ax
    adc word [v2_immediate+2], 0
    jmp .destination
.SS16_destination:
    mov ax, [v2_regs+16]
    mov cx, ax
    xor dx, dx
    mov dl, [v2_operand_width]
    add cx, dx                    ; wrapped lowSP, unchanged upperESP
    sub [v2_immediate], ax
    sbb word [v2_immediate+2], 0
    add [v2_immediate], cx
    adc word [v2_immediate+2], 0
.destination:
    mov ax, [v2_immediate]
    mov dx, [v2_immediate+2]
    mov [v2_stack_target], ax
    mov [v2_stack_target+2], dx
    mov al, [v2_data_segment]
    mov [v2_stack_call], al
    mov byte [v2_operand_write], 2
    call v2_operand_ready          ; complete destination before oldSS source
    jc v2_step_return
    call v2_stack_read
    jc v2_step_return
    mov [v2_group_left], ax        ; complete original value, alias-safe
    mov [v2_group_left+2], dx
    mov ax, [v2_stack_target]
    mov dx, [v2_stack_target+2]
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    mov al, [v2_stack_call]
    mov [v2_data_segment], al
    mov byte [v2_operand_write], 2
    call v2_operand_ready          ; final pointer after last allocator
    jc v2_step_return
    mov ax, [v2_group_left]
    mov dx, [v2_group_left+2]
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    call v2_operand_store
    V2_STACK_PUBLISH
    jmp v2_retire
v2_stack_read:
    V2_STACK_MODE .frontier
    mov ax, [v2_regs+16]
    xor dx, dx
    cmp byte [v2_stack_address32], 0
    je .pointer
    mov dx, [v2_regs+18]
.pointer:
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    xor cx, cx
    mov cl, [v2_operand_width]
    add ax, cx
    adc dx, 0
    cmp byte [v2_stack_address32], 0
    jne .new_pointer
    xor dx, dx
.new_pointer:
    mov [v2_stack_new_sp], ax
    mov [v2_stack_new_sp+2], dx
    mov byte [v2_data_segment], 2
    mov byte [v2_operand_write], 0
    call v2_scalar_prepare
    jc .failed
    call v2_scalar_read
    clc
    ret
.frontier:
    mov word [v2_stop], V2_FRONTIER
.failed:
    stc
    ret
v2_near_return:
    call v2_stack_width
    mov word [v2_stack_adjust], 0
    cmp byte [v2_opcode], 0c2h
    jne .read
    V2_FETCH8 v2_step_return
    mov [v2_stack_adjust], al
    V2_FETCH8 v2_step_return
    mov [v2_stack_adjust+1], al
.read:
    call v2_stack_read
    jc v2_step_return
    cmp byte [v2_operand_width], 4
    je .target
    xor dx, dx
.target:
    call V2_CHECK_CS
    jc v2_step_return
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    mov ax, [v2_stack_new_sp]
    mov dx, [v2_stack_new_sp+2]
    add ax, [v2_stack_adjust]
    adc dx, 0
    mov [v2_stack_new_sp], ax
    mov [v2_stack_new_sp+2], dx
    V2_STACK_PUBLISH
    jmp v2_retire_target

%ifndef V2_CHECKED_COPY
section .bss
v2_stack_destination resw 1
v2_stack_new_sp resd 1
v2_stack_address32 resb 1
v2_stack_target resd 1
v2_stack_adjust resw 1
v2_stack_call resb 1
%endif ; shared native data
