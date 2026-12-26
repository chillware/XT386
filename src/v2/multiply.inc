; Integer products and group3 scalar operations. Native8086 only.
; Existing group_left/right are architectural input latches: no nested guest
; execution occurs between their final capture and publication. Product is
; a64bit architectural result, not a guest RAM/span commit journal.
section .text
v2_group3:
    mov byte [v2_operand_width], 1
    test byte [v2_opcode], 1
    jz .width
    call v2_data_width
.width:
    mov al, [v2_operand_width]
    mov [v2_alu_width], al
    V2_FETCH8 v2_step_return
    mov [v2_modrm], al
    and al, 38h
    cmp al, 8
    je v2_mode_frontier           ; /1 is not an undocumented TEST alias
    mov [v2_product_kind], al
    mov byte [v2_operand_write], 0
    cmp al, 10h
    jb .decode
    cmp al, 18h
    ja .decode
    mov byte [v2_operand_write], 4
.decode:
    mov al, [v2_modrm]
    call v2_modrm_after_byte
    jc v2_step_return
    call v2_product_read_rm
    jc v2_step_return
    mov [v2_group_left], ax
    mov [v2_group_left+2], dx
    mov al, [v2_product_kind]
    or al, al
    jz .test
    cmp al, 10h
    je .not
    cmp al, 18h
    je .negate
    cmp al, 30h
    jae .divide
    and al, 8
    shr al, 1
    shr al, 1
    shr al, 1
    mov [v2_product_kind], al  ;0 unsigned,1 signed
    mov byte [v2_product_form], 0
    mov ax, [v2_group_left]
    mov dx, [v2_group_left+2]
    mov [v2_group_right], ax
    mov [v2_group_right+2], dx
    xor bx, bx
    call v2_read_register
    mov [v2_group_left], ax
    mov [v2_group_left+2], dx
    jmp v2_multiply
.divide:
    and al, 8
    shr al, 1
    shr al, 1
    shr al, 1
    mov [v2_product_kind], al
    mov ax, [v2_group_left]
    mov dx, [v2_group_left+2]
    mov [v2_group_right], ax
    mov [v2_group_right+2], dx
    jmp v2_divide
.test:
%ifndef V2_CHECKED_COPY
    cmp byte [v2_modrm_memory], 0
    je .test_code_ready
    V2_RESUME_FETCH v2_step_return
.test_code_ready:
%endif
    V2_FETCH8 v2_step_return
    mov [v2_immediate], al
    cmp byte [v2_operand_width], 1
    je .test_ready
    V2_FETCH8 v2_step_return
    mov [v2_immediate+1], al
    cmp byte [v2_operand_width], 4
    jne .test_ready
    V2_FETCH8 v2_step_return
    mov [v2_immediate+2], al
    V2_FETCH8 v2_step_return
    mov [v2_immediate+3], al
.test_ready:
    mov byte [v2_alu_operation], 20h
    mov byte [v2_alu_no_write], 1
    mov ax, [v2_group_left]
    mov dx, [v2_group_left+2]
    call v2_alu_and
    jmp v2_alu_publish
.not:
    mov ax, [v2_group_left]
    mov dx, [v2_group_left+2]
    not ax
    not dx
    cmp byte [v2_modrm_memory], 0
    je .not_register
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    call v2_operand_store
    jmp v2_retire
.not_register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_write_register
    jmp v2_retire
.negate:
    mov ax, [v2_group_left]
    mov dx, [v2_group_left+2]
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    mov byte [v2_alu_operation], 28h
    mov byte [v2_alu_no_write], 0
    mov al, [v2_modrm_memory]
    mov [v2_alu_memory_destination], al
    mov bx, [v2_modrm_rm_pointer]
    mov [v2_alu_destination], bx
    xor ax, ax
    xor dx, dx
    call v2_alu_sub
    jmp v2_alu_publish

; AL=69/6B or actual escapedAF. Complete old source precedes immediate;
; capture old destination for two-operand form. No source pointer is used
; after further fetch/allocation, only its architectural integer value.
v2_imul_explicit:
    mov [v2_product_encoding], al
    mov byte [v2_product_kind], 1
    mov byte [v2_product_form], 1
    call v2_data_width
    call v2_modrm_decode
    jc v2_step_return
    mov bx, [v2_modrm_reg_pointer]
    mov [v2_alu_destination], bx
    mov byte [v2_operand_write], 0
    call v2_product_read_rm
    jc v2_step_return
    cmp byte [v2_product_encoding], 0afh
    jne .immediate
    mov [v2_group_right], ax
    mov [v2_group_right+2], dx
    mov bx, [v2_alu_destination]
    call v2_read_register
    mov [v2_group_left], ax
    mov [v2_group_left+2], dx
    jmp v2_multiply
.immediate:
    mov [v2_group_left], ax
    mov [v2_group_left+2], dx
%ifndef V2_CHECKED_COPY
    cmp byte [v2_modrm_memory], 0
    je .immediate_code_ready
    V2_RESUME_FETCH v2_step_return
.immediate_code_ready:
%endif
    V2_FETCH8 v2_step_return
    cmp byte [v2_product_encoding], 6bh
    jne .full
    cbw
    cwd
    mov [v2_group_right], ax
    mov [v2_group_right+2], dx
    jmp v2_multiply
.full:
    mov [v2_group_right], al
    V2_FETCH8 v2_step_return
    mov [v2_group_right+1], al
    cmp byte [v2_operand_width], 4
    jne v2_multiply
    V2_FETCH8 v2_step_return
    mov [v2_group_right+2], al
    V2_FETCH8 v2_step_return
    mov [v2_group_right+3], al

v2_multiply:
%include "src/v2/multiply_value.inc"
.publish:
    and word [v2_eflags], 0f7feh
    or [v2_eflags], bx
    mov ax, [v2_product]
    mov dx, [v2_product+2]
    cmp byte [v2_product_form], 0
    je .implicit
    mov bx, [v2_alu_destination]
    call v2_write_register
    jmp v2_retire
.implicit:
    mov [v2_regs], ax          ; byte product replacesAX, preserves highEAX
    cmp byte [v2_operand_width], 1
    je v2_retire
    cmp byte [v2_operand_width], 4
    je .implicit32
    mov [v2_regs+8], dx
    jmp v2_retire
.implicit32:
    mov [v2_regs+2], dx
    mov ax, [v2_product+4]
    mov dx, [v2_product+6]
    mov [v2_regs+8], ax
    mov [v2_regs+10], dx
    jmp v2_retire

v2_product_read_rm:
    cmp byte [v2_modrm_memory], 0
    je .register
    call v2_operand_ready
    jc .done
    call v2_operand_read
    clc
.done:
    ret
.register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
    clc
    ret

v2_accumulator_extend:
    mov ax, [v2_regs]
    cmp byte [v2_opcode], 99h
    je .high
    cmp byte [v2_operand32], 0
    jne .cwde
    cbw
    mov [v2_regs], ax
    jmp v2_retire
.cwde:
    cwd
    mov [v2_regs+2], dx
    jmp v2_retire
.high:
    cmp byte [v2_operand32], 0
    jne .cdq
    cwd
    mov [v2_regs+8], dx
    jmp v2_retire
.cdq:
    mov ax, [v2_regs+2]
    cwd
    mov [v2_regs+8], dx
    mov [v2_regs+10], dx
    jmp v2_retire

%ifndef V2_CHECKED_COPY
section .bss
v2_product_kind resb 1
v2_product_form resb 1
v2_product_encoding resb 1
v2_product resq 1
%endif ; shared native data
