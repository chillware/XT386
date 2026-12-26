; Default 32-bit forms. The native direction flag stays clear for all loads.
v2_flat32_cld:
    and word [v2_eflags], 0fbffh
    jmp v2_tight_retire_2100
v2_flat32_std:
    or word [v2_eflags], 0400h
    jmp v2_tight_retire_2100
v2_flat32_clc:
    and byte [v2_eflags], 0feh
    jmp v2_tight_retire_2100
v2_flat32_stc:
    or byte [v2_eflags], 1
    jmp v2_tight_retire_2100
v2_flat32_cmc:
    xor byte [v2_eflags], 1
    jmp v2_tight_retire_2100

v2_flat32_cwde:
    mov ax, [v2_regs]
    shl ax, 1
    sbb ax, ax
    mov [v2_regs+2], ax
    jmp v2_tight_retire_2100

v2_flat32_cdq:
    mov ax, [v2_regs+2]
    shl ax, 1
    sbb ax, ax
    mov [v2_regs+8], ax
    mov [v2_regs+10], ax
    jmp v2_tight_retire_2100

v2_flat32_acc_xchg:
    and ax, 7
    shl ax, 1
    shl ax, 1
    mov bx, ax
    mov ax, [v2_regs]
    xchg ax, [v2_regs+bx]
    mov [v2_regs], ax
    mov ax, [v2_regs+2]
    xchg ax, [v2_regs+bx+2]
    mov [v2_regs+2], ax
    jmp v2_tight_retire_2100

v2_flat32_test_acc:
    cmp al, 0a8h
    jne .dword
    es lodsb
    test byte [v2_regs], al
    V2_TIGHT_FLAGS 1
    jmp v2_tight_retire_2100
.dword:
    es lodsw
    mov [v2_immediate], ax
    es lodsw
    mov [v2_immediate+2], ax
    mov bp, v2_regs
v2_flat32_test_register:
    mov byte [v2_alu_width], 4
    push dx
    mov ax, [bp]
    mov dx, [bp+2]
    mov bx, 8                   ; AND in the existing word-pair ALU table
    V2_FLAT32_ALU_CALL
    and word [v2_eflags], 0f72ah
    or [v2_eflags], bx
    pop dx
    jmp v2_tight_retire_2100

v2_flat32_leave:
    mov byte [v2_tight_memory_length], 1
    test byte [v2_segment_attributes+2], 40h
    jz v2_flat32_stack_miss
    mov di, [v2_regs+20]
    mov ax, [v2_regs+22]
    V2_SCALAR_LAST bp,4
    call v2_flat32_stack_select
    jc v2_flat32_stack_miss
    mov ax, [es:di]
    mov cx, [es:di+2]
    mov bx, [v2_regs+20]
    mov di, [v2_regs+22]
    add bx, 4
    adc di, 0
    mov [v2_regs+16], bx
    mov [v2_regs+18], di
    mov [v2_regs+20], ax
    mov [v2_regs+22], cx
    jmp v2_flat32_memory_finish

v2_flat32_lea:
    es lodsb
    cmp al, 0c0h
    jae v2_flat32_jump_v2_tight_to_checked_2
    mov ch, al
    mov word [v2_flat32_form_esp_adjust], 0
    call v2_flat32_form_ea
    mov bl, ch
    and bx, 38h
    shr bx, 1
    mov [v2_regs+bx], di
    mov [v2_regs+bx+2], ax
    jmp v2_tight_retire_2100

v2_flat32_form_group3:
    mov [v2_flat32_form_opcode], al
    and al, 1
    mov cl, al
    or cl, 0e2h                 ; read, byte or dword
    mov byte [v2_flat32_form_width], 1
    test al, al
    jz .modrm
    mov byte [v2_flat32_form_width], 4
    cmp byte [v2_flat32_form_word], 0
    je .modrm
    mov byte [v2_flat32_form_width], 2
.modrm:
    es lodsb
    mov ah, al
    and ah, 38h
    mov word [v2_flat32_form_action], v2_flat32_form_test_rm
    jz .decode
    cmp ah, 8
    je v2_flat32_memory_decoded.miss
    cmp ah, 18h
    ja .product
    and cl, 0fdh                ; NOT and NEG require write proof
    mov word [v2_flat32_form_action], v2_flat32_form_unary
    jmp .decode
.product:
    mov word [v2_flat32_form_action], v2_flat32_form_product
.decode:
    jmp v2_flat32_form_operand

v2_flat32_form_test_rm:
    push es
    mov es, [v2_direct_frame]
    cmp byte [v2_flat32_form_width], 1
    jne .wide
    es lodsb
    pop es
    test [es:di], al
    V2_TIGHT_FLAGS 1
    jmp v2_flat32_memory_finish
.wide:
    es lodsw
    cmp byte [v2_flat32_form_width], 2
    jne .test_dword
    pop es
    test [es:di], ax
    V2_TIGHT_FLAGS 1
    jmp v2_flat32_memory_finish
.test_dword:
    mov [v2_immediate], ax
    es lodsw
    mov [v2_immediate+2], ax
    pop es
    push dx
    mov byte [v2_alu_width], 4
    mov ax, [es:di]
    mov dx, [es:di+2]
    mov bx, 8
    V2_FLAT32_ALU_CALL
    and word [v2_eflags], 0f72ah
    or [v2_eflags], bx
    pop dx
    jmp v2_flat32_memory_finish

v2_flat32_form_unary:
    test byte [v2_flat32_form_modrm], 8
    jnz .neg
    cmp byte [v2_flat32_form_width], 1
    jne .not_wide
    not byte [es:di]
    jmp v2_flat32_form_written
.not_wide:
    not word [es:di]
    cmp byte [v2_flat32_form_width], 2
    je v2_flat32_form_written
    not word [es:di+2]
    jmp v2_flat32_form_written
.neg:
    cmp byte [v2_flat32_form_width], 1
    jne .neg_wide
    neg byte [es:di]
    V2_TIGHT_FLAGS 0
    jmp v2_flat32_form_written
.neg_wide:
    cmp byte [v2_flat32_form_width], 2
    jne .neg_dword
    neg word [es:di]
    V2_TIGHT_FLAGS 0
    jmp v2_flat32_form_written
.neg_dword:
    mov ax, [es:di]
    mov [v2_immediate], ax
    mov ax, [es:di+2]
    mov [v2_immediate+2], ax
    mov byte [v2_alu_width], 4
    push dx
    xor ax, ax
    xor dx, dx
    mov bx, 10                  ; SUB in the shared ALU table
    mov byte [v2_alu_operation], 28h
    V2_FLAT32_ALU_CALL
    mov [es:di], ax
    mov [es:di+2], dx
    and word [v2_eflags], 0f72ah
    or [v2_eflags], bx
    pop dx
    jmp v2_flat32_form_written

v2_flat32_form_imul:
    mov [v2_flat32_form_opcode], al
    mov byte [v2_flat32_form_width], 4
    mov word [v2_flat32_form_action], .operands
    mov cl, 0e3h
    es lodsb
    jmp v2_flat32_form_operand
.operands:
    mov ax, [es:di]
    mov [v2_group_left], ax
    mov ax, [es:di+2]
    mov [v2_group_left+2], ax
    mov es, [v2_direct_frame]
    mov al, [v2_flat32_form_opcode]
    cmp al, 0afh
    je .destination
    cmp al, 06bh
    je .signed_byte
    es lodsw
    mov [v2_group_right], ax
    es lodsw
    jmp .right_high
.signed_byte:
    es lodsb
    cbw
    mov [v2_group_right], ax
    shl ax, 1
    sbb ax, ax
    jmp .right_high
.destination:
    call v2_flat32_form_destination
    mov ax, [v2_regs+bx]
    mov [v2_group_right], ax
    mov ax, [v2_regs+bx+2]
.right_high:
    mov [v2_group_right+2], ax
    mov byte [v2_product_form], 1
    mov byte [v2_product_kind], 1
    mov byte [v2_operand_width], 4
    jmp v2_flat32_form_multiply

v2_flat32_form_product:
    mov al, [v2_flat32_form_width]
    mov [v2_operand_width], al
    mov ax, [v2_regs]
    mov [v2_group_left], ax
    mov ax, [v2_regs+2]
    mov [v2_group_left+2], ax
    xor ax, ax
    cmp byte [v2_flat32_form_width], 1
    jne .wide
    mov al, [es:di]
    mov [v2_group_right], ax
    mov word [v2_group_right+2], 0
    jmp .operation
.wide:
    mov ax, [es:di]
    mov [v2_group_right], ax
    xor ax, ax
    cmp byte [v2_flat32_form_width], 2
    je .right_high
    mov ax, [es:di+2]
.right_high:
    mov [v2_group_right+2], ax
.operation:
    mov al, [v2_flat32_form_modrm]
    and al, 8
    jz .sign
    mov al, 1
.sign:
    mov [v2_product_kind], al
    mov byte [v2_product_form], 0
    test byte [v2_flat32_form_modrm], 10h
    jnz v2_flat32_form_divide

; Both callers instantiate the same mathematical kernel. The checked caller
; retains its original labels and zero/overflow delivery. This caller rewinds
; a failed division to the first prefix before any architectural publication.
v2_flat32_form_multiply:
    push dx
    push si
%include "src/v2/multiply_value.inc"
.publish:
    and word [v2_eflags], 0f7feh
    or [v2_eflags], bx
    mov ax, [v2_product]
    mov cx, [v2_product+2]
    cmp byte [v2_product_form], 0
    je .implicit
    call v2_flat32_form_destination
    mov [v2_regs+bx], ax
    mov [v2_regs+bx+2], cx
    jmp .done
.implicit:
    mov [v2_regs], ax
    cmp byte [v2_operand_width], 1
    je .done
    cmp byte [v2_operand_width], 4
    je .implicit_dword
    mov [v2_regs+8], cx
    jmp .done
.implicit_dword:
    mov [v2_regs+2], cx
    mov ax, [v2_product+4]
    mov [v2_regs+8], ax
    mov ax, [v2_product+6]
    mov [v2_regs+10], ax
.done:
    pop si
    pop dx
    jmp v2_flat32_memory_finish

v2_flat32_form_divide:
    push dx
    push si
%define V2_DIVIDE_FAILURE v2_flat32_form_divide.decline
%include "src/v2/divide_value.inc"
%undef V2_DIVIDE_FAILURE
.commit:
    cmp byte [v2_operand_width], 1
    je .byte
    mov [v2_regs], ax
    mov [v2_regs+8], bx
    cmp byte [v2_operand_width], 4
    jne .done
    mov [v2_regs+2], dx
    mov [v2_regs+10], si
    jmp .done
.byte:
    mov ah, bl
    mov [v2_regs], ax
.done:
    pop si
    pop dx
    jmp v2_flat32_memory_finish
.decline:
    pop si
    pop dx
    jmp v2_flat32_memory_decoded.miss

; AX:DX, the register source and FLAGS follow the checked double-shift ABI.
; The access proof precedes inspection of an immediate or zero count.
v2_flat32_form_double_shift:
    mov [v2_shift_kind], al
    mov byte [v2_flat32_form_width], 4
    cmp byte [v2_flat32_form_word], 0
    je .decode
    mov byte [v2_flat32_form_width], 2
.decode:
    mov word [v2_flat32_form_action], .operand
    mov cl, 0e1h
    es lodsb
    jmp v2_flat32_form_operand
.operand:
    mov al, [v2_regs+4]
    test byte [v2_shift_kind], 1
    jnz .mask
    push es
    mov es, [v2_direct_frame]
    es lodsb
    pop es
    inc byte [v2_tight_memory_length]
.mask:
    and al, 31
    jz v2_flat32_memory_finish
    cmp byte [v2_flat32_form_width], 4
    je .count
    cmp al, 16
    ja v2_flat32_memory_finish
.count:
    mov [v2_shift_count], al
    mov al, [v2_flat32_form_width]
    mov [v2_operand_width], al
    call v2_flat32_form_destination
    mov ax, [v2_regs+bx]
    mov [v2_group_right], ax
    mov ax, [v2_regs+bx+2]
    mov [v2_group_right+2], ax
    push dx
    push si
    push di
    mov ax, [es:di]
    xor dx, dx
    cmp byte [v2_operand_width], 4
    jne .value
    mov dx, [es:di+2]
.value:
%define V2_SHIFT_SIGN_WORD v2_flat32_form_shift_top
%include "src/v2/double_shift_value.inc"
%undef V2_SHIFT_SIGN_WORD
    pop di
    pop si
    and word [v2_eflags], 0f72ah
    or [v2_eflags], bx
    mov [es:di], ax
    cmp byte [v2_operand_width], 4
    jne .done
    mov [es:di+2], dx
.done:
    pop dx
    jmp v2_flat32_form_written
v2_flat32_form_shift_top:
    mov bx, ax
    cmp byte [v2_operand_width], 2
    je .done
    mov bx, dx
.done:
    ret
