    mov ax, [v2_group_left]
    cmp byte [v2_operand_width], 1
    je .byte
    cmp byte [v2_operand_width], 4
    je .dword
    cmp byte [v2_product_kind], 0
    jne .signed_word
    mul word [v2_group_right]
    jmp .narrow_flags
.signed_word:
    imul word [v2_group_right]
    jmp .narrow_flags
.byte:
    cmp byte [v2_product_kind], 0
    jne .signed_byte
    mul byte [v2_group_right]
    jmp .narrow_flags
.signed_byte:
    imul byte [v2_group_right]
.narrow_flags:
    pushf
    pop bx
    and bx, 0801h             ; only defined CF/OF, never native U flags
    mov [v2_product], ax
    mov [v2_product+2], dx
    jmp .publish
.dword:
    xor dx, dx
    mov [v2_product+4], dx
    mov [v2_product+6], dx
    mul word [v2_group_right]
    mov [v2_product], ax
    mov [v2_product+2], dx
    mov ax, [v2_group_left+2]
    mul word [v2_group_right]
    add [v2_product+2], ax
    adc [v2_product+4], dx
    adc word [v2_product+6], 0
    mov ax, [v2_group_left]
    mul word [v2_group_right+2]
    add [v2_product+2], ax
    adc [v2_product+4], dx
    adc word [v2_product+6], 0
    mov ax, [v2_group_left+2]
    mul word [v2_group_right+2]
    add [v2_product+4], ax
    adc [v2_product+6], dx
    cmp byte [v2_product_kind], 0
    je .unsigned
    test word [v2_group_left+2], 8000h
    jz .right_sign
    mov ax, [v2_group_right]
    mov dx, [v2_group_right+2]
    sub [v2_product+4], ax
    sbb [v2_product+6], dx
.right_sign:
    test word [v2_group_right+2], 8000h
    jz .signed_fit
    mov ax, [v2_group_left]
    mov dx, [v2_group_left+2]
    sub [v2_product+4], ax
    sbb [v2_product+6], dx
.signed_fit:
    mov ax, [v2_product+2]
    cwd
    mov ax, [v2_product+4]
    xor ax, dx
    xor dx, [v2_product+6]
    or ax, dx
    jmp .overflow
.unsigned:
    mov ax, [v2_product+4]
    or ax, [v2_product+6]
.overflow:
    mov bx, 0
    jz .publish
    mov bx, 0801h
