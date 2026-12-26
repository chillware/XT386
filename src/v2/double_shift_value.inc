    call V2_SHIFT_SIGN_WORD
    mov si, bx                  ; old destination sign for one-bit OF
    mov bx, [v2_group_right]
    mov di, [v2_group_right+2]
    xor cx, cx
    mov cl, [v2_shift_count]
    test byte [v2_shift_kind], 8
    jnz .right
    cmp byte [v2_operand_width], 4
    jne .left_word_bit
.left_dword_bit:
    shl bx, 1
    rcl di, 1
    rcl ax, 1
    rcl dx, 1
    loop .left_dword_bit
    jmp .flags
.left_word_bit:
    shl bx, 1
    rcl ax, 1
    loop .left_word_bit
    jmp .flags
.right:
    cmp byte [v2_operand_width], 4
    jne .right_word_bit
.right_dword_bit:
    shr di, 1
    rcr bx, 1
    rcr dx, 1
    rcr ax, 1
    loop .right_dword_bit
    jmp .flags
.right_word_bit:
    shr bx, 1
    rcr ax, 1
    loop .right_word_bit
.flags:
    mov bx, 0
    adc bx, 0
    mov di, [v2_eflags]
    and di, 0810h               ; preserve undefined AF and multi-bit OF
    or di, bx
    test al, al
    pushf
    pop bx
    and bx, 4
    or di, bx
    mov bx, ax
    cmp byte [v2_operand_width], 4
    jne .zero
    or bx, dx
.zero:
    or bx, bx
    jnz .sign
    or di, 40h
.sign:
    call V2_SHIFT_SIGN_WORD
    test bx, 8000h
    jz .overflow
    or di, 80h
.overflow:
    cmp byte [v2_shift_count], 1
    jne .publish
    and di, 0f7ffh
    xor bx, si
    test bx, 8000h
    jz .publish
    or di, 0800h
.publish:
    mov bx, di
