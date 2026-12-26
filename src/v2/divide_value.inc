    mov byte [v2_product_form], 0 ; quotient sign bit0, remainder sign bit1
    xor dx, dx
    mov [v2_product+2], dx
    mov [v2_product+4], dx
    mov [v2_product+6], dx
    mov ax, [v2_regs]
    mov [v2_product], ax
    cmp byte [v2_operand_width], 1
    je .byte_dividend
    cmp byte [v2_operand_width], 4
    je .dword_dividend
    mov ax, [v2_regs+8]
    mov [v2_product+2], ax
    cmp byte [v2_product_kind], 0
    je .dividend_ready
    cwd
    mov [v2_product+4], dx
    mov [v2_product+6], dx
    jmp .dividend_ready
.byte_dividend:
    cmp byte [v2_product_kind], 0
    je .dividend_ready
    cwd
    mov [v2_product+2], dx
    mov [v2_product+4], dx
    mov [v2_product+6], dx
    jmp .dividend_ready
.dword_dividend:
    mov ax, [v2_regs+2]
    mov [v2_product+2], ax
    mov ax, [v2_regs+8]
    mov [v2_product+4], ax
    mov ax, [v2_regs+10]
    mov [v2_product+6], ax
.dividend_ready:
    cmp byte [v2_product_kind], 0
    je .unsigned
    mov ax, [v2_group_right]
    mov dx, [v2_group_right+2]
    cmp byte [v2_operand_width], 1
    jne .word_sign
    cbw
.word_sign:
    cmp byte [v2_operand_width], 4
    je .divisor_sign
    cwd
.divisor_sign:
    test dx, 8000h
    jz .store_divisor
    neg ax
    adc dx, 0
    neg dx
    mov byte [v2_product_form], 1
.store_divisor:
    mov [v2_group_right], ax
    mov [v2_group_right+2], dx
    test word [v2_product+6], 8000h
    jz .unsigned
    xor byte [v2_product_form], 3
    not word [v2_product]
    not word [v2_product+2]
    not word [v2_product+4]
    not word [v2_product+6]
    add word [v2_product], 1
    adc word [v2_product+2], 0
    adc word [v2_product+4], 0
    adc word [v2_product+6], 0
.unsigned:
    mov ax, [v2_group_right]
    or ax, [v2_group_right+2]
    jz V2_DIVIDE_FAILURE
    mov ax, [v2_product]
    mov dx, [v2_product+2]
    mov bx, [v2_product+4]
    mov si, [v2_product+6]
    cmp byte [v2_operand_width], 4
    je .guard
    xor si, si
    mov bx, dx
    cmp byte [v2_operand_width], 1
    je .byte_parts
    mov dx, ax
    xor ax, ax
    jmp .guard
.byte_parts:
    mov bl, ah
    xor bh, bh
    mov dh, al
    xor dl, dl
    xor ax, ax
.guard:
    cmp si, [v2_group_right+2]
    ja V2_DIVIDE_FAILURE
    jb .rounds
    cmp bx, [v2_group_right]
    jae V2_DIVIDE_FAILURE
.rounds:
    xor cx, cx
    mov cl, [v2_operand_width]
    shl cx, 1
    shl cx, 1
    shl cx, 1
.bit:
    shl ax, 1
    rcl dx, 1
    rcl bx, 1
    rcl si, 1
    jc .subtract                 ; preserve 33rd remainder bit
    cmp si, [v2_group_right+2]
    ja .subtract
    jb .next
    cmp bx, [v2_group_right]
    jb .next
.subtract:
    sub bx, [v2_group_right]
    sbb si, [v2_group_right+2]
    or ax, 1
.next:
    loop .bit
    cmp byte [v2_product_kind], 0
    je .commit
    mov cl, [v2_product_form]
    and cl, 1
    cmp byte [v2_operand_width], 4
    je .dword_range
    mov di, 7fffh
    cmp byte [v2_operand_width], 2
    je .bound
    mov di, 7fh
.bound:
    or cl, cl
    jz .compare
    inc di
.compare:
    cmp ax, di
    ja V2_DIVIDE_FAILURE
    jmp .signed_result
.dword_range:
    cmp dx, 8000h
    jb .signed_result
    ja V2_DIVIDE_FAILURE
    cmp cl, 1
    jne V2_DIVIDE_FAILURE
    or ax, ax
    jnz V2_DIVIDE_FAILURE
.signed_result:
    or cl, cl
    jz .remainder
    neg ax
    adc dx, 0
    neg dx
.remainder:
    test byte [v2_product_form], 2
    jz .commit
    neg bx
    adc si, 0
    neg si
