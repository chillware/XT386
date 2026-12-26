; BSF/BSR original386.
; Read the whole old source before a destination/EA alias is changed. Zero
; setsZF and preserves the undefined destination as explicit monitor policy.
; Other undefined arithmetic flags retain their selected old values.
section .text
v2_bit_scan:
    mov [v2_bit_encoding], al
    call v2_data_width
    call v2_modrm_decode
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je .register
    mov byte [v2_operand_write], 0
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    jmp .source
.register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.source:
    mov cx, 16
    cmp byte [v2_operand_width], 4
    je .dword
    xor dx, dx
    jmp .width
.dword:
    mov cx, 32
.width:
    mov bx, ax
    or bx, dx
    jz .zero
    xor bx, bx
    cmp byte [v2_bit_encoding], 0bdh
    je .reverse
.forward:
    test ax, 1
    jnz .found
    shr dx, 1
    rcr ax, 1
    inc bx
    loop .forward
    jmp .found                 ; nonzero full-width source guarantees a match
.reverse:
    mov bx, cx
    dec bx
.backward:
    cmp byte [v2_operand_width], 4
    je .high
    test ax, 8000h
    jmp .tested
.high:
    test dx, 8000h
.tested:
    jnz .found
    shl ax, 1
    rcl dx, 1
    dec bx
    loop .backward
.found:
    mov ax, bx
    xor dx, dx
    mov bx, [v2_modrm_reg_pointer]
    call v2_write_register
    and word [v2_eflags], 0ffbfh
    jmp v2_retire
.zero:
    or word [v2_eflags], 40h
    jmp v2_retire
