v2_flat32_form_xchg_ax:
    and ax, 7
    shl ax, 1
    shl ax, 1
    mov bx, ax
    mov ax, [v2_regs]
    xchg ax, [v2_regs+bx]
    mov [v2_regs], ax
    jmp v2_tight_retire_2100

v2_flat32_form_cwd:
    mov ax, [v2_regs]
    shl ax, 1
    sbb ax, ax
    mov [v2_regs+8], ax
    jmp v2_tight_retire_2100

v2_flat32_form_test_ax:
    es lodsw
    test [v2_regs], ax
    V2_TIGHT_FLAGS 1
    jmp v2_tight_retire_2100

; The selected desktop uses word and dword INC/DEC with segment overrides.
; AL is the complete ModR/M. A read/modify/write needs the write proof.
v2_flat32_form_incdec_rm:
    mov word [v2_flat32_form_action], .operand
    mov cl, 0e1h
    mov byte [v2_flat32_form_width], 4
    cmp byte [v2_flat32_form_word], 0
    je .decode
    mov byte [v2_flat32_form_width], 2
.decode:
    jmp v2_flat32_form_operand
.operand:
    cmp byte [v2_flat32_form_width], 4
    je .wide
    test byte [v2_flat32_form_modrm], 8
    jnz .decrement
    inc word [es:di]
    jmp .flags
.decrement:
    dec word [es:di]
.flags:
    V2_TIGHT_FLAGS 2
    jmp v2_flat32_form_written
.wide:
    xor bx, bx
    xor al, al                  ; ADD for INC; the logical-op tag is scratch
    test byte [v2_flat32_form_modrm], 8
    jz .arithmetic
    mov bx, 10
    mov al, 28h                 ; SUB for DEC
.arithmetic:
    mov [v2_alu_operation], al
    push dx
    mov byte [v2_alu_width], 4
    mov word [v2_immediate], 1
    mov word [v2_immediate+2], 0
    mov ax, [es:di]
    mov dx, [es:di+2]
    V2_FLAT32_ALU_CALL
    mov [es:di], ax
    mov [es:di+2], dx
    and bx, 0fffeh
    and word [v2_eflags], 0f72bh     ; keep guest CF
    or [v2_eflags], bx
    pop dx
    jmp v2_flat32_form_written

v2_flat32_form_word_extra:
    mov word [v2_flat32_form_action], .exchange
    cmp al, 87h
    je .decode
    mov word [v2_flat32_form_action], .immediate
.decode:
    mov cl, 0e1h
    mov byte [v2_flat32_form_width], 2
    es lodsb
    cmp word [v2_flat32_form_action], .immediate
    jne .operand
    test al, 38h
    jnz v2_flat32_memory_decoded.miss
.operand:
    jmp v2_flat32_form_operand
.exchange:
    call v2_flat32_form_destination
    mov ax, [v2_regs+bx]
    xchg ax, [es:di]
    mov [v2_regs+bx], ax
    jmp v2_flat32_form_written
.immediate:
    push es
    mov es, [v2_direct_frame]
    es lodsw
    pop es
    add byte [v2_tight_memory_length], 2
    mov [es:di], ax
    jmp v2_flat32_form_written

; The 16-bit near target clears high EIP. CS.D stays set and SS.B
; determines stack-address size. Read the source before acquiring the
; stack proof, and delegate a missing proof before writing guest state.
v2_flat32_form_near16:
    mov word [v2_flat32_form_action], .target
    mov cl, 0e3h
    mov byte [v2_flat32_form_width], 2
    jmp v2_flat32_form_operand
.target:
    mov ax, [es:di]
    mov [v2_stack_target], ax
    mov word [v2_stack_target+2], 0
    test byte [v2_flat32_form_modrm], 20h
    jnz v2_flat32_indirect_committed
    test byte [v2_segment_attributes+2], 40h
    jz v2_flat32_indirect_miss
    mov di, [v2_regs+16]
    mov ax, [v2_regs+18]
    sub di, 2
    sbb ax, 0
    V2_SCALAR_LAST bp,5
    call .stack_word
    jc v2_flat32_indirect_miss
    mov ax, si
    add ax, [v2_tight_ip_bias]
    mov [es:di], ax
    sub word [v2_regs+16], 2
    sbb word [v2_regs+18], 0
    V2_TIGHT_WRITTEN v2_flat32_indirect_committed,0
.stack_word:
    cmp word [bp+SC_FRAME], 0
    je v2_flat32_stack_proof.miss
    sub di, [bp+SC_FIRST]
    sbb ax, [bp+SC_FIRST+2]
    jnz v2_flat32_stack_proof.miss
    mov bx, di
    add bx, 1
    jc v2_flat32_stack_proof.miss
    jmp v2_flat32_stack_proof.end
