; First round5b replacement: unprivileged register/immediate dword work in
; the CS16 direct lane. The checked instruction-start proof covers all bytes.
; Memory,stack,control,other prefixes and CS32 keep their checked routes.
; Native8086 word pairs. Preserve the loop's DX;ES:SI is the actual code cursor.
; No allocating helper or guest FLAGS-to-native-FLAGS transfer occurs here.
section .text
; At a checked branch/page entry, reject unsupported prefix forms before
; starting a tight interval. Same15-byte source proof as the entry table.
v2_tight_dword_entry:
    xor bx, bx
    mov bl, [es:si+1]
    mov al, [v2_tight_dword_kind+bx]
    or al, al
    jz v2_tight_nointerval
    test al, 1
    jz .accepted
    cmp byte [es:si+2], 0c0h
    jb v2_tight_nointerval
.accepted:
    jmp v2_tight_begin_fast

v2_tight_prefix_dword:
    es lodsb
    mov cl, al
    xor ah, ah
    mov bx, ax
    shl bx, 1
    jmp word [v2_tight_dword_dispatch+bx]
v2_tight_dword_mov_immediate:
    and ax, 7
    shl ax, 1
    mov bx, ax
    mov bp, [v2_tight_gpr16+bx]
    es lodsw
    mov cx, ax
    es lodsw
    mov [bp], cx
    mov [bp+2], ax
    mov byte [v2_tight_memory_length], 6
    jmp v2_tight_dword_finish
v2_tight_dword_registers:
    es lodsb
    cmp al, 0c0h
    V2_TIGHT_FALLBACK jb,3       ; no effect before checked memory fallback
    mov bx, ax
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]  ; r/m destination by default
    and ax, 38h
    shr ax, 1
    shr ax, 1
    mov bx, ax
    mov di, [v2_tight_gpr16+bx]
    test cl, 2
    jz .direction
    xchg bp, di
.direction:
    mov ax, [di]
    mov bx, [di+2]
    mov byte [v2_tight_memory_length], 3
    cmp cl, 89h
    jb .alu
    mov [bp], ax
    mov [bp+2], bx
    jmp v2_tight_dword_finish
.alu:
    mov [v2_immediate], ax
    mov [v2_immediate+2], bx
    mov al, cl
    and al, 38h
    mov [v2_alu_operation], al
    jmp v2_tight_dword_alu

v2_tight_dword_group:
    es lodsb
    cmp al, 0c0h
    V2_TIGHT_FALLBACK jb,3
    mov bx, ax
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    and al, 38h
    mov [v2_alu_operation], al
    cmp cl, 83h
    je .signed_byte
    mov byte [v2_tight_memory_length], 7
    jmp v2_tight_dword_immediate
.signed_byte:
    push dx
    es lodsb
    cbw
    mov [v2_immediate], ax
    cwd
    mov [v2_immediate+2], dx
    pop dx
    mov byte [v2_tight_memory_length], 4
    jmp v2_tight_dword_alu

v2_tight_dword_accumulator:
    mov bp, v2_regs
    mov al, cl
    and al, 38h
    mov [v2_alu_operation], al
    mov byte [v2_tight_memory_length], 6
v2_tight_dword_immediate:
    es lodsw
    mov [v2_immediate], ax
    es lodsw
    mov [v2_immediate+2], ax
    jmp v2_tight_dword_alu

v2_tight_dword_incdec:
    and ax, 7
    shl ax, 1
    mov bx, ax
    mov bp, [v2_tight_gpr16+bx]
    mov al, 80h                  ; high bit asks publication to retain oldCF
    test cl, 8
    jz .operation
    mov al, 0a8h
.operation:
    mov [v2_alu_operation], al
    mov word [v2_immediate], 1
    mov word [v2_immediate+2], 0
    mov byte [v2_tight_memory_length], 2

v2_tight_dword_alu:
    push dx                     ; native loop register survives word-pair work
    mov byte [v2_alu_width], 4
    xor bx, bx
    mov bl, [v2_alu_operation]
    and bx, 38h
    shr bx, 1
    shr bx, 1
    mov ax, [bp]
    mov dx, [bp+2]
    call word [v2_alu_table+bx] ; retained fetch-free mathematical kernels
    test byte [v2_alu_operation], 80h
    jz .write
    and bx, 0fffeh
    mov cx, [v2_eflags]
    and cx, 1
    or bx, cx
.write:
    cmp byte [v2_alu_operation], 38h
    je .flags                   ; CMP publishes no destination
    mov [bp], ax
    mov [bp+2], dx
.flags:
    mov cx, [v2_eflags]
    and cx, 0f72ah
    or cx, bx
    mov [v2_eflags], cx
    pop dx
v2_tight_dword_finish:
    jmp v2_tight_memory_finish   ; existing single retirement/IP/cold boundary

; Unsigned MUL and a guarded DIV use register operands. Memory and all
; other F7 forms return to the checked first-prefix path before any effect.
v2_tight_dword_multiply:
    es lodsb
    mov bl, al
    and al, 0f8h
    cmp al, 0e0h
    jne v2_tight_dword_group3_other
    xor bh, bh
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    push dx                     ; exact boundary budget,not guest EDX
    xor dx, dx
    mov [v2_product+4], dx
    mov [v2_product+6], dx
    mov ax, [v2_regs]
    mul word [bp]
    mov [v2_product], ax
    mov [v2_product+2], dx
    mov ax, [v2_regs+2]
    mul word [bp]
    add [v2_product+2], ax
    adc [v2_product+4], dx
    adc word [v2_product+6], 0
    mov ax, [v2_regs]
    mul word [bp+2]
    add [v2_product+2], ax
    adc [v2_product+4], dx
    adc word [v2_product+6], 0
    mov ax, [v2_regs+2]
    mul word [bp+2]
    add [v2_product+4], ax
    adc [v2_product+6], dx
    mov ax, [v2_product+4]
    or ax, [v2_product+6]
    mov bx, 0
    jz .flags
    mov bx, 0801h
.flags:
    and word [v2_eflags], 0f7feh ; only CF/OF defined;old U flags preserved
    or [v2_eflags], bx
    mov ax, [v2_product]
    mov bx, [v2_product+2]
    mov [v2_regs], ax
    mov [v2_regs+2], bx
    mov ax, [v2_product+4]
    mov bx, [v2_product+6]
    mov [v2_regs+8], ax
    mov [v2_regs+10], bx
    pop dx
    mov byte [v2_tight_memory_length], 3
    jmp v2_tight_dword_finish

v2_tight_dword_group3_other:
    cmp al, 0f0h
    V2_TIGHT_FALLBACK jne,3
    xor bh, bh
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    mov ax, [v2_regs+8]
    or ax, [v2_regs+10]
    V2_TIGHT_FALLBACK jnz,3     ; The guest dividend must fit in EAX.
    cmp word [bp+2], 0
    V2_TIGHT_FALLBACK jne,3
    mov cx, [bp]
    cmp [v2_regs+2], cx
    V2_TIGHT_FALLBACK jae,3     ; Proves both nonzero divisor and word quotient.
    push dx
    mov ax, [v2_regs]
    mov dx, [v2_regs+2]
v2_tight_dword_divide_native:
    div cx
    mov [v2_regs], ax
    mov [v2_regs+8], dx
    xor ax, ax
    mov [v2_regs+2], ax
    mov [v2_regs+10], ax
    pop dx
    ; Like the checked route, leave the guest's undefined FLAGS unchanged.
    mov byte [v2_tight_memory_length], 3
    jmp v2_tight_dword_finish

section .data
; Prefix decoder classification,not a context/permission bypass. ModRM1
; requires a register byte;kind2 has no memory operand. All other forms
; immediately use the original checked instruction,from its first prefix.
v2_tight_dword_kind:
%assign OP 0
%rep 256
%if (OP >= 0b8h && OP <= 0bfh) || (OP >= 40h && OP < 50h) || (OP < 40h && (OP & 7) = 5)
    db 2
%elif OP = 0f7h || OP = 81h || OP = 83h || OP = 89h || OP = 8bh || (OP < 40h && ((OP & 7) = 1 || (OP & 7) = 3))
    db 1
%else
    db 0
%endif
%assign OP OP+1
%endrep

; One bounded opcode dispatch replaces the prefix comparison chain. Each
; register/ModRM handler retains its own pre-effect operand-form check.
v2_tight_dword_dispatch:
%assign OP 0
%rep 256
%if OP >= 0b8h && OP <= 0bfh
    dw v2_tight_dword_mov_immediate
%elif OP >= 40h && OP < 50h
    dw v2_tight_dword_incdec
%elif OP < 40h && (OP & 7) = 5
    dw v2_tight_dword_accumulator
%elif OP = 81h || OP = 83h
    dw v2_tight_dword_group
%elif OP = 0f7h
    dw v2_tight_dword_multiply
%elif OP = 89h || OP = 8bh || (OP < 40h && ((OP & 7) = 1 || (OP & 7) = 3))
    dw v2_tight_dword_registers
%else
%ifdef V2_TEMPLATE_TRANSLATION
    dw v2_tight_to_checked
%else
    dw v2_tight_to_checked_2
%endif
%endif
%assign OP OP+1
%endrep
