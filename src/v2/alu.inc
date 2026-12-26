; Register/immediate arithmetic for v2. Never applies guest IF/TF/DF to host.
; Fetch/check completes before register or FLAGS publication. Host arithmetic
; FLAGS are captured immediately, before dispatch/address/retirement clobbers.
section .text
v2_alu_immediate:
    mov byte [v2_alu_memory_destination], 0
    mov byte [v2_alu_width], 1
    test byte [v2_opcode], 1
    jz .decode
    mov byte [v2_alu_width], 2
    cmp byte [v2_operand32], 0
    je .decode
    mov byte [v2_alu_width], 4
.decode:
%ifndef V2_CAREFUL_FETCH
    cmp byte [v2_alu_width], 1
    je .direct_byte
    mov ax, [es:bp]
    mov [v2_immediate], ax
    add bp, 2
    cmp byte [v2_alu_width], 4
    jne .operation
    mov ax, [es:bp]
    mov [v2_immediate+2], ax
    add bp, 2
    jmp .operation
.direct_byte:
    mov al, [es:bp]
    mov [v2_immediate], al
    inc bp
%else
    V2_FETCH8 v2_step_return
    mov [v2_immediate], al
    cmp byte [v2_alu_width], 1
    je .operation
    V2_FETCH8 v2_step_return
    mov [v2_immediate+1], al
    cmp byte [v2_alu_width], 4
    jne .operation
    V2_FETCH8 v2_step_return
    mov [v2_immediate+2], al
    V2_FETCH8 v2_step_return
    mov [v2_immediate+3], al
%endif
.operation:
    mov byte [v2_alu_no_write], 0
    mov word [v2_alu_destination], 0
    xor bx, bx
    mov bl, [v2_opcode]
    cmp bl, 0a8h
    jb .ordinary
    mov bl, 20h                    ; TEST uses AND flags without a write
    mov byte [v2_alu_no_write], 1
.ordinary:
    and bl, 38h
    mov [v2_alu_operation], bl
    cmp bl, 38h
    jne .call
    mov byte [v2_alu_no_write], 1
.call:
    shr bx, 1
    shr bx, 1
    mov ax, [v2_regs]
    mov dx, [v2_regs+2]
    call [v2_alu_table+bx]
    jmp v2_alu_publish

v2_incdec:
    mov byte [v2_alu_memory_destination], 0
    mov byte [v2_alu_width], 2
    cmp byte [v2_operand32], 0
    je .width
    mov byte [v2_alu_width], 4
.width:
    xor bx, bx
    mov bl, [v2_opcode]
    and bl, 7
    shl bx, 1
    shl bx, 1
    mov [v2_alu_destination], bx
    mov word [v2_immediate], 1
    mov word [v2_immediate+2], 0
    mov byte [v2_alu_no_write], 0
    mov ax, [v2_regs+bx]
    mov dx, [v2_regs+bx+2]
    test byte [v2_opcode], 8
    jnz .decrement
    mov byte [v2_alu_operation], 0
    call v2_alu_add
    jmp .preserve_carry
.decrement:
    mov byte [v2_alu_operation], 28h
    call v2_alu_sub
.preserve_carry:
    and bx, 0fffeh
    mov cx, [v2_eflags]
    and cx, 1
    or bx, cx
    jmp v2_alu_publish

; AX:DX input/result, BX captured result flags, CX low-word flags. No native
; register/context writes take place in these arithmetic kernels.
%unmacro V2_ALU 3
%macro V2_ALU 3
%1:
    cmp byte [v2_alu_width], 1
    je %%byte
    cmp byte [v2_alu_width], 4
    je %%dword
    mov cx, [v2_eflags]
    shr cx, 1                      ; only old guest CF, no guest control flags
    %2 ax, [v2_immediate]
    pushf
    pop bx
    jmp v2_alu_narrow_flags
%%byte:
    mov cx, [v2_eflags]
    shr cx, 1
    %2 al, [v2_immediate]
    pushf
    pop bx
    jmp v2_alu_narrow_flags
%%dword:
    mov cx, [v2_eflags]
    shr cx, 1
    %2 ax, [v2_immediate]
    pushf
    pop cx
    %3 dx, [v2_immediate+2]
    pushf
    pop bx
    jmp v2_alu_dword_flags
%endmacro
%ifdef V2_CHECKED_COPY
; Both decoders share state and these returning, fetch-free kernels. Keep
; decoder-specific publication/retirement below; no new runtime selector.
v2_alu_add equ v2_complex_alu_add
v2_alu_or equ v2_complex_alu_or
v2_alu_adc equ v2_complex_alu_adc
v2_alu_sbb equ v2_complex_alu_sbb
v2_alu_and equ v2_complex_alu_and
v2_alu_sub equ v2_complex_alu_sub
v2_alu_xor equ v2_complex_alu_xor
v2_alu_dword_flags equ v2_complex_alu_dword_flags
v2_alu_narrow_flags equ v2_complex_alu_narrow_flags
v2_alu_logical_flags equ v2_complex_alu_logical_flags
%else
V2_ALU v2_alu_add, add, adc
V2_ALU v2_alu_or, or, or
V2_ALU v2_alu_adc, adc, adc
V2_ALU v2_alu_sbb, sbb, sbb
V2_ALU v2_alu_and, and, and
V2_ALU v2_alu_sub, sub, sbb
V2_ALU v2_alu_xor, xor, xor

v2_alu_dword_flags:
    and bx, 0881h                  ; high CF/SF/OF
    and cx, 0014h                  ; low PF/AF
    or bx, cx
    mov cx, ax
    or cx, dx
    jnz v2_alu_logical_flags
    or bx, 0040h                   ; ZF only when BOTH result halves are zero
    jmp v2_alu_logical_flags
v2_alu_narrow_flags:
    and bx, 08d5h
v2_alu_logical_flags:
    cmp byte [v2_alu_operation], 08h
    je .clear_af
    cmp byte [v2_alu_operation], 20h
    je .clear_af
    cmp byte [v2_alu_operation], 30h
    jne .done
.clear_af:
    and bx, 0ffefh                 ; selected v1 logical AF=0 policy
.done:
    ret
%endif

v2_alu_publish:
    mov cx, [v2_eflags]
    and cx, 0f72ah                 ; preserve everything except CF/PF/AF/ZF/SF/OF
    or cx, bx
    mov [v2_eflags], cx
    cmp byte [v2_alu_no_write], 0
    jne v2_retire
    cmp byte [v2_alu_memory_destination], 0
    je .register
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    call v2_operand_store            ; prepared pointers, no fallible operation
    jmp v2_retire
.register:
    mov bx, [v2_alu_destination]
    cmp byte [v2_alu_width], 1
    jne .wide
    mov [v2_regs+bx], al
    jmp v2_retire
.wide:
    mov [v2_regs+bx], ax
    cmp byte [v2_alu_width], 4
    jne v2_retire
    mov [v2_regs+bx+2], dx
    jmp v2_retire

section .data
v2_alu_table dw v2_alu_add,v2_alu_or,v2_alu_adc,v2_alu_sbb
dw v2_alu_and,v2_alu_sub,v2_alu_xor,v2_alu_sub
%ifndef V2_CHECKED_COPY
section .bss
v2_alu_width resb 1
v2_alu_no_write resb 1
v2_alu_operation resb 1
v2_alu_destination resw 1
v2_alu_memory_destination resb 1
%endif ; shared native data
