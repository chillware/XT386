; BT/BTS/BTR/BTC, original signed bit-string EA formation.
; Scalar latch only, no RAM journal/native386.
section .text
v2_bit:
    mov [v2_bit_encoding], al
    call v2_data_width
    V2_FETCH8 v2_step_return
    mov [v2_modrm], al
    cmp byte [v2_bit_encoding], 0bah
    jne .decode
    and al, 38h
    cmp al, 20h
    jb v2_mode_frontier
.decode:
    call v2_modrm_after_byte
    jc v2_step_return
    mov al, [v2_bit_encoding]
    cmp al, 0bah
    jne .kind
    mov al, [v2_modrm]
.kind:
    and al, 18h
    shr al, 1
    shr al, 1
    shr al, 1
    mov [v2_bit_kind], al
    mov bx, [v2_modrm_reg_pointer]
    call v2_read_register
    mov [v2_bit_index], al
    cmp byte [v2_modrm_memory], 0
    je .source_register
    cmp byte [v2_bit_encoding], 0bah
    je .prepare
    cmp byte [v2_operand_width], 4
    je .signed
    cwd
.signed:
    ; index>>3 rounded down to an operand boundary equals
    ; width_bytes*floor(signed_index / operand_bits), without DIV or CL shifts.
    sar dx, 1
    rcr ax, 1
    sar dx, 1
    rcr ax, 1
    sar dx, 1
    rcr ax, 1
    and ax, 0fffeh
    cmp byte [v2_operand_width], 4
    jne .delta
    and ax, 0fffch
.delta:
    add [v2_immediate], ax
    adc [v2_immediate+2], dx
    cmp byte [v2_address32], 0
    jne .prepare
    mov word [v2_immediate+2], 0
.prepare:
    mov byte [v2_operand_write], 0
    cmp byte [v2_bit_kind], 0
    je .ready
    mov byte [v2_operand_write], 4
.ready:
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    jmp .value
.source_register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.value:
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    cmp byte [v2_bit_encoding], 0bah
    jne .operate
%ifndef V2_CHECKED_COPY
    cmp byte [v2_modrm_memory], 0
    je .code_ready
    V2_RESUME_FETCH v2_step_return
.code_ready:
%endif
    V2_FETCH8 v2_step_return
    mov [v2_bit_index], al
    cmp byte [v2_modrm_memory], 0
    je .operate
    cmp byte [v2_bit_kind], 0
    je .operate
    ; Last decode refill may have evicted data. Reacquire after all fetches;
    ; the scalar old value survives helpers. No published flags/CPU/PIC yet.
    call v2_operand_ready
    jc v2_step_return
.operate:
    xor bx, bx
    mov bl, [v2_bit_index]
    and bl, 15
    shl bx, 1
    mov cx, [v2_bit_operand_masks+bx]
    mov bx, v2_operand_value
    cmp byte [v2_operand_width], 4
    jne .word
    test byte [v2_bit_index], 16
    jz .word
    add bx, 2
.word:
    mov byte [v2_bit_carry], 0
    test [bx], cx
    jz .old_bit
    mov byte [v2_bit_carry], 1
.old_bit:
    mov al, [v2_bit_kind]
    or al, al
    jz .flags
    cmp al, 1
    je .set
    cmp al, 2
    je .reset
    xor [bx], cx
    jmp .store
.set:
    or [bx], cx
    jmp .store
.reset:
    not cx
    and [bx], cx
.store:
    cmp byte [v2_modrm_memory], 0
    je .register_destination
    call v2_operand_store
    jmp .flags
.register_destination:
    mov ax, [v2_operand_value]
    mov dx, [v2_operand_value+2]
    mov bx, [v2_modrm_rm_pointer]
    call v2_write_register
.flags:
    and word [v2_eflags], 0fffeh
    xor ax, ax
    mov al, [v2_bit_carry]
    or [v2_eflags], ax
    jmp v2_retire

%ifndef V2_CHECKED_COPY
section .data
v2_bit_operand_masks dw 1,2,4,8,16,32,64,128,256,512,1024,2048,4096,8192,16384,32768
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_bit_encoding resb 1
v2_bit_kind resb 1
v2_bit_index resb 1
v2_bit_carry resb 1
%endif ; shared native data
