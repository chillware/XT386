; MOV C6/C7 and integer immediate groups80/81/83. The existing selected
; destination-before-immediate fault/provider priority is preserved. Decode
; can evict a prepared frame: acquire again only after the final fetched byte.
section .text
v2_group_immediate:
    mov byte [v2_operand_width], 1
    test byte [v2_opcode], 1
    jz .width
    mov byte [v2_operand_width], 2
    cmp byte [v2_operand32], 0
    je .width
    mov byte [v2_operand_width], 4
.width:
    mov al, [v2_operand_width]
    mov [v2_alu_width], al
    mov byte [v2_group_move], 0
    cmp byte [v2_opcode], 0c6h
    jb .decode
    mov byte [v2_group_move], 1
.decode:
    cmp byte [v2_group_move], 0
    jne .move_extension
    call v2_modrm_decode
    jmp .decoded_operand
.move_extension:
    V2_FETCH8 v2_step_return
    test al, 38h
    jnz v2_mode_frontier            ; before excluded SIB/disp/data/immediate
    mov [v2_modrm], al
    call v2_modrm_after_byte
.decoded_operand:
    jc v2_step_return
    mov al, [v2_modrm]
    and al, 38h
    mov [v2_alu_operation], al
    mov byte [v2_alu_no_write], 0
    mov byte [v2_alu_memory_destination], 0
    cmp al, 38h
    jne .destination
    mov byte [v2_alu_no_write], 1
.destination:
    cmp byte [v2_modrm_memory], 0
    je .register
    mov byte [v2_operand_write], 4   ; includes old value read, even for ROM
    mov byte [v2_alu_memory_destination], 1
    cmp byte [v2_group_move], 0
    jne .store_only
    cmp byte [v2_alu_no_write], 0
    je .prepare
    mov byte [v2_operand_write], 0
    jmp .prepare
.store_only:
    mov byte [v2_operand_write], 2
.prepare:
    call v2_operand_ready
    jc v2_step_return
    cmp byte [v2_group_move], 0
    jne .immediate
    call v2_operand_read
    jmp .old_value
.register:
    cmp byte [v2_group_move], 0
    jne .immediate
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.old_value:
    mov [v2_group_left], ax
    mov [v2_group_left+2], dx
.immediate:
%ifndef V2_CHECKED_COPY
    cmp byte [v2_modrm_memory], 0
    je .code_ready
    V2_RESUME_FETCH v2_step_return
.code_ready:
%endif
%ifndef V2_CAREFUL_FETCH
    cmp byte [v2_opcode], 83h
    je .direct_sign8
    cmp byte [v2_operand_width], 1
    je .direct_byte
    mov ax, [es:bp]
    mov [v2_group_right], ax
    add bp, 2
    cmp byte [v2_operand_width], 4
    jne .decoded
    mov ax, [es:bp]
    mov [v2_group_right+2], ax
    add bp, 2
    jmp .decoded
.direct_byte:
    mov al, [es:bp]
    inc bp
    mov [v2_group_right], al
    jmp .decoded
.direct_sign8:
    mov al, [es:bp]
    inc bp
%else
    V2_FETCH8 v2_step_return
    cmp byte [v2_opcode], 83h
    je .sign8
    mov [v2_group_right], al
    cmp byte [v2_operand_width], 1
    je .decoded
    V2_FETCH8 v2_step_return
    mov [v2_group_right+1], al
    cmp byte [v2_operand_width], 4
    jne .decoded
    V2_FETCH8 v2_step_return
    mov [v2_group_right+2], al
    V2_FETCH8 v2_step_return
    mov [v2_group_right+3], al
    jmp .decoded
.sign8:
%endif
    cbw
    cwd
    mov [v2_group_right], ax
    mov [v2_group_right+2], dx
.decoded:
    cmp byte [v2_modrm_memory], 0
    je .ready
    ; Address/rights checks already completed before the immediate. No CPU,
    ; mode, CPL or A20 change can occur between these scalar decode stages.
    ; This cold residency pass publishes no CPU state and uses no stale pointer.
    call v2_operand_ready.first
    jc v2_step_return
    call v2_scalar_publish       ; completed proof only; no reordered checks
.ready:
    cmp byte [v2_group_move], 0
    jne .move
    mov ax, [v2_group_right]
    mov dx, [v2_group_right+2]
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    mov bx, [v2_modrm_rm_pointer]
    mov [v2_alu_destination], bx
    xor bx, bx
    mov bl, [v2_alu_operation]
    shr bx, 1
    shr bx, 1
    mov ax, [v2_group_left]
    mov dx, [v2_group_left+2]
    call [v2_alu_table+bx]
    jmp v2_alu_publish
.move:
    mov ax, [v2_group_right]
    mov dx, [v2_group_right+2]
    cmp byte [v2_modrm_memory], 0
    jne .store
    mov bx, [v2_modrm_rm_pointer]
    call v2_write_register
    jmp v2_retire
.store:
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    call v2_operand_store
    jmp v2_retire

%ifndef V2_CHECKED_COPY
section .bss
v2_group_move resb 1
v2_group_left resd 1
v2_group_right resd 1
%endif ; shared native data
