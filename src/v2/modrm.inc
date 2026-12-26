; v2 scalar MOV/ALU/TEST decoder. Native8086, no v1 gate/wrapper reuse.
; All instruction bytes and logical checks precede architectural mutation.
; One memory operand only; source registers are read before aliasing writes.
section .text
v2_binary_modrm:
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
    mov byte [v2_modrm_is_move], 0
    mov byte [v2_alu_no_write], 0
    mov byte [v2_alu_memory_destination], 0
    mov al, [v2_opcode]
    cmp al, 88h
    jb .not_move
    mov byte [v2_modrm_is_move], 1
.not_move:
    and al, 38h
    cmp byte [v2_opcode], 84h
    je .test
    cmp byte [v2_opcode], 85h
    jne .operation
.test:
    mov al, 20h
    mov byte [v2_alu_no_write], 1
.operation:
    mov [v2_alu_operation], al
    cmp al, 38h
    jne .decode
    mov byte [v2_alu_no_write], 1
.decode:
    call v2_modrm_decode
    jc v2_step_return
    mov bx, [v2_modrm_reg_pointer]
    call v2_read_register
    mov [v2_modrm_reg_value], ax
    mov [v2_modrm_reg_value+2], dx
    cmp byte [v2_modrm_memory], 0
    je .register_rm
    mov byte [v2_operand_write], 0
    test byte [v2_opcode], 2
    jnz .prepare
    cmp byte [v2_modrm_is_move], 0
    jne .store_only
    cmp byte [v2_alu_no_write], 0
    jne .prepare
    mov byte [v2_operand_write], 4    ; read then possibly ignored ROM write
    mov byte [v2_alu_memory_destination], 1
    jmp .prepare
.store_only:
    mov byte [v2_operand_write], 2
.prepare:
    call v2_scalar_prepare
    jc v2_step_return
    cmp byte [v2_operand_write], 2
    jne .read_memory
    mov bx, [v2_modrm_reg_pointer]
    call v2_read_register
    call v2_scalar_write
    jmp v2_retire
.read_memory:
    call v2_scalar_read
    jmp .values
.register_rm:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.values:
    cmp byte [v2_modrm_is_move], 0
    je .arithmetic
    test byte [v2_opcode], 2
    jnz .move_to_reg
    mov ax, [v2_modrm_reg_value]
    mov dx, [v2_modrm_reg_value+2]
    mov bx, [v2_modrm_rm_pointer]
    jmp .move
.move_to_reg:
    mov bx, [v2_modrm_reg_pointer]
.move:
    call v2_write_register
    jmp v2_retire
.arithmetic:
    test byte [v2_opcode], 2
    jz .to_rm
    mov [v2_immediate], ax          ; source rm value, before overlapping write
    mov [v2_immediate+2], dx
    mov ax, [v2_modrm_reg_value]
    mov dx, [v2_modrm_reg_value+2]
    mov bx, [v2_modrm_reg_pointer]
    jmp .destination
.to_rm:
    mov cx, [v2_modrm_reg_value]
    mov [v2_immediate], cx
    mov cx, [v2_modrm_reg_value+2]
    mov [v2_immediate+2], cx
    mov bx, [v2_modrm_rm_pointer]
.destination:
    mov [v2_alu_destination], bx
    xor bx, bx
    mov bl, [v2_alu_operation]
    shr bx, 1
    shr bx, 1
    call [v2_alu_table+bx]
    ; Retire in the decoder that owns this instruction and its return frame.
    cmp byte [v2_alu_memory_destination], 0
    je v2_alu_publish
    mov cx, [v2_eflags]
    and cx, 0f72ah
    or cx, bx
    mov [v2_eflags], cx
    call v2_scalar_write
    jmp v2_retire

; AL register encoding -> BX native GPR byte offset. Current width decides
; AH/CH/DH/BH versus SP/BP/SI/DI; no guest register becomes native SP/BP.
v2_register_offset:
    xor bx, bx
    mov bl, al
    and bl, 7
    cmp byte [v2_operand_width], 1
    jne .wide
    and bl, 3
.wide:
    shl bx, 1
    shl bx, 1
    cmp byte [v2_operand_width], 1
    jne .done
    test al, 4
    jz .done
    inc bx
.done:
    ret
v2_read_register:
    xor dx, dx
    cmp byte [v2_operand_width], 1
    jne .wide
    xor ax, ax
    mov al, [v2_regs+bx]
    ret
.wide:
    mov ax, [v2_regs+bx]
    cmp byte [v2_operand_width], 4
    jne .done
    mov dx, [v2_regs+bx+2]
.done:
    ret
v2_write_register:
    cmp byte [v2_operand_width], 1
    jne .wide
    mov [v2_regs+bx], al
    ret
.wide:
    mov [v2_regs+bx], ax
    cmp byte [v2_operand_width], 4
    jne .done
    mov [v2_regs+bx+2], dx
.done:
    ret

v2_modrm_decode:
    V2_FETCH8 v2_modrm_after_byte.failed
    mov [v2_modrm], al
; Alternate checked entry for a handler that decoded/validated its extension.
; Keep opcode-specific exclusions OUT of every ordinary ModRM operation.
v2_modrm_after_byte:
    shr al, 1
    shr al, 1
    shr al, 1
    call v2_register_offset
    mov [v2_modrm_reg_pointer], bx
    mov al, [v2_modrm]
    cmp al, 0c0h
    jb .memory
    call v2_register_offset
    mov [v2_modrm_rm_pointer], bx
    mov byte [v2_modrm_memory], 0
    clc
    ret
.memory:
    mov byte [v2_modrm_memory], 1
    cmp byte [v2_address32], 0
    jne v2_modrm_decode32
    mov word [v2_modrm_offset], 0
    mov al, [v2_modrm]
    and al, 0c7h
    cmp al, 6
    je .disp16
    xor bx, bx
    mov bl, [v2_modrm]
    and bl, 7
    shl bx, 1
    mov dl, [v2_ea16_registers+bx]
    mov dh, [v2_ea16_registers+bx+1]
    xor bx, bx
    mov bl, dl
    mov ax, [v2_regs+bx]
    cmp dh, 0ffh
    je .base
    mov bl, dh
    add ax, [v2_regs+bx]
.base:
    mov [v2_modrm_offset], ax
    cmp dl, 20
    jne .displacement
    cmp byte [v2_segment_override], 0
    jne .displacement
    mov byte [v2_data_segment], 2   ; all BP-based EA16 forms default to SS
.displacement:
    mov al, [v2_modrm]
    and al, 0c0h
    cmp al, 80h
    je .disp16
    cmp al, 40h
    jne .complete
    V2_FETCH8 .failed
    cbw
    add [v2_modrm_offset], ax
    jmp .complete
.disp16:
    V2_FETCH8 .failed
    mov [v2_immediate], al
    V2_FETCH8 .failed
    mov ah, al
    mov al, [v2_immediate]
    add [v2_modrm_offset], ax
.complete:
    mov ax, [v2_modrm_offset]
    mov [v2_immediate], ax
    mov word [v2_immediate+2], 0
    clc
    ret
.failed:
    stc
    ret

%ifndef V2_CHECKED_COPY
section .data
v2_ea16_registers db 12,24,12,28,20,24,20,28,24,0ffh,28,0ffh,20,0ffh,12,0ffh
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_modrm resb 1
v2_modrm_is_move resb 1
v2_modrm_memory resb 1
v2_modrm_reg_pointer resw 1
v2_modrm_rm_pointer resw 1
v2_modrm_offset resd 1
v2_modrm_reg_value resd 1

%endif ; shared native data
section .text
; Full old-register base/index and displacement arithmetic, modulo2^32.
; Only the actual ESP/EBP BASE selects SS. EBP as index alone still uses DS.
; SIB index4 is absent at every scale. There is no native reg,CL shift.
v2_modrm_decode32:
%ifndef V2_CAREFUL_FETCH
    ; Direct decode owns the next 15 code bytes. Keep the complete EA in
    ; CX:DX and retain only the actual base ordinal needed by POP r/m.
    xor dx, dx
    xor cx, cx
    xor bx, bx
    mov bl, [v2_modrm]
    and bl, 7
    mov [v2_ea32_base], bl
    cmp bl, 4
    jne .fast_base
    mov al, [es:bp]
    inc bp
    mov bl, al
    and bl, 7
    mov [v2_ea32_base], bl
    mov cl, al
    and cl, 0c0h
%rep 3
    shr al, 1
%endrep
    and al, 7
    cmp al, 4
    je .fast_base
    mov bl, al
    shl bx, 1
    shl bx, 1
    mov dx, [v2_regs+bx]
    mov ax, [v2_regs+bx+2]
    cmp cl, 40h
    jb .fast_index
    shl dx, 1
    rcl ax, 1
    cmp cl, 80h
    jb .fast_index
    shl dx, 1
    rcl ax, 1
    cmp cl, 0c0h
    jb .fast_index
    shl dx, 1
    rcl ax, 1
.fast_index:
    mov cx, ax
    jmp .fast_base_form
.fast_base:
    xor cx, cx
.fast_base_form:
    mov bl, [v2_ea32_base]
    mov al, [v2_modrm]
    and al, 0c0h
    jnz .fast_base_present
    cmp bl, 5
    je .fast_disp32
.fast_base_present:
    cmp byte [v2_segment_override], 0
    jne .fast_add_base
    cmp bl, 4
    je .fast_stack
    cmp bl, 5
    jne .fast_add_base
.fast_stack:
    mov byte [v2_data_segment], 2
.fast_add_base:
    shl bx, 1
    shl bx, 1
    add dx, [v2_regs+bx]
    adc cx, [v2_regs+bx+2]
    cmp al, 40h
    je .fast_disp8
    cmp al, 80h
    jne .fast_complete
.fast_disp32:
    add dx, [es:bp]
    adc cx, [es:bp+2]
    add bp, 4
    jmp .fast_complete
.fast_disp8:
    mov al, [es:bp]
    inc bp
    cbw
    xor bx, bx
    test ax, ax
    jns .fast_add_disp8
    dec bx
.fast_add_disp8:
    add dx, ax
    adc cx, bx
.fast_complete:
    mov ax, dx
    mov dx, cx
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    clc
    ret
%else
    mov word [v2_modrm_offset], 0
    mov word [v2_modrm_offset+2], 0
    mov byte [v2_ea32_displacement], 0
    mov al, [v2_modrm]
    and al, 7
    mov [v2_ea32_base], al
    cmp al, 4
    jne .base
    V2_FETCH8 .failed
    mov [v2_ea32_sib], al
    and al, 7
    mov [v2_ea32_base], al
    mov al, [v2_ea32_sib]
    shr al, 1
    shr al, 1
    shr al, 1
    and al, 7
    cmp al, 4
    je .base
    xor bx, bx
    mov bl, al
    shl bx, 1
    shl bx, 1
    mov ax, [v2_regs+bx]
    mov dx, [v2_regs+bx+2]
    mov cl, [v2_ea32_sib]
    and cl, 0c0h
    cmp cl, 40h
    jb .index
    shl ax, 1
    rcl dx, 1
    cmp cl, 80h
    jb .index
    shl ax, 1
    rcl dx, 1
    cmp cl, 0c0h
    jb .index
    shl ax, 1
    rcl dx, 1
.index:
    mov [v2_modrm_offset], ax
    mov [v2_modrm_offset+2], dx
.base:
    mov al, [v2_modrm]
    and al, 0c0h
    cmp al, 0
    jne .base_present
    cmp byte [v2_ea32_base], 5
    jne .base_present
    mov byte [v2_ea32_displacement], 1
    jmp .displacement
.base_present:
    xor bx, bx
    mov bl, [v2_ea32_base]
    cmp byte [v2_segment_override], 0
    jne .add_base
    cmp bl, 4
    je .stack
    cmp bl, 5
    jne .add_base
.stack:
    mov byte [v2_data_segment], 2
.add_base:
    shl bx, 1
    shl bx, 1
    mov ax, [v2_regs+bx]
    mov dx, [v2_regs+bx+2]
    add [v2_modrm_offset], ax
    adc [v2_modrm_offset+2], dx
.displacement:
    mov al, [v2_modrm]
    and al, 0c0h
    cmp al, 40h
    je .disp8
    cmp al, 80h
    je .disp32
    cmp byte [v2_ea32_displacement], 0
    je .complete
.disp32:
    V2_FETCH8 .failed
    mov [v2_immediate], al
    V2_FETCH8 .failed
    mov [v2_immediate+1], al
    V2_FETCH8 .failed
    mov [v2_immediate+2], al
    V2_FETCH8 .failed
    mov ah, al
    mov al, [v2_immediate+2]
    mov dx, ax
    mov ax, [v2_immediate]
    jmp .add_displacement
.disp8:
    V2_FETCH8 .failed
    cbw
    cwd
.add_displacement:
    add [v2_modrm_offset], ax
    adc [v2_modrm_offset+2], dx
.complete:
    mov ax, [v2_modrm_offset]
    mov dx, [v2_modrm_offset+2]
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    clc
    ret
.failed:
    stc
    ret
%endif
%ifndef V2_CHECKED_COPY
section .bss
v2_ea32_base resb 1
v2_ea32_sib resb 1
v2_ea32_displacement resb 1
%endif ; shared native data
