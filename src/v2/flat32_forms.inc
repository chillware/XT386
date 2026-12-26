; Decode an address-size-32 memory ModR/M at CH. SI starts after ModR/M.
; Return AX:DI offset, BX default segment ordinal, SI after SIB/displacement.
; No memory operand or architectural state is touched. CL and DX survive.
; The caller records whether POP r/m uses post-pop ESP in the base slot.
v2_flat32_form_ea:
    push cx
    push dx
    xor dx, dx                    ; DH = scaled index present, DL = needs disp32
    xor bx, bx
    mov bl, ch
    and bx, 7
    cmp bl, 4
    jne .base
    es lodsb
    mov [v2_flat32_form_sib], al
    mov bl, al
    and bx, 7
    mov dh, al
    and dh, 38h
    cmp dh, 20h
    je .no_index
    mov dh, 1
    jmp .base
.no_index:
    xor dh, dh
.base:
    mov word [v2_flat32_form_default], 3
    xor di, di
    xor ax, ax
    cmp bl, 5
    jne .has_base
    test ch, 0c0h
    jnz .stack_base
    inc dl                        ; no base, mandatory disp32
    jmp .index
.has_base:
    cmp bl, 4
    jne .read_base
.stack_base:
    mov word [v2_flat32_form_default], 2
.read_base:
    shl bx, 1
    shl bx, 1
    mov di, [v2_regs+bx]
    mov ax, [v2_regs+bx+2]
    cmp bl, 16
    jne .index
    add di, [v2_flat32_form_esp_adjust]
    adc ax, 0
.index:
    test dh, dh
    jz .displacement
    push ax
    push di
    mov bl, [v2_flat32_form_sib]
    and bx, 38h
    shr bx, 1
    mov di, [v2_regs+bx]
    mov ax, [v2_regs+bx+2]
    mov bl, [v2_flat32_form_sib]
    and bl, 0c0h
    jz .scaled
.scale:
    shl di, 1
    rcl ax, 1
    sub bl, 40h
    jnz .scale
.scaled:
    pop bx
    add di, bx
    pop bx
    adc ax, bx
.displacement:
    test dl, dl
    jnz .disp32
    test ch, 0c0h
    jz .done
    test ch, 80h
    jnz .disp32
    mov bp, ax
    es lodsb
    cbw
    cwd
    add di, ax
    mov ax, bp
    adc ax, dx
    jmp .done
.disp32:
    mov bp, ax
    es lodsw
    add di, ax
    es lodsw
    adc ax, bp
.done:
    mov bx, [v2_flat32_form_default]
    pop dx
    pop cx
    ret

; AL=ModR/M, CL=internal memory-access tag, action and actual width selected.
; Register and proved-memory cases share ES:DI for the operand. Only original
; code ES:SI is used to read an immediate. A miss rewinds to the first prefix.
v2_flat32_form_operand:
    mov [v2_flat32_form_modrm], al
    mov ch, al
    cmp al, 0c0h
    jb .memory
    mov byte [v2_flat32_form_memory], 0
    xor bx, bx
    mov bl, al
    and bl, 7
    shl bx, 1
    cmp byte [v2_flat32_form_width], 1
    je .byte_register
    mov di, [v2_tight_gpr16+bx]
    jmp .register
.byte_register:
    mov di, [v2_tight_gpr8+bx]
.register:
    mov ax, si
    sub ax, [v2_flat32_memory_start]
    mov [v2_tight_memory_length], al
    push ds
    pop es
    jmp word [v2_flat32_form_action]
.memory:
    mov byte [v2_flat32_form_memory], 1
    call v2_flat32_form_ea
v2_flat32_form_segment:
    cmp word [v2_flat32_form_override], -1
    je .default
    mov bx, [v2_flat32_form_override]
.default:
    shl bx, 1
    mov bx, [v2_flat32_form_slots+bx]
    mov [v2_flat32_memory_segment], bx
    jmp v2_flat32_memory_decoded.ready_ea

v2_flat32_form_frame:
    V2_MEMORY_FRAME
    jmp word [v2_flat32_form_action]

v2_flat32_form_written:
    cmp byte [v2_flat32_form_memory], 0
    je v2_flat32_memory_finish
    jmp v2_flat32_memory_written

; The register field is the 32-bit destination for MOVZX, MOVSX and IMUL.
v2_flat32_form_destination:
    xor bx, bx
    mov bl, [v2_flat32_form_modrm]
    and bl, 38h
    shr bx, 1
    ret

v2_flat32_form_extend:
    mov byte [v2_flat32_form_width], 1
    mov cl, 0e2h
    test al, 1
    jz .decode
    inc byte [v2_flat32_form_width]
    inc cl                      ; a four-byte interval also proves a word
.decode:
    mov word [v2_flat32_form_action], .source
    es lodsb
    jmp v2_flat32_form_operand
.source:
    xor ax, ax
    cmp byte [v2_flat32_form_width], 1
    jne .word
    mov al, [es:di]
    test byte [v2_flat32_form_opcode], 8
    jz .high
    cbw
    jmp .high
.word:
    mov ax, [es:di]
.high:
    xor cx, cx
    test byte [v2_flat32_form_opcode], 8
    jz .write
    test ax, 8000h
    jz .write
    dec cx
.write:
    call v2_flat32_form_destination
    mov [v2_regs+bx], ax
    cmp byte [v2_flat32_form_word], 0
    jne v2_flat32_memory_finish
    mov [v2_regs+bx+2], cx
    jmp v2_flat32_memory_finish

v2_flat32_form_setcc:
    and al, 0fh
    mov [v2_condition], al
    mov word [v2_flat32_form_action], .write
    mov cl, 0e0h
    mov byte [v2_flat32_form_width], 1
    es lodsb
    jmp v2_flat32_form_operand
.write:
    push dx
    V2_FLAT32_CALL v2_complex_condition_true
    mov [es:di], dl
    pop dx
    jmp v2_flat32_form_written

v2_flat32_form_pop_memory:
    test byte [v2_segment_attributes+2], 40h
    jz v2_flat32_memory_decoded.miss
    es lodsb
    cmp al, 0c0h
    jae v2_flat32_memory_decoded.miss
    test al, 38h
    jnz v2_flat32_memory_decoded.miss
    mov word [v2_flat32_form_esp_adjust], 4
    mov byte [v2_flat32_form_width], 4
    mov cl, 0e1h
    mov word [v2_flat32_form_action], .destination
    jmp v2_flat32_form_operand
.destination:
    push word [v2_tight_memory_memo]
    push di
    V2_SCALAR_LAST bp,4
    mov ax, [v2_regs+18]
    mov di, [v2_regs+16]
    call v2_flat32_stack_select
    jc .stack_miss
    mov ax, [es:di]
    mov cx, [es:di+2]
    pop di
    pop word [v2_tight_memory_memo]
    V2_MEMORY_FRAME
    mov [es:di], ax
    mov [es:di+2], cx
    add word [v2_regs+16], 4
    adc word [v2_regs+18], 0
    jmp v2_flat32_memory_written
.stack_miss:
    pop di
    pop word [v2_tight_memory_memo]
    jmp v2_flat32_memory_decoded.miss

v2_flat32_form_shift:
    mov [v2_flat32_form_opcode], al
    mov word [v2_flat32_form_action], .operand
    and al, 1
    mov cl, al
    or cl, 0e0h
    mov byte [v2_flat32_form_width], 1
    test al, al
    jz .modrm
    mov byte [v2_flat32_form_width], 4
    cmp byte [v2_flat32_form_word], 0
    je .modrm
    mov byte [v2_flat32_form_width], 2
.modrm:
    es lodsb
    mov ah, al
    and ah, 38h
    cmp ah, 30h
    je v2_flat32_memory_decoded.miss
    mov [v2_shift_kind], ah
    jmp v2_flat32_form_operand
.operand:
    mov al, [v2_flat32_form_opcode]
    cmp al, 0d2h
    jae .cl
    cmp al, 0d0h
    jae .one
    push es
    mov es, [v2_direct_frame]
    es lodsb
    pop es
    inc byte [v2_tight_memory_length]
    jmp .count
.cl:
    mov al, [v2_regs+4]
    jmp .count
.one:
    mov al, 1
.count:
    and al, 31
    jz v2_flat32_memory_finish
    mov [v2_shift_count], al
    mov al, [v2_flat32_form_width]
    mov [v2_operand_width], al
    push dx
    push si
    push di
    xor dx, dx
    cmp al, 1
    jne .wide
    xor ax, ax
    mov al, [es:di]
    jmp .compute
.wide:
    mov ax, [es:di]
    cmp byte [v2_flat32_form_width], 4
    jne .compute
    mov dx, [es:di+2]
.compute:
    V2_FLAT32_CALL v2_complex_shift_compute
    pop di
    pop si
    cmp byte [v2_flat32_form_width], 1
    jne .store_wide
    mov [es:di], al
    jmp .stored
.store_wide:
    mov [es:di], ax
    cmp byte [v2_flat32_form_width], 4
    jne .stored
    mov [es:di+2], dx
.stored:
    pop dx
    jmp v2_flat32_form_written

section .data
v2_flat32_form_action dw 0
v2_flat32_form_override dw 0
v2_flat32_form_default dw 0
v2_flat32_form_esp_adjust dw 0
v2_flat32_form_sib db 0
v2_flat32_form_opcode db 0
v2_flat32_form_modrm db 0
v2_flat32_form_memory db 0
v2_flat32_form_width db 0
v2_flat32_form_slots:
%assign FORM_SEGMENT 0
%rep 6
%if V2_SCALAR_PAGES > 1
    dw v2_scalar_current + FORM_SEGMENT*4
%else
    dw v2_scalar_banks + FORM_SEGMENT*2*V2_SCALAR_META_BYTES
%endif
%assign FORM_SEGMENT FORM_SEGMENT+1
%endrep
section .text
