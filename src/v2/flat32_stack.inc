; Flat-CS32 scalar SS32 stack and near-control hits.
; A full four-byte interval is proved before access or CPU publication.
; SS16, prefixes, crossed/missing proofs and all far/privilege forms stay checked.
; DX=countdown,ES:SI=code; no guest FLAGS change for these instructions.
section .text
v2_flat32_stack_register:
    mov cl, al
    mov byte [v2_tight_memory_length], 1
    test byte [v2_segment_attributes+2], 40h
    jz v2_flat32_stack_miss
    mov di, [v2_regs+16]
    mov ax, [v2_regs+18]
    cmp cl, 58h
    jae .pop
    sub di, 4
    sbb ax, 0
    V2_SCALAR_LAST bp,5
    call v2_flat32_stack_select
    jc v2_flat32_stack_miss
    xor bx, bx
    mov bl, cl
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    mov ax, [bp]                    ; PUSHESP captures the old pointer
    mov cx, [bp+2]
    jmp v2_flat32_stack_store
.pop:
    V2_SCALAR_LAST bp,4
    call v2_flat32_stack_select
    jc v2_flat32_stack_miss
    xor bx, bx
    mov bl, cl
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    mov ax, [es:di]
    mov cx, [es:di+2]
    add word [v2_regs+16], 4
    adc word [v2_regs+18], 0
    mov [bp], ax                    ; POPESP overwrites that increment
    mov [bp+2], cx
    jmp v2_flat32_stack_finish

v2_flat32_stack_immediate:
    mov cl, al
    mov byte [v2_tight_memory_length], 2
    es lodsb
    cmp cl, 6ah
    jne .wide
    cbw
    mov [v2_operand_value], ax
    xor cx, cx
    test ax, 8000h
    jz .value
    dec cx
    jmp .value
.wide:
    mov [v2_operand_value], al
    es lodsb
    mov [v2_operand_value+1], al
    es lodsw
    mov cx, ax
    mov byte [v2_tight_memory_length], 5
.value:
    mov [v2_operand_value+2], cx
    test byte [v2_segment_attributes+2], 40h
    jz v2_flat32_stack_miss
    mov di, [v2_regs+16]
    mov ax, [v2_regs+18]
    sub di, 4
    sbb ax, 0
    V2_SCALAR_LAST bp,5
    call v2_flat32_stack_select
    jc v2_flat32_stack_miss
    mov ax, [v2_operand_value]
    mov cx, [v2_operand_value+2]
v2_flat32_stack_store:
    mov [es:di], ax
    mov [es:di+2], cx
    sub word [v2_regs+16], 4
    sbb word [v2_regs+18], 0
    V2_TIGHT_WRITTEN v2_flat32_stack_finish,0
v2_flat32_stack_finish:
    mov es, [v2_direct_frame]
    jmp v2_tight_retire_2100

v2_flat32_stack_select:
v2_flat32_stack_proof:
    cmp word [bp+SC_FRAME], 0
    je .miss
    sub di, [bp+SC_FIRST]
    sbb ax, [bp+SC_FIRST+2]
    jnz .miss
    mov bx, di
    add bx, 3
    jc .miss
.end:
    cmp bx, [bp+SC_SPAN]
    ja .miss
    add di, [bp+SC_OFFSET]
    mov [v2_tight_memory_memo], bp
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    mov es, [bp+SC_FRAME]
    clc
    ret
.miss:
    stc
    ret
v2_flat32_stack_miss:
    xor ax, ax
    mov al, [v2_tight_memory_length]
    sub si, ax
    mov es, [v2_direct_frame]
    jmp v2_flat32_jump_v2_tight_fallback_cursor

v2_flat32_stack_call:
    es lodsw
    mov cx, ax
    es lodsw
    mov bx, ax
    mov ax, si
    add ax, [v2_tight_ip_bias]
    mov di, [v2_tight_ip_bias+2]
    adc di, 0
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], di
    add ax, cx
    adc di, bx
    mov [v2_stack_target], ax
    mov [v2_stack_target+2], di
    mov byte [v2_tight_memory_length], 5
    test byte [v2_segment_attributes+2], 40h
    jz v2_flat32_stack_miss
    mov di, [v2_regs+16]
    mov ax, [v2_regs+18]
    sub di, 4
    sbb ax, 0
    V2_SCALAR_LAST bp,5
    call v2_flat32_stack_select
    jc v2_flat32_stack_miss
    mov ax, [v2_operand_value]
    mov cx, [v2_operand_value+2]
    mov [es:di], ax
    mov [es:di+2], cx
    sub word [v2_regs+16], 4
    sbb word [v2_regs+18], 0
    V2_TIGHT_WRITTEN v2_flat32_stack_call_committed,0
v2_flat32_stack_call_committed:
    mov di, [v2_stack_target]
    mov bx, [v2_stack_target+2]
    mov es, [v2_direct_frame]
    jmp v2_flat32_branch_absolute

v2_flat32_stack_return:
    mov byte [v2_tight_memory_length], 1
    mov word [v2_stack_adjust], 0
    cmp al, 0c2h
    jne .read
    es lodsw
    mov [v2_stack_adjust], ax
    mov byte [v2_tight_memory_length], 3
.read:
    test byte [v2_segment_attributes+2], 40h
    jz v2_flat32_stack_miss
    mov di, [v2_regs+16]
    mov ax, [v2_regs+18]
    V2_SCALAR_LAST bp,4
    call v2_flat32_stack_select
    jc v2_flat32_stack_miss
    mov ax, [es:di]
    mov bx, [es:di+2]
    mov di, ax
    xor cx, cx
    mov ax, [v2_stack_adjust]
    add ax, 4
    adc cx, 0                     ; imm16=FFFF discards65535,not minus1
    add [v2_regs+16], ax
    adc [v2_regs+18], cx
    mov es, [v2_direct_frame]
    jmp v2_flat32_branch_absolute

; Prefixless FF/2, /4 and /6 in the proved flat-CS32/CPL0 lane. The existing
; EA decoder supplies a complete read proof (FF has the read-direction bit).
; Snapshot the full target BEFORE touching an aliased destination stack slot.
; All misses rewind the first opcode without architectural mutation. SS16,
; source/stack crossings and missing proofs keep the ordered checked route.
; stack_adjust is otherwise RET-only scratch; here it holds the FF group.
v2_flat32_indirect:
    mov [v2_flat32_memory_start], si
    dec word [v2_flat32_memory_start]
    es lodsb
    mov bx, ax
    and bx, 38h
    cmp bx, 8
    ja .transfer
    mov word [v2_flat32_form_override], -1
    mov word [v2_flat32_form_esp_adjust], 0
    mov byte [v2_flat32_form_word], 0
    jmp v2_flat32_form_incdec_rm
.transfer:
    cmp bx, 10h
    je .kind
    cmp bx, 20h
    je .kind
    cmp bx, 30h
    jne v2_flat32_indirect_miss
.kind:
    mov [v2_stack_adjust], bx
    mov cl, 0ffh
    cmp al, 0c0h
    jb .memory
    mov byte [v2_tight_memory_length], 2
    and ax, 7
    shl ax, 1
    mov bx, ax
    mov bp, [v2_tight_gpr16+bx]
    mov ax, [bp]
    mov bx, [bp+2]
    jmp v2_flat32_indirect_target
.memory:
    jmp v2_flat32_memory_decoded
v2_flat32_indirect_memory_ready:
    V2_MEMORY_FRAME
    mov ax, [es:di]
    mov bx, [es:di+2]
v2_flat32_indirect_target:
    mov [v2_stack_target], ax
    mov [v2_stack_target+2], bx
    cmp word [v2_stack_adjust], 20h
    je v2_flat32_indirect_committed ; JMP has no stack-address-size restriction
    test byte [v2_segment_attributes+2], 40h
    jz v2_flat32_indirect_miss
    cmp word [v2_stack_adjust], 30h
    je v2_flat32_indirect_push
    mov ax, si
    add ax, [v2_tight_ip_bias]
    mov cx, [v2_tight_ip_bias+2]
    adc cx, 0
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], cx
    mov di, [v2_regs+16]
    mov ax, [v2_regs+18]
    sub di, 4
    sbb ax, 0
    V2_SCALAR_LAST bp,5
    call v2_flat32_stack_select
    jc v2_flat32_indirect_miss
    mov ax, [v2_operand_value]
    mov cx, [v2_operand_value+2]
    mov [es:di], ax
    mov [es:di+2], cx
    sub word [v2_regs+16], 4
    sbb word [v2_regs+18], 0
    V2_TIGHT_WRITTEN v2_flat32_indirect_committed,0
v2_flat32_indirect_push:
    mov di, [v2_regs+16]
    mov ax, [v2_regs+18]
    sub di, 4
    sbb ax, 0
    V2_SCALAR_LAST bp,5
    call v2_flat32_stack_select
    jc v2_flat32_indirect_miss
    mov ax, [v2_stack_target]
    mov cx, [v2_stack_target+2]
v2_flat32_indirect_push_store:
    jmp v2_flat32_stack_store
v2_flat32_indirect_committed:
    mov di, [v2_stack_target]
    mov bx, [v2_stack_target+2]
    mov es, [v2_direct_frame]
    jmp v2_flat32_branch_absolute
v2_flat32_indirect_miss:
    mov si, [v2_flat32_memory_start]
    mov es, [v2_direct_frame]
    jmp v2_flat32_jump_v2_tight_fallback_cursor

; PUSHAD/POPAD share the SS32 interval proof. The whole 32-byte run must
; be ordinary RAM in one current frame, even though POPAD skips saved ESP.
; On a miss, leave both state and access order to the existing checked path.
v2_flat32_stack_group:
    mov byte [v2_tight_memory_length], 1
    test byte [v2_segment_attributes+2], 40h
    jz v2_flat32_stack_miss
    mov cl, al
    mov di, [v2_regs+16]
    mov ax, [v2_regs+18]
    cmp cl, 61h
    je .pop_proof
    sub di, 32
    sbb ax, 0
    V2_SCALAR_LAST bp,5
    jmp .proof
.pop_proof:
    V2_SCALAR_LAST bp,4
.proof:
    cmp word [bp+SC_FRAME], 0
    je v2_flat32_stack_miss
    sub di, [bp+SC_FIRST]
    sbb ax, [bp+SC_FIRST+2]
    jnz v2_flat32_stack_miss
    mov bx, di
    add bx, 31
    jc v2_flat32_stack_miss
    cmp bx, [bp+SC_SPAN]
    ja v2_flat32_stack_miss
    add di, [bp+SC_OFFSET]
    mov [v2_tight_memory_memo], bp
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    mov es, [bp+SC_FRAME]
    cmp cl, 61h
    je .pop
    ; Match the checked route's low-to-high byte publication, preserving
    ; the original ESP in the tuple before publishing the new pointer.
.push:
%assign SLOT 0
%rep 8
    mov ax, [v2_regs+4*(7-SLOT)]
    mov [es:di+4*SLOT], ax
    mov ax, [v2_regs+4*(7-SLOT)+2]
    mov [es:di+4*SLOT+2], ax
%assign SLOT SLOT+1
%endrep
    sub word [v2_regs+16], 32
    sbb word [v2_regs+18], 0
    V2_TIGHT_WRITTEN v2_flat32_stack_finish,1
.pop:
%assign SLOT 0
%rep 8
%if SLOT != 3
    mov ax, [es:di+SLOT*4]
    mov [v2_regs+(7-SLOT)*4], ax
    mov ax, [es:di+SLOT*4+2]
    mov [v2_regs+(7-SLOT)*4+2], ax
%endif
%assign SLOT SLOT+1
%endrep
    add word [v2_regs+16], 32
    adc word [v2_regs+18], 0
    jmp v2_flat32_stack_finish
