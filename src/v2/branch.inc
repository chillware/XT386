; Conditions read stored guest FLAGS; native address arithmetic cannot change
; them. Decode all displacement bytes before deciding whether a target is used.
section .text
v2_conditional_short:
    mov al, [v2_opcode]
    and al, 15
    mov [v2_condition], al
    mov al, [v2_operand32]
    mov [v2_branch32], al
    V2_FETCH8 v2_step_return
    cbw
    mov [v2_displacement], ax
    cwd
    mov [v2_displacement+2], dx
    jmp v2_conditional_apply
v2_escape:
    V2_FETCH8 v2_step_return
    cmp al, 0
    je v2_system_group
    cmp al, 1
    je v2_smsw
    cmp al, 2
    je v2_descriptor_query
    cmp al, 3
    je v2_descriptor_query
    cmp al, 6
    je v2_clts
    cmp al, 20h
    je v2_control_register
    cmp al, 22h
    je v2_control_register
    cmp al, 21h
    je v2_debug_register
    cmp al, 23h
    je v2_debug_register
    cmp al, 0a3h
    je v2_bit
    cmp al, 0abh
    je v2_bit
    cmp al, 0b3h
    je v2_bit
    cmp al, 0bbh
    je v2_bit
    cmp al, 0bah
    je v2_bit
    cmp al, 0bch
    je v2_bit_scan
    cmp al, 0bdh
    je v2_bit_scan
    cmp al, 0afh
    je v2_imul_explicit
    cmp al, 0a0h
    je v2_stack_segment_extended
    cmp al, 0a1h
    je v2_stack_segment_extended
    cmp al, 0a8h
    je v2_stack_segment_extended
    cmp al, 0a9h
    je v2_stack_segment_extended
    cmp al, 0b2h
    je v2_pointer_legacy
    cmp al, 0b4h
    je v2_pointer_legacy
    cmp al, 0b5h
    je v2_pointer_legacy
    cmp al, 0b6h
    je v2_extend_move
    cmp al, 0b7h
    je v2_extend_move
    cmp al, 0beh
    je v2_extend_move
    cmp al, 0bfh
    je v2_extend_move
    cmp al, 80h
    jb .unassigned
    cmp al, 8fh
    ja .above_jcc
    and al, 15
    mov [v2_condition], al
    mov al, [v2_operand32]
    mov [v2_branch32], al
    V2_FETCH8 v2_step_return
    mov [v2_displacement], al
    V2_FETCH8 v2_step_return
    mov [v2_displacement+1], al
    cmp byte [v2_branch32], 0
    je v2_conditional_apply
    V2_FETCH8 v2_step_return
    mov [v2_displacement+2], al
    V2_FETCH8 v2_step_return
    mov [v2_displacement+3], al
    jmp v2_conditional_apply
.above_jcc:
    cmp al, 9fh
    ja .unassigned
    ; SETcc always writes one byte. Resolve the complete destination
    ; before the store, including when the condition is false.
    and al, 15
    mov [v2_condition], al
    mov byte [v2_operand_width], 1
    call v2_modrm_decode
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je .setcc_register
    mov byte [v2_operand_write], 2
    call v2_scalar_prepare
    jc v2_step_return
    call v2_condition_true
    mov al, dl
    call v2_scalar_write
    jmp v2_retire
.setcc_register:
    call v2_condition_true
    mov al, dl
    mov bx, [v2_modrm_rm_pointer]
    call v2_write_register
    jmp v2_retire
.unassigned:
    mov ah, al
    and ah, 0f6h               ; A4/A5 and AC/AD only
    cmp ah, 0a4h
    je v2_double_shift
    jmp v2_reserved_escape
v2_reserved_escape:
    xor bx, bx
    mov bl, al
    cmp byte [v2_valid_0f+bx], 0
    jne v2_mode_frontier          ; valid/unclassified,NOT a proven UD opcode
    jmp v2_invalid_opcode
; ARPL always operates on selector words. Check memory as read/modify/write
; before publishing either ZF or the new selector.
v2_arpl_mode:
%ifdef V2_COMPLEX_COPY
    jmp v2_use_checked
%else
    test word [v2_cr0], 1
    jz v2_invalid_opcode
    test word [v2_eflags+2], 2
    jnz v2_invalid_opcode
    mov byte [v2_operand_width], 2
    call v2_modrm_decode
    jc v2_step_return
    mov bx, [v2_modrm_rm_pointer]
    cmp byte [v2_modrm_memory], 0
    je .register
    mov byte [v2_operand_write], 1
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    jmp .compare
.register:
    mov ax, [v2_regs+bx]
.compare:
    mov bx, [v2_modrm_reg_pointer]
    mov cl, [v2_regs+bx]
    and cl, 3
    mov dl, al
    and dl, 3
    and byte [v2_eflags], 0bfh
    cmp dl, cl
    jae v2_retire
    or byte [v2_eflags], 40h
    and al, 0fch
    or al, cl
    cmp byte [v2_modrm_memory], 0
    je .store_reg
    mov [v2_operand_value], ax
    call v2_operand_store
    jmp v2_retire
.store_reg:
    mov bx, [v2_modrm_rm_pointer]
    mov [v2_regs+bx], ax
    jmp v2_retire
%endif
v2_invalid_opcode:
%ifdef V2_COMPLEX_COPY
    jmp v2_use_checked           ; cold entry/real frame lives in careful CS
%else
    test word [v2_cr0], 1
    jnz .protected_UD
    mov byte [v2_event_external], 2
    mov byte [v2_operand32], 0    ; faulting66 never changes a real fault frame
    mov word [v2_event_vector_index], 6*4
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    jmp v2_event_entry
.protected_UD:
    mov al, 6
    xor dx, dx
    call v2_pm_fault
    jmp v2_step_return           ; only deliver after native helper unwind
%endif
v2_conditional_apply:
    call v2_decode_next_ip
    call v2_condition_true
    or dl, dl
    jz v2_retire_ready
    mov ax, [v2_displacement]
    xor dx, dx
    cmp byte [v2_branch32], 0
    je .word
    mov dx, [v2_displacement+2]
    add dx, [v2_decode_ip+2]
.word:
    add ax, [v2_decode_ip]
    adc dx, 0
    cmp byte [v2_branch32], 0
    jne .target
    xor dx, dx
.target:
    jmp v2_branch_target

v2_condition_true:
    xor bx, bx
    mov bl, [v2_condition]
    and bl, 0eh
    mov ax, [v2_eflags]
    jmp [v2_conditions+bx]
v2_condition_o:
    and ax, 0800h
    jmp v2_condition_value
v2_condition_c:
    and ax, 1
    jmp v2_condition_value
v2_condition_z:
    and ax, 40h
    jmp v2_condition_value
v2_condition_be:
    and ax, 41h
    jmp v2_condition_value
v2_condition_s:
    and ax, 80h
    jmp v2_condition_value
v2_condition_p:
    and ax, 4
    jmp v2_condition_value
v2_condition_le:
    mov cx, ax
    and cx, 40h
    jmp v2_condition_signed
v2_condition_l:
    xor cx, cx
v2_condition_signed:
    mov dx, ax
    shr dx, 1
    shr dx, 1
    shr dx, 1
    shr dx, 1
    xor ax, dx
    and ax, 80h
    or ax, cx
v2_condition_value:
    xor dx, dx
    or ax, ax
    jz .zero
    inc dx
.zero:
    mov al, [v2_condition]
    and al, 1
    xor dl, al
    ret

v2_loop:
    V2_FETCH8 v2_step_return
    cbw
    mov [v2_displacement], ax
    call v2_decode_next_ip
    mov ax, [v2_regs+4]
    mov dx, [v2_regs+6]
    cmp byte [v2_opcode], 0e3h
    je .test_count
    sub ax, 1
    cmp byte [v2_address32], 0
    je .test_count
    ; CMP above destroys borrow; use the low resultFFFF to propagate it.
    cmp ax, 0ffffh
    jne .test_count
    sub dx, 1
.test_count:
    mov [v2_loop_count], ax
    mov [v2_loop_count+2], dx
    cmp byte [v2_address32], 0
    je .selected
    or ax, dx
.selected:
    cmp byte [v2_opcode], 0e3h
    je .jcxz
    or ax, ax
    jz .untaken
    cmp byte [v2_opcode], 0e2h
    je .taken
    test word [v2_eflags], 40h
    jz .zf_zero
    cmp byte [v2_opcode], 0e1h
    je .taken
    jmp .untaken
.zf_zero:
    cmp byte [v2_opcode], 0e0h
    je .taken
    jmp .untaken
.jcxz:
    or ax, ax
    jnz .untaken
.taken:
    mov ax, [v2_displacement]
    cwd
    add ax, [v2_decode_ip]
    adc dx, [v2_decode_ip+2]
    cmp byte [v2_operand32], 0
    jne .wide_target
    xor dx, dx
.wide_target:
    call V2_CHECK_CS
    jc v2_step_return
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    mov word [v2_buffer_safe_end], v2_fetch_window-1
.untaken:
    cmp byte [v2_opcode], 0e3h
    je v2_retire_ready
    mov ax, [v2_loop_count]
    mov [v2_regs+4], ax
    cmp byte [v2_address32], 0
    je v2_retire_ready
    mov ax, [v2_loop_count+2]
    mov [v2_regs+6], ax
    jmp v2_retire_ready

section .data
v2_conditions dw v2_condition_o,v2_condition_c,v2_condition_z,v2_condition_be
dw v2_condition_s,v2_condition_p,v2_condition_l,v2_condition_le
%ifndef V2_CHECKED_COPY
section .bss
v2_condition resb 1
v2_branch32 resb 1
v2_displacement resd 1
v2_loop_count resd 1
%endif ; shared native data

%ifndef V2_CHECKED_COPY
section .data
; Intel386 AppendixA plus conservative source-gap exclusions. A blank cell
; alone is not proof about undocumented silicon. 07/10..13 stay stopped,
; as do the old primary82/D6/F1 paths. Never invent their exception behavior.
v2_valid_0f:
%assign U 0
%rep 256
%if U = 0 || U = 1 || U = 2 || U = 3 || U = 6 || U = 7 || (U >= 10h && U <= 13h) || (U >= 20h && U <= 24h) || U = 26h || (U >= 80h && U <= 9fh) || U = 0a0h || U = 0a1h || (U >= 0a3h && U <= 0a5h) || U = 0a8h || U = 0a9h || (U >= 0abh && U <= 0adh) || U = 0afh || (U >= 0b2h && U <= 0b7h) || (U >= 0bah && U <= 0bfh)
 db 1
%else
 db 0
%endif
%assign U U+1
%endrep
section .text
%endif
