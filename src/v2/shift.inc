; Group2, checked real-mode scalar domain. Native8086 word
; pairs. Logical/arithmetic dword shifts move whole words where possible;
; rotates retain bounded single-bit steps. No guest FLAGS loaded into host FLAGS.
; Whole destination preparation precedes imm8 even for count0; final fetch
; can evict a frame, so reacquire before value read and architectural commit.
section .text
v2_shift:
    mov byte [v2_operand_width], 1
    test byte [v2_opcode], 1
    jz .width
    mov byte [v2_operand_width], 2
    cmp byte [v2_operand32], 0
    je .width
    mov byte [v2_operand_width], 4
.width:
    V2_FETCH8 v2_step_return
    mov [v2_modrm], al
    and al, 38h
    cmp al, 30h
    je v2_mode_frontier           ; /6 before excluded EA/SIB/data/immediate
    mov [v2_shift_kind], al
    call v2_modrm_after_byte
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je .count
    mov byte [v2_operand_write], 4
    call v2_operand_ready
    jc v2_step_return
.count:
    mov al, [v2_regs+4]           ; snapshot original guest CL, not native CX
    cmp byte [v2_opcode], 0d2h
    jae .masked
    mov al, 1
    cmp byte [v2_opcode], 0d0h
    jae .masked
    V2_RESUME_FETCH v2_step_return ; only C0/C1 actually fetch another code byte
    V2_FETCH8 v2_step_return
.masked:
    and al, 31
    mov [v2_shift_count], al
    jz v2_retire
    cmp byte [v2_modrm_memory], 0
    je .register
    call v2_operand_ready.first
    jc v2_step_return
    call v2_operand_read
    jmp .value
.register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.value:
    call v2_shift_compute
    cmp byte [v2_modrm_memory], 0
    je .write_register
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    call v2_operand_store
    jmp v2_retire
.write_register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_write_register
    jmp v2_retire

; SHLD/SHRD share the checked scalar span and the frozen v1 count policy.
; Preflight the whole destination before decoding the immediate, even for
; a masked zero or an undefined word count that preserves the destination.
v2_double_shift:
    mov [v2_shift_kind], al
    call v2_data_width
    call v2_modrm_decode
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je .count
    mov byte [v2_operand_write], 4
    call v2_operand_ready
    jc v2_step_return
.count:
    mov al, [v2_regs+4]
    test byte [v2_shift_kind], 1
    jnz .masked
    V2_RESUME_FETCH v2_step_return
    V2_FETCH8 v2_step_return
.masked:
    and al, 31
    jz v2_retire
    cmp byte [v2_operand_width], 4
    je .capture
    cmp al, 16
    ja v2_retire
.capture:
    mov [v2_shift_count], al
    mov bx, [v2_modrm_reg_pointer]
    call v2_read_register
    mov [v2_group_right], ax
    mov [v2_group_right+2], dx
    cmp byte [v2_modrm_memory], 0
    je .register
    call v2_operand_ready.first
    jc v2_step_return
    call v2_operand_read
    jmp .value
.register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.value:
%define V2_SHIFT_SIGN_WORD v2_shift_top
%include "src/v2/double_shift_value.inc"
%undef V2_SHIFT_SIGN_WORD
    mov byte [v2_alu_no_write], 0
    mov cl, [v2_operand_width]
    mov [v2_alu_width], cl
    mov cl, [v2_modrm_memory]
    mov [v2_alu_memory_destination], cl
    mov cx, [v2_modrm_rm_pointer]
    mov [v2_alu_destination], cx
    jmp v2_alu_publish

; Native word-pair arithmetic only. AX:DX and guest FLAGS are the outputs.
; Leaves BP and the decoder's code segment intact for either caller.
v2_shift_compute:
    mov bx, [v2_eflags]
    and bl, 1
    mov [v2_shift_cf], bl
    mov byte [v2_shift_old_sign], 0
    call v2_shift_top
    test bx, 8000h
    jz .steps
    mov byte [v2_shift_old_sign], 1
.steps:
    xor cx, cx
    mov cl, [v2_shift_count]
    cmp byte [v2_operand_width], 4
    jne .bit
    cmp byte [v2_shift_kind], 20h
    jae .dword_shift            ; /6 was rejected before operand access
.bit:
    xor bx, bx
    mov bl, [v2_shift_kind]
    shr bx, 1
    shr bx, 1
    jmp word [v2_shift_table+bx]
.result:
    xor si, si                   ; changed-FLAGS mask
    xor di, di                   ; defined computed FLAGS
    cmp byte [v2_shift_kind], 20h
    jb .carry
    mov si, 0c4h                 ; SF/ZF/PF; undefined AF stays unchanged
    test al, al
    pushf
    pop bx
    and bx, 4
    mov di, bx
    mov bx, ax
    cmp byte [v2_operand_width], 1
    jne .wide_zero
    and bx, 0ffh
    jmp .zero
.wide_zero:
    cmp byte [v2_operand_width], 4
    jne .zero
    or bx, dx
.zero:
    or bx, bx
    jnz .sign
    or di, 40h
.sign:
    call v2_shift_top
    test bx, 8000h
    jz .carry
    or di, 80h
.carry:
    cmp byte [v2_shift_kind], 20h
    je .logical_carry
    cmp byte [v2_shift_kind], 28h
    jne .defined_carry
.logical_carry:
    xor bx, bx
    mov bl, [v2_operand_width]
    shl bx, 1
    shl bx, 1
    shl bx, 1
    cmp [v2_shift_count], bl
    ja .overflow                 ; at width keep the last bit shifted out
.defined_carry:
    or si, 1
    xor bx, bx
    mov bl, [v2_shift_cf]
    or di, bx
.overflow:
    cmp byte [v2_shift_count], 1
    jne .publish
    or si, 800h
    cmp byte [v2_shift_kind], 38h
    je .publish                  ; SAR one-bit OF0
    cmp byte [v2_shift_kind], 28h
    je .old_overflow
    call v2_shift_top
    cmp byte [v2_shift_kind], 8
    je .right_overflow
    cmp byte [v2_shift_kind], 18h
    je .right_overflow
    xor cx, cx
    test bx, 8000h
    jz .sign_ready
    inc cx
.sign_ready:
    xor cl, [v2_shift_cf]
    jmp .set_overflow
.right_overflow:
    mov cx, bx
    shl cx, 1
    xor bx, cx
    xor cx, cx
    test bx, 8000h
    jz .set_overflow
    inc cx
    jmp .set_overflow
.old_overflow:
    xor cx, cx
    mov cl, [v2_shift_old_sign]
.set_overflow:
    or cx, cx
    jz .publish
    or di, 800h
.publish:
    not si
    and si, [v2_eflags]
    or si, di
    mov [v2_eflags], si
    ret

; AX:DX is the same low:high word pair used by the old loop. Counts arrive
; masked and nonzero. A halfword shift provides the cross-word bits while
; the outgoing bit comes from the original top/bottom half.
.dword_shift:
    cmp byte [v2_shift_kind], 20h
    je .left_dword
    cmp cl, 16
    jae .right_whole
    mov bx, dx
    shr ax, cl
    mov byte [v2_shift_cf], 0
    adc byte [v2_shift_cf], 0
    cmp byte [v2_shift_kind], 38h
    je .arithmetic_high
    shr dx, cl
    jmp .right_merge
.arithmetic_high:
    sar dx, cl
.right_merge:
    neg cl
    add cl, 16
    shl bx, cl
    or ax, bx
    jmp .result
.right_whole:
    je .right_sixteen
    sub cl, 16
    mov ax, dx
    cmp byte [v2_shift_kind], 38h
    je .arithmetic_low
    shr ax, cl
    jmp .right_carry
.arithmetic_low:
    sar ax, cl
    jmp .right_carry
.right_sixteen:
    shl ax, 1                   ; original low bit 15 exits at count 16
    mov ax, dx
.right_carry:
    mov byte [v2_shift_cf], 0
    adc byte [v2_shift_cf], 0
    cmp byte [v2_shift_kind], 38h
    je .sign_extend
    xor dx, dx
    jmp .result
.sign_extend:
    shl dx, 1
    sbb dx, dx
    jmp .result
.left_dword:
    cmp cl, 16
    jae .left_whole
    mov bx, ax
    shl dx, cl
    mov byte [v2_shift_cf], 0
    adc byte [v2_shift_cf], 0
    shl ax, cl
    neg cl
    add cl, 16
    shr bx, cl
    or dx, bx
    jmp .result
.left_whole:
    je .left_sixteen
    sub cl, 16
    mov dx, ax
    shl dx, cl
    jmp .left_carry
.left_sixteen:
    shr dx, 1                   ; original high bit 0 exits at count 16
    mov dx, ax
.left_carry:
    mov byte [v2_shift_cf], 0
    adc byte [v2_shift_cf], 0
    xor ax, ax
    jmp .result

; BX top word with the specified operand sign at bit15; AX/DX/CX survive.
v2_shift_top:
    mov bx, ax
    cmp byte [v2_operand_width], 1
    jne .wide
    xchg bl, bh
    ret
.wide:
    cmp byte [v2_operand_width], 4
    jne .done
    mov bx, dx
.done:
    ret

%unmacro V2_SHIFT_LOOP 4
%macro V2_SHIFT_LOOP 4
%1:
    cmp byte [v2_operand_width], 4
    je %%dword
    cmp byte [v2_operand_width], 1
    jne %%word
    shr byte [v2_shift_cf], 1
%%byte_step:
    %2 al, 1
    loop %%byte_step
    jmp v2_shift_bit_carry
%%word:
    shr byte [v2_shift_cf], 1
%%word_step:
    %2 ax, 1
    loop %%word_step
    jmp v2_shift_bit_carry
%%dword:
    shr byte [v2_shift_cf], 1
%%dword_step:
    %3
    %4
%ifidni %2,rol
    V2_ROTATE_LOW
%elifidni %2,ror
    V2_ROTATE_HIGH
%endif
    loop %%dword_step
    jmp v2_shift_bit_carry
%endmacro
; For a circular dword rotate, copy the outgoing bit into the vacant
; end and keep that bit in CF. Shifts and through-carry rotates use the
; cascading word-pair carry directly.
%macro V2_ROTATE_LOW 0
    mov bl, 0
    adc bl, 0
    or al, bl
    shr bl, 1
%endmacro
%macro V2_ROTATE_HIGH 0
    mov bl, 0
    adc bl, 0
    shr bl, 1
    jnc %%done
    or dh, 80h
    stc
%%done:
%endmacro
V2_SHIFT_LOOP v2_shift_rol, rol, {shl ax,1}, {rcl dx,1}
V2_SHIFT_LOOP v2_shift_ror, ror, {shr dx,1}, {rcr ax,1}
V2_SHIFT_LOOP v2_shift_rcl, rcl, {rcl ax,1}, {rcl dx,1}
V2_SHIFT_LOOP v2_shift_rcr, rcr, {rcr dx,1}, {rcr ax,1}
V2_SHIFT_LOOP v2_shift_shl, shl, {shl ax,1}, {rcl dx,1}
V2_SHIFT_LOOP v2_shift_shr, shr, {shr dx,1}, {rcr ax,1}
V2_SHIFT_LOOP v2_shift_sar, sar, {sar dx,1}, {rcr ax,1}
v2_shift_bit_carry:
    mov byte [v2_shift_cf], 0
    adc byte [v2_shift_cf], 0
    jmp v2_shift_compute.result

section .data
; Near code addresses belong to this decoder's CS. Share scalar state,not
; a table of main-CS offsets with the separately linked careful decoder.
v2_shift_table dw v2_shift_rol,v2_shift_ror,v2_shift_rcl,v2_shift_rcr
dw v2_shift_shl,v2_shift_shr,0,v2_shift_sar
%ifndef V2_CHECKED_COPY
section .bss
v2_shift_kind resb 1
v2_shift_count resb 1
v2_shift_cf resb 1
v2_shift_old_sign resb 1
%endif ; shared native data
