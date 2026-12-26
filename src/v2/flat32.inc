; Flat protected CS32 at CPL0 or CPL3 shares the direct-frame ABI.
; DX=countdown,ES:SI=code,full EIP=SI+bias. Never truncate EIP to16bits.
; Privileged forms, unhandled prefixes and unproved accesses restart in checked decoding.
; A failed classification exports the FIRST opcode before any guest effect.
section .text
%macro V2_FLAT_PREDICATE 1
    test word [v2_cr0], 1
    jz %1
    test word [v2_eflags+2], 2
    jnz %1
    cmp byte [v2_cpl], 0
    je %%flat
    cmp byte [v2_cpl], 3
    jne %1
%%flat:
    mov ax, [v2_segment_bases+4]
    or ax, [v2_segment_bases+6]
    jnz %1
    mov ax, [v2_segment_limits+4]
    and ax, [v2_segment_limits+6]
    cmp ax, 0ffffh
    jne %1
%endmacro
v2_flat32_entry:
%ifdef MZ_LAYOUT_ENABLED
    cmp byte [v2_flat32_eligible], 1
    jne .eligibility_gate        ; short,cold branch;eligible falls through
%else
    V2_FLAT_PREDICATE .checked
%endif
.allowed:
    ; Reuse the current checked code-page proof,as the16-bit lane does.
    ; CS/mode/CPL/map/SMC/eviction expiry already clears safe_end. A full
    ; DWORD page comparison is essential;high linear aliases are distinct.
    cmp word [v2_direct_safe_end], 0
    je .resolve
    cmp word [v2_direct_page], 0ffh
    je .resolve                 ; owned-ROM holes keep their checked classifier
    mov ax, [v2_eip+2]
    cmp ax, [v2_direct_linear_page+2]
    jne .resolve
    mov ax, [v2_eip]
    mov si, ax
    and ax, 0f000h
    cmp ax, [v2_direct_linear_page]
    jne .resolve
    and si, 0fffh
    cmp si, [v2_direct_safe_end]
    jae .resolve
    mov es, [v2_direct_frame]
    jmp .proved
%ifdef MZ_LAYOUT_ENABLED
.eligibility_gate:
    jmp .eligibility_check       ; keep this trampoline in short-Jcc range
%endif
.resolve:
    V2_FLAT32_CALL v2_tight_resolve ; same checked paging/CS/residency proof
    jc v2_flat32_jump_v2_tight_resolve_failure
    cmp cx, 15
    jb .short
.proved:
    mov bp, [v2_tight_reference]
    mov byte [bp], V2_FRAME_TOUCHED
    xor dx, dx
    mov dl, [v2_sample_countdown]
    or dx, dx
    jnz .budget
    mov dx, 256
.budget:
    cmp byte [v2_retired+1], 0ffh
    jne .ready
    xor ax, ax
    sub ax, [v2_retired]
    jz .ready
    cmp ax, dx
    jae .ready
    mov dx, ax                  ; retain exact65536 retirement boundary
.ready:
%ifdef V2_STOP_AT_RETIRED
    V2_FLAT32_CALL v2_measure_budget ; clip at the same exact endpoint
%endif
%ifdef V2_SINGLE_STEP
    mov al, [v2_sample_countdown]
    mov [v2_tight_test_due], al
    mov dx, 1
%endif
    mov [v2_tight_interval_budget], dx
    mov byte [v2_tight_was_fast], 1
    cld
    jmp v2_tight_decode_2100
.short:
    mov [v2_tight_checked_cursor], si
    mov byte [v2_tight_was_fast], 0
.checked:
    jmp v2_flat32_jump_v2_tight_checked_entry
%ifdef MZ_LAYOUT_ENABLED
.eligibility_check:
    cmp byte [v2_flat32_eligible], 0
    jne .checked
.classify:
    mov byte [v2_flat32_eligible], 2
    V2_FLAT_PREDICATE .checked
    mov byte [v2_flat32_eligible], 1
    jmp .allowed
%endif

v2_tight_retire_2100:
%ifdef V2_SINGLE_STEP
    jmp v2_flat32_jump_v2_tight_commit
%else
    dec dx
    jz v2_flat32_jump_v2_tight_boundary
%endif
v2_tight_decode_2100:
    cmp si, [v2_direct_safe_end]
    jae v2_flat32_jump_v2_tight_refill
    es lodsb
v2_tight_dispatch_2100:
    xor ah, ah
    mov bx, ax
    shl bx, 1
    jmp word [v2_flat32_dispatch+bx]

v2_flat32_mov_immediate:
    and ax, 7
    shl ax, 1
    mov bx, ax
    mov bp, [v2_tight_gpr16+bx]
.store:
    es lodsw
    mov cx, ax
    es lodsw
    mov [bp], cx
    mov [bp+2], ax
    jmp v2_tight_retire_2100

v2_flat32_mov_immediate8:
    and ax, 7
    shl ax, 1
    mov bx, ax
    mov bp, [v2_tight_gpr8+bx]
    jmp v2_flat32_scalar_register.mov_imm8

v2_flat32_registers:
    mov cl, al
    es lodsb
    cmp al, 0c0h
    jb v2_flat32_memory_decoded
    mov bx, ax
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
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
    cmp cl, 89h
    jb .alu
    mov [bp], ax
    mov [bp+2], bx
    jmp v2_tight_retire_2100
.alu:
    mov [v2_immediate], ax
    mov [v2_immediate+2], bx
    mov al, cl
    and al, 38h
    mov [v2_alu_operation], al
    jmp v2_flat32_alu

v2_flat32_cmp8:
    mov cl, al
    es lodsb
    cmp al, 0c0h
    jb v2_flat32_memory_decoded
.register:
    xor ah, ah
    mov bx, ax
    shl bx, 1
    mov bp, [v2_tight_modrm_rm8+bx]
    mov di, [v2_tight_modrm_reg8+bx]
    test cl, 2
    jz .ordered
    xchg bp, di
.ordered:
    mov al, [bp]
    cmp al, [di]
    V2_TIGHT_FLAGS 0
    jmp v2_tight_retire_2100

v2_flat32_accumulator:
    mov bp, v2_regs
    and al, 38h
    mov [v2_alu_operation], al
    jmp v2_flat32_immediate
v2_flat32_accumulator8:
    and ax, 38h
    shr ax, 1
    shr ax, 1
    mov bx, ax
    mov bp, v2_regs
    es lodsb
    V2_MEMORY_CF_JUMP v2_flat32_scalar_alu8

v2_flat32_group:
    mov cl, al
    es lodsb
    cmp al, 0c0h
    jb v2_flat32_memory_decoded
    mov bx, ax
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    and al, 38h
    mov [v2_alu_operation], al
    cmp cl, 83h
    jne v2_flat32_immediate
    es lodsb
    cbw
    mov [v2_immediate], ax
    push dx
    cwd
    mov [v2_immediate+2], dx
    pop dx
    jmp v2_flat32_alu
v2_flat32_immediate:
    es lodsw
    mov [v2_immediate], ax
    es lodsw
    mov [v2_immediate+2], ax
    jmp v2_flat32_alu

v2_flat32_incdec:
    mov cl, al
    and ax, 7
    shl ax, 1
    mov bx, ax
    mov bp, [v2_tight_gpr16+bx]
    mov al, 80h
    test cl, 8
    jz .operation
    mov al, 0a8h
.operation:
    mov [v2_alu_operation], al
    mov word [v2_immediate], 1
    mov word [v2_immediate+2], 0
v2_flat32_alu:
    push dx                     ; countdown is not guestEDX's high half
    mov byte [v2_alu_width], 4
    xor bx, bx
    mov bl, [v2_alu_operation]
    and bx, 38h
    shr bx, 1
    shr bx, 1
    mov ax, [bp]
    mov dx, [bp+2]
    V2_FLAT32_ALU_CALL            ; existing literal-tested word-pair kernels
    test byte [v2_alu_operation], 80h
    jz .write
    and bx, 0fffeh
    mov cx, [v2_eflags]
    and cx, 1
    or bx, cx
.write:
    cmp byte [v2_alu_operation], 38h
    je .flags
    mov [bp], ax
    mov [bp+2], dx
.flags:
    mov cx, [v2_eflags]
    and cx, 0f72ah
    or cx, bx
    mov [v2_eflags], cx
    pop dx
    jmp v2_tight_retire_2100

; Relative32 targets are complete word pairs. Source proof covers every
; displacement byte;flat CS has no smaller limit to guess or re-check here.
v2_flat32_jump8:
    es lodsb
    cbw
.sign_extend:
    xor cx, cx
    test ax, 8000h
    jz v2_flat32_branch
    dec cx
    jmp v2_flat32_branch
v2_flat32_jump32:
    es lodsw
    mov di, ax
    es lodsw
    mov cx, ax
    mov ax, di
v2_flat32_branch:
    mov di, si
    add di, [v2_tight_ip_bias]
    mov bx, [v2_tight_ip_bias+2]
    adc bx, 0
    add di, ax
    adc bx, cx
v2_flat32_branch_absolute:
    cmp word [v2_direct_page], 0ffh
    je .outside                ; ROM-service holes need actual target resolve
    cmp bx, [v2_direct_linear_page+2]
    jne .outside
    mov bp, di
    and bp, 0f000h
    cmp bp, [v2_direct_linear_page]
    jne .outside
    and di, 0fffh
    mov si, di
    jmp v2_tight_retire_2100
.outside:
    mov [v2_eip], di
    mov [v2_eip+2], bx
    V2_CODE_INVALID
    mov si, 0ffffh
    jmp v2_tight_retire_2100

; Prefixless CS32 uses ECX and a full EIP target. The direct window proves
; both bytes before ECX changes. Other sizes or a short window stay checked.
v2_flat32_loop:
    mov cl, al
    es lodsb
    cbw
    cmp cl, 0e3h
    je .check_zero
    sub word [v2_regs+4], 1
    sbb word [v2_regs+6], 0
    mov bx, [v2_regs+4]
    or bx, [v2_regs+6]
    jz .untaken
    cmp cl, 0e2h
    je v2_flat32_jump8.sign_extend
    test byte [v2_eflags], 40h
    jz .zf_clear
    cmp cl, 0e1h
    je v2_flat32_jump8.sign_extend
    jmp .untaken
.zf_clear:
    cmp cl, 0e0h
    je v2_flat32_jump8.sign_extend
    jmp .untaken
.check_zero:
    mov bx, [v2_regs+4]
    or bx, [v2_regs+6]
    jz v2_flat32_jump8.sign_extend
.untaken:
    jmp v2_tight_retire_2100

v2_flat32_jcc8:
    and ax, 0fh
    mov bx, ax
    shl bx, 1
    es lodsb
    cbw
    mov [v2_immediate], ax
    push dx
    cwd
    mov [v2_immediate+2], dx
    pop dx
    jmp word [v2_flat32_conditions+bx]
v2_flat32_extended:
    es lodsb
    cmp al, 0bah
    je v2_flat32_bit_memory
    cmp al, 80h
    jb v2_flat32_jump_v2_tight_to_checked_2
    cmp al, 8fh
    ja v2_flat32_form_escape
    and ax, 0fh
    mov bx, ax
    shl bx, 1
    es lodsw
    mov [v2_immediate], ax
    es lodsw
    mov [v2_immediate+2], ax
    jmp word [v2_flat32_conditions+bx]

%macro V2_FLAT32_CONDITION 3
%1:
    mov cx, [v2_eflags]
%if %2=0
    test cx, 0800h
%elif %2=1
    test cx, 1
%elif %2=2
    test cx, 40h
%elif %2=3
    test cx, 41h
%elif %2=4
    test cx, 80h
%elif %2=5
    test cx, 4
%else
%if %2=7
    test cx, 40h
    jnz %%true
%endif
    mov ax, cx
%rep 4
    shl ax, 1
%endrep
    xor ax, cx
    test ax, 0800h
%endif
    jnz %%true
%if %3
    jmp v2_flat32_condition_taken
%else
    jmp v2_tight_retire_2100
%endif
%%true:
%if %3
    jmp v2_tight_retire_2100
%else
    jmp v2_flat32_condition_taken
%endif
%endmacro
%assign C 0
%rep 16
V2_FLAT32_CONDITION v2_flat32_condition%+C,(C>>1),(C&1)
%assign C C+1
%endrep
v2_flat32_condition_taken:
    mov ax, [v2_immediate]
    mov cx, [v2_immediate+2]
    jmp v2_flat32_branch

; CPL3 delegates CLI and its IOPL decision before changing guest FLAGS.
; CPL0 retires at the existing cold boundary before another instruction.
v2_flat32_cli:
    cmp byte [v2_cpl], 0
    jne v2_flat32_jump_v2_tight_to_checked
    and word [v2_eflags], 0fdffh
v2_tight_retire_2101:
%ifdef V2_SINGLE_STEP
    V2_COLD_WORK_SET
    jmp v2_tight_retire_2100
%else
    dec dx
    jmp v2_flat32_jump_v2_tight_boundary
%endif

section .data
v2_flat32_conditions:
%assign C 0
%rep 16
    dw v2_flat32_condition%+C
%assign C C+1
%endrep
v2_flat32_dispatch:
%assign OP 0
%rep 256
%if OP = 0c0h || OP = 0d0h || OP = 0d2h
    dw v2_flat32_form_byte_shift
%elif OP = 0c1h || OP = 0d1h || OP = 0d3h
    dw v2_flat32_shift
%elif OP >= 0b8h && OP <= 0bfh
    dw v2_flat32_mov_immediate
%elif OP >= 0b0h && OP <= 0b7h
    dw v2_flat32_mov_immediate8
%elif OP >= 040h && OP <= 04fh
    dw v2_flat32_incdec
%elif OP = 005h || OP = 00dh || OP = 015h || OP = 01dh || OP = 025h || OP = 02dh || OP = 035h || OP = 03dh
    dw v2_flat32_accumulator
%elif OP < 040h && (OP & 7) = 4
    dw v2_flat32_accumulator8
%elif OP = 038h || OP = 03ah
    dw v2_flat32_cmp8
%elif OP = 0a0h || OP = 0a1h || OP = 0a2h || OP = 0a3h || OP = 080h || OP = 084h || OP = 085h || OP = 088h || OP = 08ah || OP = 0c6h || OP = 0c7h || (OP < 040h && ((OP & 7)=0 || (OP & 7)=2))
    dw v2_flat32_byte_memory
%elif OP = 081h || OP = 083h
    dw v2_flat32_group
%elif OP = 089h || OP = 08bh || (OP < 040h && ((OP & 7)=1 || (OP & 7)=3))
    dw v2_flat32_registers
%elif OP >= 050h && OP <= 05fh
    dw v2_flat32_stack_register
%elif OP = 060h || OP = 061h
    dw v2_flat32_stack_group
%elif OP = 087h
    dw v2_flat32_byte_memory    ; dword XCHG uses the shared EA/write proof
%elif OP = 066h
    dw v2_flat32_word_memory
%elif OP = 026h || OP = 02eh || OP = 036h || OP = 03eh || OP = 064h || OP = 065h
    dw v2_flat32_form_prefix
%elif OP = 08dh
    dw v2_flat32_lea
%elif OP = 0c9h
    dw v2_flat32_leave
%elif OP = 0a8h || OP = 0a9h
    dw v2_flat32_test_acc
%elif OP = 0ach || OP = 0adh
    dw v2_flat32_lods
%elif OP = 0a5h
    dw v2_flat32_movsd
%elif OP = 098h
    dw v2_flat32_cwde
%elif OP = 099h
    dw v2_flat32_cdq
%elif OP >= 091h && OP <= 097h
    dw v2_flat32_acc_xchg
%elif OP = 0fch
    dw v2_flat32_cld
%elif OP = 0fdh
    dw v2_flat32_std
%elif OP = 0f8h
    dw v2_flat32_clc
%elif OP = 0f9h
    dw v2_flat32_stc
%elif OP = 0f5h
    dw v2_flat32_cmc
%elif OP = 08fh || OP = 069h || OP = 06bh || OP = 0f6h || OP = 0f7h
    dw v2_flat32_form_one
%elif OP = 068h || OP = 06ah
    dw v2_flat32_stack_immediate
%elif OP = 0e8h
    dw v2_flat32_stack_call
%elif OP = 0ffh
    dw v2_flat32_indirect
%elif OP = 0c2h || OP = 0c3h
    dw v2_flat32_stack_return
%elif OP = 090h
    dw v2_tight_retire_2100
%elif OP = 0fah
    dw v2_flat32_cli
%elif OP = 0ebh
    dw v2_flat32_jump8
%elif OP = 0e9h
    dw v2_flat32_jump32
%elif OP >= 0e0h && OP <= 0e3h
    dw v2_flat32_loop
%elif OP >= 070h && OP <= 07fh
    dw v2_flat32_jcc8
%elif OP = 00fh
    dw v2_flat32_extended
%else
    dw v2_flat32_jump_v2_tight_to_checked
%endif
%assign OP OP+1
%endrep

%include "src/v2/flat32_memory.inc"

%include "src/v2/flat32_stack.inc"
%include "src/v2/flat32_prefix.inc"
%include "src/v2/flat32_forms.inc"
%include "src/v2/flat32_word.inc"
%include "src/v2/flat32_arithmetic.inc"
%include "src/v2/flat32_strings.inc"

section .text
; Byte register shifts keep their existing kernel. Memory uses the flat32 EA.
v2_flat32_form_byte_shift:
    cmp byte [es:si], 0c0h
    jb v2_flat32_form_one
    jmp v2_flat32_jump_v2_tight_shift

; Unprefixed dword register shifts use the existing checked word-pair math.
v2_flat32_shift:
    cmp byte [es:si], 0c0h
    jb v2_flat32_form_one
    mov cl, al
    es lodsb
    xor bx, bx
    mov bl, al
    and al, 38h
    cmp al, 30h
    je v2_flat32_jump_v2_tight_to_checked_2
    mov [v2_shift_kind], al
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    mov al, [v2_regs+4]
    cmp cl, 0d3h
    je .count
    mov al, 1
    cmp cl, 0d1h
    je .count
    es lodsb
.count:
    and al, 31
    jz v2_tight_retire_2100
    mov [v2_shift_count], al
    mov byte [v2_operand_width], 4
    push dx
    push si
    mov ax, [bp]
    mov dx, [bp+2]
    V2_FLAT32_CALL v2_complex_shift_compute
    mov [bp], ax
    mov [bp+2], dx
    pop si
    pop dx
    jmp v2_tight_retire_2100

section .bss
%ifdef MZ_LAYOUT_ENABLED
v2_flat32_eligible resb 1        ;0 unknown,1 eligible,2 checked-only context
%endif
