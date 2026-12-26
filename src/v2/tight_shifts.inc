; Prefixless8/16 Group2. Same masked-count and undefined-bit policy as the
; checked decoder. Scalar memory hits reuse the complete write proof before
; imm8/count0;misses,crossings,32bit,/6 re-decode BEFORE any guest effect.
; DX=countdown,ES:SI=code. Native FLAGS receive only the sanitized guest CF;
; IF/TF/DF/IOPL are never loaded. Count/CL aliases are captured before commit.
section .text
v2_tight_shift:
    mov byte [v2_tight_shift_memory], 0
    mov cl, al
    es lodsb
    mov ch, al
    and al, 38h
    cmp al, 30h
    V2_TIGHT_FALLBACK je,2
    mov [v2_shift_kind], al
    mov byte [v2_operand_width], 1
    test cl, 1
    jz .pointer
    cmp byte [v2_code32], 0
    V2_TIGHT_FALLBACK jne,2       ; default32 stays on the word-pair route
    mov byte [v2_operand_width], 2
.pointer:
    cmp ch, 0c0h
    jb .memory
    xor bx, bx
    mov bl, ch
    shl bx, 1
    mov bp, [v2_tight_modrm_rm8+bx]
    test cl, 1
    jz .count
    mov bp, [v2_tight_modrm_rm16+bx]
    jmp .count
.memory:
    cmp byte [v2_code32], 0
    V2_TIGHT_FALLBACK jne,2       ; address32 memory stays checked
    mov byte [v2_tight_memory_length], 2
    xor bx, bx
    mov bl, ch
    shl bx, 1
    call word [v2_tight_ea_table+bx]
    jmp v2_tight_memory_preflight
.count:
    mov al, [v2_regs+4]          ; OLD guest CL,including CL destination
    cmp cl, 0d2h
    jae .masked
    mov al, 1
    cmp cl, 0d0h
    jae .masked
    es lodsb
    inc byte [v2_tight_memory_length]
.masked:
    and al, 31
    mov [v2_shift_count], al
    jz v2_tight_shift_zero
    mov cl, al
    xor ch, ch
    cmp byte [v2_tight_shift_memory], 0
    jne .memory_value
    mov ax, [bp]
    jmp .value
.memory_value:
    mov bx, [v2_tight_memory_memo]
    mov es, [bx+SC_FRAME]
    mov di, [v2_tight_shift_offset]
    xor ax, ax
    cmp byte [v2_operand_width], 1
    jne .read_word
    mov al, [es:di]             ; never read an unproved second byte
    jmp .value
.read_word:
    mov ax, [es:di]
.value:
    mov di, ax                  ; original sign for one-bit SHR
    push dx                     ; only the arithmetic mask borrows countdown
    xor bx, bx
    mov bl, [v2_shift_kind]
    shr bx, 1
    shr bx, 1
    cmp byte [v2_operand_width], 1
    jne .word
    test byte [v2_eflags], 1
    jz .byte_clear
    stc
    jmp word [v2_tight_shift8+bx]
.byte_clear:
    clc
    jmp word [v2_tight_shift8+bx]
.word:
    test byte [v2_eflags], 1
    jz v2_tight_shift_word_clear
    stc
    jmp word [v2_tight_shift16+bx]

; Reached only after the same DS/SS,width,rights and residency proof as MOV.
; The code frame is still selected here so imm8 fetch remains ordered first.
v2_tight_shift_memory_ready:
    mov byte [v2_tight_shift_memory], 1
    mov [v2_tight_shift_offset], di
    jmp v2_tight_shift.count
v2_tight_shift_word_clear:
    clc
    jmp word [v2_tight_shift16+bx]

%macro V2_TIGHT_SHIFT_OPERATION 3
%1:
    %3 %2, cl
    jmp v2_tight_shift_flags
%endmacro
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftrol_al,al,rol
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftror_al,al,ror
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftrcl_al,al,rcl
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftrcr_al,al,rcr
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftshl_al,al,shl
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftshr_al,al,shr
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftsar_al,al,sar
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftrol_ax,ax,rol
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftror_ax,ax,ror
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftrcl_ax,ax,rcl
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftrcr_ax,ax,rcr
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftshl_ax,ax,shl
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftshr_ax,ax,shr
V2_TIGHT_SHIFT_OPERATION v2_tight_shiftsar_ax,ax,sar

v2_tight_shift_flags:
    pushf
    pop bx
    mov dx, 1                   ; rotate changes CF only,unless count1
    cmp byte [v2_shift_kind], 20h
    jb .overflow
    mov dx, 0c5h                ; SF/ZF/PF;AF stays at its entry value
    cmp byte [v2_shift_kind], 38h
    je .overflow                ; SAR CF remains defined for all positive m
    mov cl, [v2_operand_width]
    shl cl, 1
    shl cl, 1
    shl cl, 1
    cmp [v2_shift_count], cl
    jbe .overflow
    and dx, 0fffeh              ; preserve CF only beyond the operand width
.overflow:
    cmp byte [v2_shift_count], 1
    jne .merge
    or dx, 800h
    and bx, 0f7ffh              ; compute OF,do not rely on host CL-form OF
    cmp byte [v2_shift_kind], 38h
    je .merge                   ; SAR1 OF=0
    cmp byte [v2_shift_kind], 28h
    je .old_sign
    mov cx, ax
    cmp byte [v2_shift_kind], 8
    je .right
    cmp byte [v2_shift_kind], 18h
    je .right
    mov cx, bx
    and cx, 1
    neg cx
    xor cx, ax                  ; result sign XOR outgoing CF
    jmp .sign
.right:
    shl cx, 1
    xor cx, ax                  ; top two result bits XOR
    jmp .sign
.old_sign:
    mov cx, di
.sign:
    cmp byte [v2_operand_width], 1
    jne .word_sign
    test cx, 80h
    jmp .sign_ready
.word_sign:
    test cx, 8000h
.sign_ready:
    jz .merge
    or bx, 800h
.merge:
    and bx, dx
    not dx
    and dx, [v2_eflags]
    or bx, dx
    mov [v2_eflags], bx
    pop dx
    cmp byte [v2_tight_shift_memory], 0
    jne .store_memory
    cmp byte [v2_operand_width], 1
    jne .store_word
    mov [bp], al
    jmp v2_tight_shift_finish
.store_word:
    mov [bp], ax
    jmp v2_tight_shift_finish
.store_memory:
    mov di, [v2_tight_shift_offset]
    mov bx, [v2_tight_memory_memo]
    cmp byte [bx+SC_READONLY], 0
    jne v2_tight_memory_finish
    cmp byte [v2_operand_width], 1
    jne .store_memory_word
    mov [es:di], al
    jmp v2_tight_memory_written
.store_memory_word:
    mov [es:di], ax
    jmp v2_tight_memory_written
v2_tight_shift_finish:
v2_tight_shift_zero:
    cmp byte [v2_tight_shift_memory], 0
    jne v2_tight_memory_finish   ; count0 neither reads nor dirties the operand
    cmp byte [v2_code32], 0
    jne v2_tight_shift_flat_tail
    V2_TIGHT_RETIRE 0
v2_tight_shift_flat_tail:
    jmp v2_flat32_resume_retire

section .data
v2_tight_shift8 dw v2_tight_shiftrol_al,v2_tight_shiftror_al,v2_tight_shiftrcl_al,v2_tight_shiftrcr_al
dw v2_tight_shiftshl_al,v2_tight_shiftshr_al,0,v2_tight_shiftsar_al
v2_tight_shift16 dw v2_tight_shiftrol_ax,v2_tight_shiftror_ax,v2_tight_shiftrcl_ax,v2_tight_shiftrcr_ax
dw v2_tight_shiftshl_ax,v2_tight_shiftshr_ax,0,v2_tight_shiftsar_ax
section .bss
v2_tight_shift_memory resb 1
v2_tight_shift_offset resw 1
