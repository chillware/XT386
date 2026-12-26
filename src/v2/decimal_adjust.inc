; Retained qualified v1 packed-decimal profile. No native DAA/DAS or guest
; FLAGS execution. One cold checked body, no memory operands or new scratch.
section .text
%ifndef V2_COMPLEX_COPY
v2_decimal_adjust:
    cmp byte [v2_opcode], 0d4h
    jae .radix                    ; D4/D5 take an unsigned immediate base
    cmp byte [v2_opcode], 37h
    je .ascii
    cmp byte [v2_opcode], 3fh
    je .ascii
    mov ax, [v2_regs]
    mov bx, ax                  ; old AL,not wrapped low-adjust result
    mov dx, [v2_eflags]
    mov cx, dx
    and cx, 0ff2ah              ; replace only AF/CF/SF/ZF/PF; keep OF policy
    and al, 15
    cmp al, 9
    mov ax, bx
    ja .low
    test dx, 10h
    jz .high
.low:
    or cx, 10h
    cmp byte [v2_opcode], 27h
    je .low_add
    cmp al, 6
    jae .low_sub
    or cx, 1                    ; retained DAS low-borrow profile
.low_sub:
    sub al, 6
    jmp .high
.low_add:
    add al, 6
.high:
    cmp bl, 99h
    ja .high_adjust
    test dx, 1
    jz .result
.high_adjust:
    or cx, 1
    cmp byte [v2_opcode], 27h
    je .high_add
    sub al, 60h
    jmp .result
.high_add:
    add al, 60h
.result:
    test al, al
    pushf
    pop bx
    and bx, 0c4h
    or cx, bx
    mov [v2_regs], al
    mov [v2_eflags], cx
    jmp v2_retire
; FixedAL/AH/AX operations:CS.D and operand/address prefixes change no width.
.ascii:
    mov ax, [v2_regs]
    mov bx, ax
    mov cx, [v2_eflags]
    and cx, 0ffeeh                ; only AF/CF defined;other bits old policy
    and al, 15
    cmp al, 9
    mov ax, bx
    ja .ascii_adjust
    test word [v2_eflags], 10h
    jz .ascii_result
.ascii_adjust:
    or cx, 11h
    cmp byte [v2_opcode], 37h
    jne .ascii_sub
    add ax, 106h                  ; qualified retained fullAX carry behavior
    jmp .ascii_result
.ascii_sub:
    sub ax, 106h
.ascii_result:
    and al, 15
    mov [v2_regs], ax
    mov [v2_eflags], cx
    jmp v2_retire
.radix:
    V2_FETCH8 v2_step_return       ; complete immediate before any guest effect
    mov bl, al
    mov ax, [v2_regs]
    cmp byte [v2_opcode], 0d5h
    je .aad
    or bl, bl
    jz v2_divide_error            ; #DE retains the first prefix and AX
    xor ah, ah
    div bl                        ; dividend <=255 and nonzero radix
    xchg ah, al
    jmp .word_status
.aad:
    mov bh, al
    mov al, ah
    mul bl
    add al, bh
    xor ah, ah
.word_status:
    mov [v2_regs], ax             ; upperEAX and every other register unchanged
    mov cx, [v2_eflags]
    and cx, 0ff3bh                ; replace only SF/ZF/PF;undefined bits old
    test al, al
    pushf
    pop bx
    and bx, 0c4h
    or cx, bx
    mov [v2_eflags], cx
    jmp v2_retire
%endif
