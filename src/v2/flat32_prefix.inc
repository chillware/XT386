; Only the bounded, decoded combinations below reach a fast operand.
; Other prefix strings rewind to the first prefix for checked length/faults.
v2_flat32_form_prefix:
    mov [v2_flat32_memory_start], si
    dec word [v2_flat32_memory_start]
    mov word [v2_flat32_form_override], -1
    mov word [v2_flat32_form_esp_adjust], 0
    mov byte [v2_flat32_form_word], 0
.next:
    cmp al, 66h
    jne .segment
    cmp byte [v2_flat32_form_word], 0
    jne v2_flat32_memory_decoded.miss
    inc byte [v2_flat32_form_word]
    es lodsb
    jmp .next
.segment:
    xor bx, bx
    cmp al, 26h
    je .selected
    inc bx
    cmp al, 2eh
    je .selected
    inc bx
    cmp al, 36h
    je .selected
    inc bx
    cmp al, 3eh
    je .selected
    inc bx
    cmp al, 64h
    je .selected
    inc bx
    cmp al, 65h
    jne .opcode
.selected:
    cmp word [v2_flat32_form_override], -1
    jne v2_flat32_memory_decoded.miss
    mov [v2_flat32_form_override], bx
    es lodsb
    jmp .next
.opcode:
    cmp byte [v2_flat32_form_word], 0
    jne .word
    cmp al, 0fh
    je .escape
    cmp al, 8fh
    je v2_flat32_form_pop_memory
    cmp al, 0f6h
    je v2_flat32_form_group3
    cmp al, 0f7h
    je v2_flat32_form_group3
    cmp al, 0ffh
    je .indirect
    cmp al, 069h
    je v2_flat32_form_imul
    cmp al, 06bh
    je v2_flat32_form_imul
    cmp al, 0c0h
    je v2_flat32_form_shift
    cmp al, 0c1h
    je v2_flat32_form_shift
    cmp al, 0d0h
    jb .ordinary
    cmp al, 0d3h
    jbe v2_flat32_form_shift
.ordinary:
    cmp al, 0a0h
    jb .table
    cmp al, 0a3h
    jbe .moffs
.table:
    xor bx, bx
    mov bl, al
    cmp byte [cs:v2_flat32_form_memory_ops+bx], 0
    je v2_flat32_memory_decoded.miss
    mov cl, al
    es lodsb
    mov ch, al
    mov al, cl
    and al, 0feh
    cmp al, 0c6h
    jne .memory
    test ch, 38h
    jnz v2_flat32_memory_decoded.miss
.memory:
    cmp ch, 0c0h
    jae v2_flat32_memory_decoded.miss
    call v2_flat32_form_ea
    jmp v2_flat32_form_segment
.moffs:
    mov cl, al
    and cl, 3
    add cl, 88h
    xor cl, 2
.absolute:
    xor ch, ch
    es lodsw
    mov di, ax
    es lodsw
    mov bx, 3
    jmp v2_flat32_form_segment
.indirect:
    mov cl, al
    es lodsb
    mov ch, al
    and al, 38h
    cmp al, 8
    ja .near
    mov al, ch
    jmp v2_flat32_form_incdec_rm
.near:
    cmp al, 10h
    je .group
    cmp al, 20h
    je .group
    cmp al, 30h
    jne v2_flat32_memory_decoded.miss
.group:
    xor ah, ah
    mov [v2_stack_adjust], ax
    jmp .memory
.escape:
    es lodsb
    jmp v2_flat32_form_escape_decode
.word:
    cmp al, 0fh
    je .word_escape
    cmp al, 91h
    jb .word_memory
    cmp al, 97h
    jbe v2_flat32_form_xchg_ax
    cmp al, 99h
    je v2_flat32_form_cwd
    cmp al, 0a9h
    je v2_flat32_form_test_ax
    cmp al, 0f7h
    je v2_flat32_form_group3
.word_memory:
    cmp al, 0c1h
    je v2_flat32_form_shift
    cmp al, 0d1h
    je v2_flat32_form_shift
    cmp al, 0d3h
    je v2_flat32_form_shift
    cmp al, 87h
    je v2_flat32_form_word_extra
    cmp al, 0c7h
    je v2_flat32_form_word_extra
    cmp al, 0ffh
    je .word_indirect
    mov cl, V2_KMEM_WORD_STORE
    cmp al, 0a3h
    je .absolute
    cmp al, 89h
    je .word_modrm
    mov cl, V2_KMEM_WORD_LOAD
    cmp al, 0a1h
    je .absolute
    cmp al, 8bh
    je .word_modrm
    mov cl, V2_KMEM_WORD_CMP16
    cmp al, 81h
    je .word_cmp
    mov cl, V2_KMEM_WORD_CMP8
    cmp al, 83h
    jne v2_flat32_memory_decoded.miss
.word_cmp:
    es lodsb
    mov ch, al
    and al, 38h
    cmp al, 38h
    jne v2_flat32_memory_decoded.miss
    jmp .memory
.word_modrm:
    es lodsb
    mov ch, al
    jmp .memory
.word_indirect:
    es lodsb
    mov ah, al
    and ah, 38h
    cmp ah, 8
    jbe v2_flat32_form_incdec_rm
    cmp ah, 10h
    je v2_flat32_form_near16
    cmp ah, 20h
    je v2_flat32_form_near16
    jmp v2_flat32_memory_decoded.miss
.word_escape:
    es lodsb
    mov [v2_flat32_form_opcode], al
    cmp al, 0b6h
    je v2_flat32_form_extend
    cmp al, 0beh
    je v2_flat32_form_extend
    jmp v2_flat32_form_escape_decode.double

; Prefixless new opcode. Original code frame is still in ES and SI is
; immediately after the opcode (or after the second byte for an escape).
v2_flat32_form_one:
    mov bx, si
    dec bx
    mov [v2_flat32_memory_start], bx
    mov word [v2_flat32_form_override], -1
    mov word [v2_flat32_form_esp_adjust], 0
    mov byte [v2_flat32_form_word], 0
    cmp al, 8fh
    je v2_flat32_form_pop_memory
    cmp al, 69h
    je v2_flat32_form_imul
    cmp al, 6bh
    je v2_flat32_form_imul
    cmp al, 0f6h
    jae v2_flat32_form_group3
    jmp v2_flat32_form_shift
v2_flat32_form_escape:
    mov bx, si
    sub bx, 2
    mov [v2_flat32_memory_start], bx
    mov word [v2_flat32_form_override], -1
    mov word [v2_flat32_form_esp_adjust], 0
    mov byte [v2_flat32_form_word], 0
v2_flat32_form_escape_decode:
    mov [v2_flat32_form_opcode], al
    cmp al, 0a3h
    je v2_flat32_bit_string
    cmp al, 0afh
    je v2_flat32_form_imul
    cmp al, 0b6h
    je v2_flat32_form_extend
    cmp al, 0b7h
    je v2_flat32_form_extend
    cmp al, 0beh
    je v2_flat32_form_extend
    cmp al, 0bfh
    je v2_flat32_form_extend
    cmp al, 0a0h
    jae .double
    cmp al, 90h
    jb v2_flat32_memory_decoded.miss
    cmp al, 9fh
    jbe v2_flat32_form_setcc
    jmp v2_flat32_memory_decoded.miss
.double:
    and al, 0f6h
    cmp al, 0a4h
    jne v2_flat32_memory_decoded.miss
    mov al, [v2_flat32_form_opcode]
    jmp v2_flat32_form_double_shift

v2_flat32_form_memory_ops:
%assign OP 0
%rep 256
%if (OP<40h && (OP&7)<=3) || OP=80h || OP=81h || OP=83h || OP=84h || OP=85h || OP=87h || (OP>=88h && OP<=8bh) || OP=0c6h || OP=0c7h
    db 1
%else
    db 0
%endif
%assign OP OP+1
%endrep

section .data
v2_flat32_form_word db 0
section .text
