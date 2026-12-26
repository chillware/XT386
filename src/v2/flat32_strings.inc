; Unprefixed address32 single string operations. The complete memory proofs
; precede guest effects. A miss rewinds to the checked instruction start.
section .text
v2_flat32_lodsw:
    mov byte [v2_tight_memory_length], 2
    mov cx, 2
    jmp v2_flat32_lods.load
v2_flat32_lods:
    mov byte [v2_tight_memory_length], 1
    mov cx, 1
    cmp al, 0ach
    je .load
    mov cl, 4
.load:
    mov di, [v2_regs+24]
    mov ax, [v2_regs+26]
    V2_SCALAR_LAST bp,6         ; DS read
    call v2_flat32_stack_select
    jc v2_flat32_stack_miss
    cmp cl, 1
    jne .load_word
    mov al, [es:di]
    mov [v2_regs], al
    jmp .advance
.load_word:
    mov ax, [es:di]
    mov [v2_regs], ax
    cmp cl, 4
    jne .advance
    mov ax, [es:di+2]
    mov [v2_regs+2], ax
.advance:
    mov bx, v2_regs+24
    call v2_flat32_string_advance
    jmp v2_flat32_memory_finish

v2_flat32_stosw:
    mov byte [v2_tight_memory_length], 2
    mov di, [v2_regs+28]
    mov ax, [v2_regs+30]
    V2_SCALAR_LAST bp,1         ; ES write
    call v2_flat32_stack_select
    jc v2_flat32_stack_miss
    mov ax, [v2_regs]
    mov [es:di], ax
    mov cx, 2
    jmp v2_flat32_string_store_done

v2_flat32_movsd:
    mov byte [v2_tight_memory_length], 1
    mov di, [v2_regs+24]
    mov ax, [v2_regs+26]
    V2_SCALAR_LAST bp,6
    call v2_flat32_string_source
    jc v2_flat32_stack_miss
    push bp
    push di
    mov di, [v2_regs+28]
    mov ax, [v2_regs+30]
    V2_SCALAR_LAST bp,1
    call v2_flat32_stack_select
    jc v2_flat32_movsd_miss
    pop bx
    pop bp
    push es
    mov es, [bp+SC_FRAME]
    mov ax, [es:bx]
    mov cx, [es:bx+2]
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    pop es
    mov [es:di], ax
    mov [es:di+2], cx
    mov cx, 4
    mov bx, v2_regs+24
    call v2_flat32_string_advance
v2_flat32_string_store_done:
    mov bx, v2_regs+28
    call v2_flat32_string_advance
    jmp v2_flat32_memory_written
v2_flat32_movsd_miss:
    pop di
    pop bp
    jmp v2_flat32_stack_miss

; Read the source proof without touching replacement state. The ES proof
; may still fail, leaving the checked path to perform all ordered accesses.
v2_flat32_string_source:
    cmp word [bp+SC_FRAME], 0
    je .miss
    sub di, [bp+SC_FIRST]
    sbb ax, [bp+SC_FIRST+2]
    jnz .miss
    mov bx, di
    add bx, 3
    jc .miss
    cmp bx, [bp+SC_SPAN]
    ja .miss
    add di, [bp+SC_OFFSET]
    clc
    ret
.miss:
    stc
    ret

; BX points to the saved 32-bit index, CX is the positive width.
v2_flat32_string_advance:
    xor ax, ax
    test word [v2_eflags], 0400h
    jz .increment
    sub [bx], cx
    sbb [bx+2], ax
    ret
.increment:
    add [bx], cx
    adc [bx+2], ax
    ret
