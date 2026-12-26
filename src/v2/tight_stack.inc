; Native8086 SS16/operand16 stack lane. Same checked read/write interval
; lifetime as scalar operands. A miss precedes guest data/context effects.
; SS32, prefixes and protected segment reloads keep their checked route.
section .text
v2_tight_stack_write:
    V2_SCALAR_LAST bp,5
    jmp v2_tight_stack_select
v2_tight_stack_read:
    V2_SCALAR_LAST bp,4
v2_tight_stack_select:
v2_tight_stack_preflight:
    ; Published only for valid SS16 word intervals.0 also expires a proof.
    sub di, [bp+SC_FIRST]
    cmp di, [bp+SC_STACK_END]
    jae .miss                    ; the complete word, not merely its first byte
    add di, [bp+SC_OFFSET]
    mov es, [bp+SC_FRAME]
    mov [v2_tight_memory_memo], bp
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    clc
    ret
.miss:
    stc
    ret
v2_tight_stack_register:
    mov cl, al
    cmp al, 58h
    jae .pop
    mov di, [v2_regs+16]
    sub di, 2
    call v2_tight_stack_write
    V2_TIGHT_FALLBACK jc,1
    xor bx, bx
    mov bl, cl
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    mov ax, [bp]                 ; PUSHSP snapshots the original386 value
    jmp v2_tight_stack_store
.pop:
    mov di, [v2_regs+16]
    call v2_tight_stack_read
    V2_TIGHT_FALLBACK jc,1
    mov ax, [es:di]
    add word [v2_regs+16], 2
    xor bx, bx
    mov bl, cl
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    mov [bp], ax                 ; POPSP overwrites the increment
    jmp v2_tight_stack_retire_one
v2_tight_stack_segment:
    mov cl, al
    test al, 1
    jnz .pop
    mov di, [v2_regs+16]
    sub di, 2
    call v2_tight_stack_write
    V2_TIGHT_FALLBACK jc,1
    xor bx, bx
    mov bl, cl
    sub bl, 6
    and bx, 18h
    shr bx, 1
    shr bx, 1
    mov ax, [v2_segments+bx]
    jmp v2_tight_stack_store
.pop:
    test word [v2_cr0], 1
    jz .real_or_vm
    test word [v2_eflags+2], 2
%ifdef V2_TEMPLATE_TRANSLATION
    jz v2_tight_to_checked        ; descriptor/privilege effects remain checked
%else
    jz v2_tight_pop_segment_protected
%endif
.real_or_vm:
    mov di, [v2_regs+16]
    call v2_tight_stack_read
    V2_TIGHT_FALLBACK jc,1
    mov ax, [es:di]
    xor bx, bx
    mov bl, cl
    sub bl, 6
    and bx, 18h
    shr bx, 1
    shr bx, 1
    mov [v2_opcode], cl           ; functional SS-shadow completion, no trace
    push dx
    push si
    call v2_publish_real_segment  ; real/VM path cannot allocate or fail
    pop si
    pop dx
    add word [v2_regs+16], 2
%ifdef V2_TEMPLATE_TRANSLATION
    mov ax, dx
    add ax, 1
    mov dx, [v2_eip+2]
    adc dx, 0
%else
    call v2_tight_publish_cursor
    call v2_tight_leave_interval
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
%endif
v2_tight_retire_1001:
    ; This completed fast operation requires cold segment/shadow retirement.
    jmp v2_complex_retire_publish
v2_tight_stack_store:
    mov [es:di], ax
    sub word [v2_regs+16], 2
    V2_TIGHT_WRITTEN v2_tight_stack_retire_one,1
v2_tight_stack_retire_one:
    mov es, [v2_direct_frame]
    V2_TIGHT_RETIRE 1
v2_tight_stack_call:
    es lodsw
%ifdef V2_TEMPLATE_TRANSLATION
    add ax, dx
    add ax, 3
%else
    add ax, si
    add ax, [v2_tight_ip_bias]
%endif
    cmp ax, [v2_tight_limit]
    V2_TIGHT_FALLBACK ja,3       ; target check precedes stack preparation
    mov di, [v2_regs+16]
    sub di, 2
    call v2_tight_stack_write     ; AX target survives preflight
    V2_TIGHT_FALLBACK jc,3
    mov cx, ax
    V2_TIGHT_CURRENT_IP ax,3
    add ax, 3
    mov [es:di], ax
    sub word [v2_regs+16], 2
    V2_TIGHT_WRITTEN v2_tight_stack_call_committed,3
v2_tight_stack_call_committed:
%ifdef V2_TEMPLATE_TRANSLATION
    mov dx, cx
    mov ax, dx
%else
    mov ax, cx
%endif
    mov es, [v2_direct_frame]
    call v2_tight_branch
%ifdef V2_TEMPLATE_TRANSLATION
    jmp v2_tx_branch_retire
%endif
    V2_TIGHT_RETIRE 0
v2_tight_stack_return:
    xor cx, cx
    mov byte [v2_tight_memory_length], 1
    cmp al, 0c2h
    jne .read
    es lodsw
    mov cx, ax
    mov byte [v2_tight_memory_length], 3
.read:
    mov di, [v2_regs+16]
    call v2_tight_stack_read
    jc v2_tight_memory_miss
    mov ax, [es:di]
    cmp ax, [v2_tight_limit]
    ja v2_tight_memory_miss       ; oldSP remains unchanged on target failure
    add cx, 2
    add [v2_regs+16], cx
%ifdef V2_TEMPLATE_TRANSLATION
    mov dx, ax
%endif
    mov es, [v2_direct_frame]
    call v2_tight_branch
%ifdef V2_TEMPLATE_TRANSLATION
    jmp v2_tx_branch_retire
%endif
    V2_TIGHT_RETIRE 0
