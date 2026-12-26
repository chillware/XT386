; Fixed architectural register tuple, never old RAM/span staging. Native8086, BP/DS=SS survive.
section .text
v2_stack_group:
    V2_STACK_MODE v2_mode_frontier
    call v2_stack_width
    xor ax, ax
    mov al, [v2_operand_width]
    mov [v2_stack_group_width], al
    shl ax, 1
    shl ax, 1
    shl ax, 1
    mov cx, [v2_regs+16]
    xor dx, dx
    cmp byte [v2_stack_address32], 0
    je .pointer_ready
    mov dx, [v2_regs+18]
    cmp byte [v2_opcode], 61h
    je .pop32
    sub cx, ax
    sbb dx, 0
    jmp .push32
.pop32:
    mov [v2_immediate], cx
    mov [v2_immediate+2], dx
    add cx, ax
    adc dx, 0
    mov [v2_stack_group_sp], cx
    mov [v2_stack_group_sp+2], dx
    mov byte [v2_operand_write], 0
    jmp .prepare
.push32:
    mov [v2_stack_group_sp], cx
    mov [v2_stack_group_sp+2], dx
    mov [v2_immediate], cx
    mov [v2_immediate+2], dx
    mov byte [v2_operand_write], 2
    jmp .prepare
.pointer_ready:
    mov word [v2_stack_group_sp+2], 0
    mov word [v2_immediate+2], 0
    cmp byte [v2_opcode], 61h
    je .pop_address
    or cx, cx                     ; SP0 ends at the exact10000h endpoint
    jz .push_address
    cmp cx, ax
    jb v2_mode_frontier           ; no guessed original small-SP shutdown/frame
.push_address:
    sub cx, ax
    mov [v2_stack_group_sp], cx
    mov [v2_immediate], cx
    mov byte [v2_operand_write], 2
    jmp .prepare
.pop_address:
    mov [v2_immediate], cx
    add cx, ax
    jnc .pop_valid
    or cx, cx
    jnz v2_mode_frontier           ; split/wrapped interval outside this slice
.pop_valid:
    mov [v2_stack_group_sp], cx
    mov byte [v2_operand_write], 0
.prepare:
    mov [v2_operand_width], al     ; complete16/32byte interval, no scalar read
    mov byte [v2_data_segment], 2
    call v2_operand_ready
    jc v2_step_return
    cmp byte [v2_opcode], 61h
    je .read
    xor bx, bx
    mov di, v2_stack_group_image
.snapshot:
    mov si, [v2_stack_group_map+bx]
    mov ax, [v2_regs+si]
    mov [di], ax
    add di, 2
    cmp byte [v2_stack_group_width], 4
    jne .next_source
    mov ax, [v2_regs+si+2]
    mov [di], ax
    add di, 2
.next_source:
    add bx, 2
    cmp bx, 16
    jb .snapshot
    mov es, [v2_operand_first_frame]
    mov di, [v2_operand_first]
    and di, 0fffh
    mov si, v2_stack_group_image
    mov cx, [v2_operand_first_count]
    call .store_part
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    call .written
    mov cx, [v2_operand_second_count]
    jcxz .push_done
    mov es, [v2_operand_last_frame]
    mov di, [v2_operand_last]
    and di, 0fffh
    sub di, cx
    inc di
    mov si, v2_stack_group_image
    add si, [v2_operand_first_count]
    call .store_part
    mov ax, [v2_operand_last]
    mov dx, [v2_operand_last+2]
    call .written
.push_done:
    jmp .publish_sp
.read:
    mov es, [v2_operand_first_frame]
    mov si, [v2_operand_first]
    and si, 0fffh
    mov di, v2_stack_group_image
    xor bx, bx
.read_slot:
    cmp bx, 6
    je .skip_saved_sp
    call v2_pointer_word
    mov [di], ax
    cmp byte [v2_stack_group_width], 4
    jne .next_slot
    call v2_pointer_word
    mov [di+2], ax
    jmp .next_slot
.skip_saved_sp:
    xor ax, ax
    mov al, [v2_stack_group_width]
    add si, ax                    ; skip value, including a physical-page edge
    cmp si, 4096
    jb .next_slot
    sub si, 4096
    mov es, [v2_operand_last_frame]
.next_slot:
    xor ax, ax
    mov al, [v2_stack_group_width]
    add di, ax
    add bx, 2
    cmp bx, 16
    jb .read_slot
    xor bx, bx
    mov si, v2_stack_group_image
.publish_register:
    cmp bx, 6
    je .next_register
    mov di, [v2_stack_group_map+bx]
    mov ax, [si]
    mov [v2_regs+di], ax
    cmp byte [v2_stack_group_width], 4
    jne .next_register
    mov ax, [si+2]
    mov [v2_regs+di+2], ax
.next_register:
    xor ax, ax
    mov al, [v2_stack_group_width]
    add si, ax
    add bx, 2
    cmp bx, 16
    jb .publish_register
.publish_sp:
    mov ax, [v2_stack_group_sp]
    mov [v2_regs+16], ax
    cmp byte [v2_stack_address32], 0
    je .retire
    mov ax, [v2_stack_group_sp+2]
    mov [v2_regs+18], ax
.retire:
    jmp v2_retire
.store_part:
    mov ax, es
    or ax, ax
    jz .ignored
    rep movsb
    ret
.ignored:
    add si, cx
    ret
.written:
    mov bx, es
    or bx, bx
    jz .ignored_write
    jmp v2_operand_written         ; metadata only, no fallible provider call
.ignored_write:
    ret

%ifndef V2_CHECKED_COPY
section .data
v2_stack_group_map dw 28,24,20,16,12,8,4,0
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_stack_group_width resb 1
v2_stack_group_sp resd 1
v2_stack_group_image resb 32
%endif ; shared native data
