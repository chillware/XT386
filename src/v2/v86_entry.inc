; Protected CPL0/NT0 IRETD -> VM entry only. Native8086; architectural latches, no span journal.
section .text
v2_v86_iret:
    test word [v2_eflags], 4000h
    jnz v2_event_frontier          ; currentNT1 is task return, not VM frame
    cmp byte [v2_cpl], 0
    je .privilege_admitted
    cmp byte [v2_cpl], 3
    jne v2_event_frontier
.privilege_admitted:
    cmp byte [v2_operand32], 1
    jne .word_return
    mov byte [v2_operand_width], 4
    mov byte [v2_operand_write], 0
    mov bx, 2
    call v2_pm_memory_rights
    jc v2_step_return
    mov ax, [v2_regs+16]
    xor dx, dx
    test byte [v2_segment_attributes+2], 40h
    jz .stack
    mov dx, [v2_regs+18]
.stack:
    mov [v2_vm_stack], ax
    mov [v2_vm_stack+2], dx
    mov cx, 12
    call v2_vm_span
    jc v2_step_return
    mov word [v2_vm_index], 0
    mov cx, 12
    call v2_vm_read_phase
    jc v2_step_return
    test word [v2_vm_frame+10], 2
    jz .same_return
    cmp byte [v2_cpl], 0
    jne v2_event_frontier          ; nonzero CPL cannot request a VM transition
    mov cx, 36
    call v2_vm_span
    jc v2_step_return
    cmp word [v2_vm_frame+2], 0
    jne .GP                       ; V86 target limitFFFF, no GDT/RPL lookup
    test word [v2_vm_frame+10], 0fffch
    jnz v2_event_frontier          ; reserved-high outside this profile
    mov cx, 36
    call v2_vm_read_phase
    jc v2_step_return
    ; Every failing/allocating source helper has returned. No context was
    ; published during old-stack reads, walks or native partial writes.
    mov ax, [v2_vm_frame+20]
    xor bx, bx
    call v2_vm_segment
    mov ax, [v2_vm_frame+4]
    mov bx, 1
    call v2_vm_segment
    mov ax, [v2_vm_frame+16]
    mov bx, 2
    call v2_vm_segment
    mov ax, [v2_vm_frame+24]
    mov bx, 3
    call v2_vm_segment
    mov ax, [v2_vm_frame+28]
    mov bx, 4
    call v2_vm_segment
    mov ax, [v2_vm_frame+32]
    mov bx, 5
    call v2_vm_segment
    mov ax, [v2_vm_frame+12]
    mov dx, [v2_vm_frame+14]
    mov [v2_regs+16], ax
    mov [v2_regs+18], dx
    mov ax, [v2_vm_frame+8]
    and ax, 7fd5h
    or ax, 2
    mov [v2_eflags], ax
    mov ax, [v2_vm_frame+10]
    mov [v2_eflags+2], ax
    mov byte [v2_cpl], 3
    mov byte [v2_code32], 0
    call v2_mapping_changed        ; expire memos; preserve stale TLB tags/rights
    mov ax, [v2_vm_frame]
    mov [v2_decode_ip], ax
    mov word [v2_decode_ip+2], 0
    V2_WORK_SET
    jmp v2_retire_target           ; normal retirement owns old shadow lifetime
.word_return:
    V2_STACK_MODE v2_event_frontier
    call v2_stack_width
    V2_STACK_OFFSET 0
    call v2_return_logical
    jc v2_step_return
    V2_STACK_OFFSET 1
    call v2_return_logical
    jc v2_step_return
    V2_STACK_OFFSET 2
    call v2_return_logical
    jc v2_step_return
    V2_STACK_OFFSET 0
    mov [v2_vm_stack], ax
    mov [v2_vm_stack+2], dx
    call v2_return_read
    jc v2_step_return
    mov [v2_vm_frame], ax
    mov word [v2_vm_frame+2], 0
    V2_STACK_OFFSET 1
    call v2_return_read
    jc v2_step_return
    mov [v2_vm_frame+4], ax
    V2_STACK_OFFSET 2
    call v2_return_read
    jc v2_step_return
    mov [v2_vm_frame+8], ax
    mov ax, [v2_eflags+2]
    mov [v2_vm_frame+10], ax
.same_return:
    mov al, [v2_vm_frame+4]
    and al, 3
    cmp al, [v2_cpl]
    jb .inner_GP
    je .same_level
    cmp al, 3
    je v2_outer_iret
    jmp v2_event_frontier          ; other privilege returns remain closed
.inner_GP:
    mov dx, [v2_vm_frame+4]
    and dx, 0fffch
    mov al, 13
    call v2_pm_fault
    jmp v2_step_return
.same_level:
    test word [v2_vm_frame+10], 0fffeh
    jnz v2_event_frontier          ; no later-CPU flags or VM16 image invention
    mov ax, [v2_vm_frame]
    mov dx, [v2_vm_frame+2]
    mov [v2_far_offset], ax
    mov [v2_far_offset+2], dx
    mov ax, [v2_vm_frame+4]
    mov [v2_far_selector], ax
    mov bx, 2
    call v2_protected_return_prepare
    jc v2_step_return
    call v2_protected_commit
    call v2_stack_width
    mov ax, [v2_vm_stack]
    mov dx, [v2_vm_stack+2]
    xor cx, cx
    mov cl, [v2_operand_width]
    add ax, cx
    adc dx, 0
    add ax, cx
    adc dx, 0
    add ax, cx
    adc dx, 0
    mov [v2_regs+16], ax
    test byte [v2_segment_attributes+2], 40h
    jz .same_flags
    mov [v2_regs+18], dx
.same_flags:
    mov ax, [v2_vm_frame+8]
    and ax, 7fd5h
    or ax, 2
    cmp byte [v2_cpl], 0
    je .privilege_flags
    and ax, 0cfffh
    mov dx, [v2_eflags]
    and dx, 3000h
    or ax, dx
%rep 12
    shr dx, 1
%endrep
    cmp dl, [v2_cpl]
    jae .privilege_flags
    and ax, 0fdffh
    mov dx, [v2_eflags]
    and dx, 0200h
    or ax, dx
.privilege_flags:
    mov [v2_eflags], ax
    mov ax, [v2_vm_frame+10]
    mov [v2_eflags+2], ax
    V2_WORK_SET
    jmp v2_far_transfer_publish.protected_target
.GP:
    mov al, 13
    xor dx, dx
    call v2_pm_fault
    jmp v2_step_return

; CX=12 or36. Pure full old-SS logical bounds BEFORE this phase's reads.
v2_vm_span:
    mov ax, [v2_vm_stack]
    mov dx, [v2_vm_stack+2]
    dec cx
    V2_CURRENT_STACK_DOWN .SS, .width
    add ax, cx
    adc dx, 0
    jc .SS
    cmp dx, [v2_segment_limits+10]
    ja .SS
    jb .width
    cmp ax, [v2_segment_limits+8]
    ja .SS
.width:
    test byte [v2_segment_attributes+2], 40h
    jnz .valid
    or dx, dx
    jnz .wrap                     ; extendedSS16 wrap is outside this domain
.valid:
    clc
    ret
.SS:
    mov al, 12
    xor dx, dx
    jmp v2_pm_fault
.wrap:
    mov al, 13
    jmp v2_pm_outside

; The phase's SS bounds are already checked. Read the first slot normally.
; Subsequent slots may share that admitted translation and still-resident
; RAM page. Device reads and crossings retain the original per-slot order.
v2_vm_read_phase:
.retry:
    push cx
    call v2_vm_slot
    pop cx
    jc .return
    cmp [v2_vm_index], cx
    jae .complete
    cmp word [v2_operand_second_count], 0
    jne .retry
    mov ax, [v2_operand_first+2]
    cmp ax, 0ah
    jb .ram
    cmp ax, 10h
    jb .retry
.ram:
    mov si, [v2_operand_first]
    and si, 0fffh
    add si, 4
    mov bx, cx
    sub bx, [v2_vm_index]
    add bx, si
    cmp bx, 4096
    ja .retry
    mov di, [v2_vm_index]
    add di, v2_vm_frame
    mov [v2_vm_index], cx
    sub bx, si
    mov cx, bx
    shr cx, 1
    push es
    push ds
    push es
    push ds
    pop es
    pop ds
    cld
    rep movsw
    pop ds
    pop es
.complete:
    clc
.return:
    ret

; Ordered full DWORD read, including selector padding. Offset/latches survive
; nested page/provider calls; no retained frame pointer, no native LSS trick.
v2_vm_slot:
    mov ax, [v2_vm_stack]
    mov dx, [v2_vm_stack+2]
    add ax, [v2_vm_index]
    adc dx, 0
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    mov byte [v2_operand_width], 4
    mov byte [v2_operand_write], 0
    mov byte [v2_data_segment], 2
    call v2_operand_ready
    jc .done
    call v2_operand_read
    mov bx, [v2_vm_index]
    mov [v2_vm_frame+bx], ax
    mov [v2_vm_frame+bx+2], dx
    add word [v2_vm_index], 4
    clc
.done:
    ret

; AX rawselector,BX ordinal. Nonfailing canonical publication,no SS shadow.
; CF=1 iff the complete hidden cache changed. Entry callers ignore this;
; ordinary loads use it to preserve still-valid explicit memory proofs.
v2_vm_segment:
    mov si, bx
    shl si, 1
    mov [v2_segments+si], ax
    shl si, 1
    mov dx, ax
    mov dl, dh
    xor dh, dh
%rep 4
    shr dl, 1
%endrep
%rep 4
    shl ax, 1
%endrep
    cmp [v2_segment_bases+si], ax
    jne .changed
    cmp [v2_segment_bases+si+2], dx
    jne .changed
    cmp word [v2_segment_limits+si], 0ffffh
    jne .changed
    cmp word [v2_segment_limits+si+2], 0
    jne .changed
    cmp byte [v2_segment_attributes+bx], 1
    jne .changed
    cmp bx, 1
    je .code
    cmp byte [v2_segment_access+bx], 93h
    jne .changed
    clc
    ret
.code:
    cmp byte [v2_segment_access+bx], 9bh
    jne .changed
    clc
    ret
.changed:
    mov byte [v2_segment_access+bx], 93h
    mov byte [v2_segment_attributes+bx], 1
    cmp bx, 1
    jne .base
    mov byte [v2_segment_access+bx], 9bh
.base:
    mov [v2_segment_bases+si], ax
    mov [v2_segment_bases+si+2], dx
    mov word [v2_segment_limits+si], 0ffffh
    mov word [v2_segment_limits+si+2], 0
    stc
    ret

%ifndef V2_CHECKED_COPY
section .bss
v2_vm_frame resb 36
v2_vm_stack resd 1
v2_vm_index resw 1
%endif ; shared native data

%include "src/v2/outer_iret.inc"
section .text
