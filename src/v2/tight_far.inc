; Prefixless real/VM word far transfers. Complete old source/target/SS
; proofs precede in-place stores or context. Protected word sources may reuse
; complete decode/memo proofs,then run the ORIGINAL descriptor/frame checks.
; Task/prefix/crossing and missing-proof forms keep first-byte checked decode.
section .text
%ifdef V2_TEMPLATE_TRANSLATION
v2_tight_far_group:
v2_tight_far_immediate:
v2_tight_far_return16:
    jmp v2_tight_to_checked
%else
v2_tight_far_group:
    cmp cl, 0ffh
    V2_TIGHT_FALLBACK jne,2
    mov al, ch
    and al, 38h
    cmp al, 18h
    je v2_tight_far_memory
    cmp al, 28h
    je v2_tight_far_memory
    cmp al, 10h
    je v2_tight_near_memory
    cmp al, 30h
    je v2_tight_push_memory
    jmp v2_tight_to_checked_2

; This prefix path follows the prefix and ModR/M validation. Only ES:FF /6
; uses the existing read-then-stack proofs. Other group forms restart intact.
v2_tight_prefixed_push_group:
    cmp cl,0ffh
    V2_TIGHT_FALLBACK jne,3
    mov al,ch
    and al,38h
    cmp al,30h
    V2_TIGHT_FALLBACK jne,3
    cmp word [v2_tight_override_memo],v2_scalar_memos
    V2_TIGHT_FALLBACK jne,3
    test word [v2_eflags+2],2
    V2_TIGHT_FALLBACK jnz,3
    call v2_tight_real_segment_ea
    mov bp,[v2_tight_override_memo]
    jmp short v2_tight_push_memory.source

v2_tight_push_memory:
    xor bx, bx
    mov bl, ch
    shl bx, 1
    call word [v2_tight_ea_table+bx]
.source:
    sub di, [bp+SC_FIRST]
    cmp di, [bp+SC_WORD_END]
    jae .source_miss
    add di, [bp+SC_OFFSET]
    mov cx, [bp+SC_REFERENCE]
    mov es, [bp+SC_FRAME]
.read:
    mov ax, [es:di]             ; snapshot the source before touching the stack
    mov es, [v2_direct_frame]
    mov di, [v2_regs+16]
    sub di, 2
    call v2_tight_stack_write
    jc v2_tight_memory_miss
.commit:
    mov bx, cx
    mov byte [bx], V2_FRAME_TOUCHED
    mov [es:di], ax
    sub word [v2_regs+16], 2
    jmp v2_tight_memory_written ; ordered dirty and code invalidation

.source_miss:
    test word [v2_cr0],1
    jnz v2_tight_memory_miss
    test word [v2_cr0+2],8000h
    jnz v2_tight_memory_miss
    test word [v2_eflags+2],2
    jnz v2_tight_memory_miss
    mov al,[v2_provider_active]
    or al,[v2_page_system]
    jnz v2_tight_memory_miss
    add di,[bp+SC_FIRST]
    xor bx,bx
    call v2_tight_real_resident_source
    jc v2_tight_memory_miss
    mov cx,bx
    jmp short .read

v2_tight_far_immediate:
    mov [v2_opcode], al
    mov byte [v2_tight_memory_length], 5
    mov word [v2_tight_memory_memo], 0
    es lodsw
    mov [v2_far_offset], ax
    mov word [v2_far_offset+2], 0
    es lodsw
    mov [v2_far_selector], ax
    jmp v2_tight_far_target

v2_tight_far_memory:
    mov [v2_opcode], cl
    mov [v2_indirect_kind], al
    xor bx, bx
    mov bl, ch
    shl bx, 1
    call word [v2_tight_ea_table+bx]
    sub di, [bp+SC_FIRST]
    mov ax, [bp+SC_WORD_END]
    sub ax, 2
    jbe v2_tight_memory_miss
    cmp di, ax
    jae v2_tight_memory_miss
    add di, [bp+SC_OFFSET]
    mov es, [bp+SC_FRAME]
    mov ax, [es:di]
    mov [v2_far_offset], ax
    mov word [v2_far_offset+2], 0
    mov ax, [es:di+2]
    mov [v2_far_selector], ax
    mov [v2_tight_memory_memo], bp

v2_tight_far_target:
    test word [v2_cr0], 1
    jz .real_target
    test word [v2_eflags+2], 2
    jz v2_tight_far_protected_target
.real_target:
    cmp word [v2_segment_limits+6], 0
    jne .valid
    mov ax, [v2_far_offset]
    cmp ax, [v2_segment_limits+4]
    ja v2_tight_memory_miss
.valid:
    cmp byte [v2_opcode], 9ah
    je v2_tight_far_call
    cmp byte [v2_opcode], 0ffh
    jne v2_tight_far_jump
    cmp byte [v2_indirect_kind], 18h
    jne v2_tight_far_jump

v2_tight_far_call:
    mov di, [v2_regs+16]
    sub di, 4                   ; SP0 can use FFFC..FFFF; crossings decline
    mov [v2_event_slots+2], di
    V2_SCALAR_LAST bp,5
    sub di, [bp+SC_FIRST]
    mov cx, [bp+SC_STACK_END]
    sub cx, 2
    jbe v2_tight_memory_miss
    cmp di, cx
    jae v2_tight_memory_miss
    add di, [bp+SC_OFFSET]
    call v2_tight_far_reference  ; all proofs complete,not on a failed probe
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    call v2_tight_far_origin
    mov es, [bp+SC_FRAME]
    mov ax, [v2_segments+2]
    mov [es:di+2], ax            ; architectural push order: old CS,return IP
    mov ax, [v2_stack_target]
    mov [es:di], ax
v2_tight_far_call_frame_ready:
    mov ax, [bp+SC_PHYSICAL]
    mov dx, [bp+SC_PHYSICAL+2]
    add ax, di
    push si
    call v2_operand_written      ; ordered dirty/SMC metadata after stores
    pop si
    mov ax, [v2_event_slots+2]
    mov [v2_regs+16], ax
    jmp v2_tight_far_publish

v2_tight_far_jump:
    call v2_tight_far_reference
    call v2_tight_far_origin
v2_tight_far_jump_ready:
    jmp v2_tight_far_publish

v2_tight_far_return16:
    mov [v2_opcode], al
    mov byte [v2_tight_memory_length], 1
    mov word [v2_stack_adjust], 0
    cmp al, 0cah
    jne .frame
    es lodsw
    mov [v2_stack_adjust], ax
    mov byte [v2_tight_memory_length], 3
.frame:
    mov di, [v2_regs+16]
    V2_SCALAR_LAST bp,4
    sub di, [bp+SC_FIRST]
    mov cx, [bp+SC_STACK_END]
    sub cx, 2
    jbe v2_tight_memory_miss
    cmp di, cx
    jae v2_tight_memory_miss
    add di, [bp+SC_OFFSET]
    mov es, [bp+SC_FRAME]
    mov ax, [es:di]
    mov [v2_far_offset], ax
    mov word [v2_far_offset+2], 0
    mov ax, [es:di+2]
    mov [v2_far_selector], ax
    test word [v2_cr0], 1
    jz .real_target
    test word [v2_eflags+2], 2
    jz v2_tight_far_protected_return
.real_target:
    cmp word [v2_segment_limits+6], 0
    jne .valid
    mov ax, [v2_far_offset]
    cmp ax, [v2_segment_limits+4]
    ja v2_tight_memory_miss
.valid:
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    call v2_tight_far_origin
    mov ax, [v2_stack_adjust]
    add ax, 4
    add [v2_regs+16], ax         ; preserve upperESP,skip cleanup bytes unread
v2_tight_far_return_ready:
v2_tight_far_publish:
    mov ax, [v2_far_selector]
    mov bx, 2
    call v2_publish_real_segment
    mov ax, [v2_far_offset]
    mov [v2_decode_ip], ax
    mov word [v2_decode_ip+2], 0
    mov es, [v2_direct_frame]
    mov bp, si                   ; existing target retirement owns buffer expiry
v2_tight_retire_1006:
    jmp v2_complex_retire_target

; Only source decoding is replaced. Publish the first IP/previous completed
; instructions before calling any fallible descriptor,stack or provider helper.
; The original CALL still validates both logical slots before target offset,
; prepares A/D/residency,commits the ordered frame,then publishes CPU state.
v2_tight_far_protected_target:
    call v2_tight_far_reference
    call v2_tight_far_protected_origin
    jmp v2_far_jump_target

; Both old SS16 word slots were proved and snapshotted above. The original
; RETF validator retains selector/privilege/target/accessed and outer-return
; ordering. Missing/SS32/cross-page proofs never reach this entry.
v2_tight_far_protected_return:
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    call v2_tight_far_protected_origin
    mov byte [v2_stack_address32], 0
    jmp v2_protected_far_return

v2_tight_far_protected_origin:
    call v2_tight_far_origin
    mov bp, si                   ; exact end for checked nextIP/fault diagnostics
    mov byte [v2_operand32], 0
    mov byte [v2_address32], 0
    mov byte [v2_segment_override], 0
    ret

; Metadata-only after the complete memory-source and destination proofs.
v2_tight_far_reference:
    mov bx, [v2_tight_memory_memo]
    or bx, bx
    jz .done
    mov bx, [bx+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
.done:
    ret

; NativeSI is the old code cursor;publish the exact origin/prior successes
; once. Both callers preserve all source/target fields before coming here.
v2_tight_far_origin:
    push si
    xor ax, ax
    mov al, [v2_tight_memory_length]
    sub si, ax
    mov [v2_instruction_start], si
    call v2_tight_publish_cursor
    pop si
    call v2_tight_leave_interval
    mov ax, si
    add ax, [v2_tight_ip_bias]
    mov [v2_stack_target], ax
    mov word [v2_stack_target+2], 0
    ret

; Near word CALL uses the current source and SS16-write proof. Snapshot the
; target before preparing the push because the source may alias the stack.
v2_tight_near_memory:
    xor bx, bx
    mov bl, ch
    shl bx, 1
    call word [v2_tight_ea_table+bx]
    sub di, [bp+SC_FIRST]
    cmp di, [bp+SC_WORD_END]
    jae v2_tight_memory_miss
    add di, [bp+SC_OFFSET]
    mov es, [bp+SC_FRAME]
    mov ax, [es:di]
    cmp ax, [v2_tight_limit]
    ja v2_tight_memory_miss
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    mov di, [v2_regs+16]
    sub di, 2
    call v2_tight_stack_write
    jc v2_tight_memory_miss
v2_tight_near_memory_commit:
    mov cx, ax
    mov ax, si
    add ax, [v2_tight_ip_bias]
    mov [es:di], ax
    sub word [v2_regs+16], 2
    V2_TIGHT_WRITTEN v2_tight_stack_call_committed,0
%endif
