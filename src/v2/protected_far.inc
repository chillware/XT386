; Same-CPL0 ordinary code far CALL/RETF, original386/SS16/operand16-or32.
; Architectural scalar latches only; no generic span journal or pinned frame.
section .text
v2_protected_far_call:
    V2_STACK_MODE v2_event_frontier
    mov ax, [v2_far_selector]
    mov bx, 2
    mov byte [v2_far_gate_request], 1
    call v2_protected_validate
    mov al, [v2_far_gate_request]
    mov byte [v2_far_gate_request], 0
    jc v2_step_return
    cmp al, 2
    je .gate16
    call v2_stack_width
    mov byte [v2_operand_write], 2
    mov bx, 2
    call v2_pm_memory_rights
    jc v2_step_return
    call v2_decode_next_ip
    mov ax, [v2_decode_ip]
    mov dx, [v2_decode_ip+2]
    mov [v2_stack_target], ax
    mov [v2_stack_target+2], dx
    mov ax, [v2_regs+16]
    xor dx, dx
    cmp byte [v2_stack_address32], 0
    je .old_pointer
    mov dx, [v2_regs+18]
.old_pointer:
    xor cx, cx
    mov cl, [v2_operand_width]
    sub ax, cx
    sbb dx, 0
    cmp byte [v2_stack_address32], 0
    jne .first_pointer
    xor dx, dx
.first_pointer:
    mov [v2_event_slots], ax
    mov [v2_far_slot_high], dx
    sub ax, cx
    sbb dx, 0
    cmp byte [v2_stack_address32], 0
    jne .second_pointer
    xor dx, dx
.second_pointer:
    mov [v2_event_slots+2], ax
    mov [v2_far_slot_high+2], dx
    mov word [v2_event_index], 0
.logical:
    mov bx, [v2_event_index]
    mov ax, [v2_event_slots+bx]
    mov dx, [v2_far_slot_high+bx]
    call v2_return_logical
    jc v2_step_return
    add word [v2_event_index], 2
    cmp word [v2_event_index], 4
    jb .logical
    call v2_protected_target       ; stack #SS precedes target-offset #GP
    jc v2_step_return
    call v2_protected_accessed_prepare
    jc v2_step_return
    call v2_stack_width            ; descriptor helper used width1/8
%ifndef V2_TEMPLATE_TRANSLATION
    ; A current explicit SS write memo already proves the complete four-byte
    ; frame's limits,permissions,A/D and native residency. This shortcut is
    ; AFTER original selector/logical-slot/target validation. Restrict A1 so
    ; no deferred descriptor store/provider operation follows the frame.
    cmp byte [v2_operand32], 0
    jne .checked_frame
    cmp byte [v2_stack_address32], 0
    jne .checked_frame
    cmp byte [v2_provider_active], 0
    jne .checked_frame
    test byte [v2_pm_descriptor+5], 1
    jz .checked_frame
    V2_SCALAR_LAST si,5
    mov di, [v2_event_slots+2]
    sub di, [si+SC_FIRST]
    mov cx, [si+SC_STACK_END]
    sub cx, 2
    jbe .checked_frame            ; full two-word frame,not merely top slot
    cmp di, cx
    jae .checked_frame
    add di, [si+SC_OFFSET]
    mov es, [si+SC_FRAME]
    mov bx, [si+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    mov ax, [v2_segments+2]
    mov [es:di+2], ax             ; oldCS first,then the already-decoded IP
    mov ax, [v2_stack_target]
    mov [es:di], ax
.memo_committed:
    mov ax, [si+SC_PHYSICAL]
    mov dx, [si+SC_PHYSICAL+2]
    add ax, di
    adc dx, 0
    call v2_operand_written       ; same dirty/physical-code-alias publication
    jmp .commit_cache             ; no fallible operation after first store
.checked_frame:
%endif
    mov byte [v2_event_pass], 2
.prepare:
    mov word [v2_event_index], 0
.slot:
    mov bx, [v2_event_index]
    mov ax, [v2_event_slots+bx]
    mov [v2_immediate], ax
    mov dx, [v2_far_slot_high+bx]
    mov [v2_immediate+2], dx
    mov byte [v2_data_segment], 2
    mov byte [v2_operand_write], 2
    call v2_operand_ready
    jc v2_step_return
    add word [v2_event_index], 2
    cmp word [v2_event_index], 4
    jb .slot
    dec byte [v2_event_pass]
    jnz .prepare
    cmp byte [v2_pm_accessed_pending], 0
    je .verify
    mov ax, [v2_pm_accessed_physical]
    mov dx, [v2_pm_accessed_physical+2]
    call v2_resolve_ram            ; final allocating helper, no saved pointer
    jc v2_event_native_error
.verify:
    mov byte [v2_event_pass], 0
.bytes_pass:
    mov word [v2_event_index], 0
.bytes_slot:
    xor dx, dx
    mov ax, [v2_segments+2]
    cmp word [v2_event_index], 0
    je .value
    mov ax, [v2_stack_target]
    mov dx, [v2_stack_target+2]
.value:
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    mov word [v2_event_byte], 0
.byte:
    call v2_far_stack_address
    jc v2_step_return
    call v2_operand_rom
    jz .next
    call v2_physical_lookup
    jc .ownership
    cmp byte [v2_event_pass], 0
    je .next
    mov bx, [v2_event_byte]
    mov cl, [v2_operand_value+bx]
    mov [es:si], cl
    call v2_operand_written
.next:
    inc word [v2_event_byte]
    xor ax, ax
    mov al, [v2_operand_width]
    cmp [v2_event_byte], ax
    jb .byte
    add word [v2_event_index], 2
    cmp word [v2_event_index], 4
    jb .bytes_slot
    cmp byte [v2_pm_accessed_pending], 0
    je .accessed_ready
    mov ax, [v2_pm_accessed_physical]
    mov dx, [v2_pm_accessed_physical+2]
    call v2_physical_lookup
    jc .ownership
    cmp byte [v2_event_pass], 0
    je .accessed_ready
    mov cl, [v2_pm_new_access]
    mov [es:si], cl                ; old snapshot OR1 after explicit frame
    call v2_operand_written
.accessed_ready:
    inc byte [v2_event_pass]
    cmp byte [v2_event_pass], 2
    jb .bytes_pass
.commit_cache:
    call v2_protected_commit
    mov ax, [v2_event_slots+2]
    mov [v2_regs+16], ax            ; highESP unchanged for SS.B0
    cmp byte [v2_stack_address32], 0
    je .published
    mov ax, [v2_far_slot_high+2]
    mov [v2_regs+18], ax
.published:
    jmp v2_far_transfer_publish.protected_target
.ownership:
    mov ax, 0fe02h
    jmp v2_event_native_error

%include "src/v2/call_gate16.inc"

; Previously checked two return slots are already snapshotted through OLD SS.
v2_protected_far_return:
    mov al, [v2_far_selector]
    and al, 3
    cmp al, [v2_cpl]
    jb .inner_GP
    jne .outer
    mov ax, [v2_far_selector]
    mov bx, 2
    call v2_protected_return_prepare
    jc v2_step_return
    call v2_protected_commit
    call v2_stack_width
    xor ax, ax
    mov al, [v2_operand_width]
    shl ax, 1
    xor dx, dx
    add ax, [v2_stack_adjust]
    adc dx, 0
    add [v2_regs+16], ax
    adc dx, 0
    test byte [v2_segment_attributes+2], 40h
    jz .published
    add [v2_regs+18], dx
.published:
    jmp v2_far_transfer_publish.protected_target
.inner_GP:
    mov dx, [v2_far_selector]
    and dx, 0fffch
    mov al, 13
    call v2_pm_fault
    jmp v2_step_return
.outer:
    cmp byte [v2_operand32], 0
    jne .unsupported_outer
    cmp byte [v2_cpl], 0
    jne .unsupported_outer
    cmp al, 3
    jne .unsupported_outer
    jmp v2_outer_retf16
.unsupported_outer:
    xor cx, cx
    mov cl, [v2_operand_width]
    shl cx, 1
    shl cx, 1
    dec cx                        ; original logical outer frame+cleanup
    mov ax, [v2_regs+16]
    xor dx, dx
    test byte [v2_segment_access+2], 4
    jnz .outer_expand_down
    add ax, [v2_stack_adjust]
    adc dx, 0
    add ax, cx
    adc dx, 0
    cmp dx, [v2_segment_limits+10]
    ja .SS
    jb .outside
    cmp ax, [v2_segment_limits+8]
    ja .SS
    jmp .outside
.outer_expand_down:
    test byte [v2_segment_attributes+2], 40h
    jz .outer_expand_pointer
    mov dx, [v2_regs+18]
.outer_expand_pointer:
    add ax, [v2_stack_adjust]
    adc dx, 0
    jc .SS
    call V2_EXPAND_STACK_RANGE
    jc .SS
.outside:
    mov ax, [v2_far_selector]
    mov bx, 2
    call v2_protected_validate_outer
    jc v2_step_return
    mov al, 2
    call v2_pm_outside             ; no outerSS/SP reads or accessed stores
    jmp v2_step_return
.SS:
    mov al, 12
    xor dx, dx
    call v2_pm_fault
    jmp v2_step_return

; Pure SS16 byte address and already prepared translation. No walk/provider.
v2_far_stack_address:
    mov bx, [v2_event_index]
    mov ax, [v2_event_slots+bx]
    mov dx, [v2_far_slot_high+bx]
    add ax, [v2_event_byte]
    adc dx, 0
    add ax, [v2_segment_bases+8]
    adc dx, [v2_segment_bases+10]
    jc .outside
    test word [v2_cr0+2], 8000h
    jz .physical
    mov cx, ax
    and cx, 0fffh
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
    and bh, 7fh
    shr bx, 1
    shr bx, 1
    shr bx, 1
    cmp [v2_tlb_tags+bx], dx
    jne .ownership
    mov ax, [v2_tlb_page_rights+bx]
    and ax, 6000h
    cmp ax, 6000h                 ; valid and first-write D already prepared
    jne .ownership
    mov ax, [v2_tlb_page_rights+bx]
    and ax, 7ffh
    mov dx, ax
%rep 4
    shr dx, 1
%endrep
%rep 12
    shl ax, 1
%endrep
    or ax, cx
.physical:
    jmp v2_map_physical
.ownership:
    mov ax, 0fe02h
    jmp v2_event_native_error
.outside:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret
