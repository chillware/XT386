; Checked CPL0/PG0 bootstrap.
; Descriptor and new-cache fields are architectural values, not a RAM journal.
; This module is under integration; no guest CPU state is injected by a host.
%ifndef V2_SHARED_DATA_ONLY
section .text
v2_pm_reset:
    V2_FLAT_CONTEXT_CHANGED
    mov word [v2_pm_fault_vector], 0ffffh
    mov word [v2_pm_fault_error], 0
    mov word [v2_pm_reason], 0
    mov byte [v2_code32], 0
    ret

; Native helper returns CF1 through its actual caller. Never manufacture an
; exception frame while protected IDT delivery is outside this domain.
v2_pm_fault:
    xor ah, ah
    mov [v2_pm_fault_vector], ax
    mov [v2_pm_fault_error], dx
    mov word [v2_pm_reason], 0
    mov word [v2_stop], 5          ; detected protected exception, undelivered
    stc
    ret
v2_pm_outside:
    xor ah, ah
    mov [v2_pm_reason], ax
    mov word [v2_pm_fault_vector], 0ffffh
    mov word [v2_pm_fault_error], 0
    mov word [v2_stop], V2_FRONTIER
    stc
    ret

; BX=segment ordinal, operand_write=0 read or nonzero write/RMW. Called
; before offset checks. Preserve the live offset, index and pure-check ABI.
v2_pm_memory_rights:
    test word [v2_eflags+2], 2
    jnz .vm
    push ax
    test byte [v2_segment_attributes+bx], 1
    jz .invalid
    mov al, [v2_segment_access+bx]
    test al, 8
    jz .data
    cmp byte [v2_operand_write], 0
    jne .invalid
    test al, 2
    jz .invalid
    jmp .valid
.data:
    cmp byte [v2_operand_write], 0
    je .valid
    test al, 2
    jz .invalid
.valid:
    pop ax
.vm:
    clc
    ret
.invalid:
    pop ax
    mov al, 13
    cmp bx, 2
    jne .fault
    mov al, 12
.fault:
    xor dx, dx
    jmp v2_pm_fault

; AX=selector, BX=selector-byte index. CS target is in far_offset. All source
; and target checks precede accessed-byte preparation/store and cache publish.
v2_protected_prepare:
    call v2_protected_validate
    jmp v2_protected_prepare_checked
v2_protected_return_prepare:
    call v2_protected_validate_return
v2_protected_prepare_checked:
    jc .failed
    call v2_protected_target
    jc .failed
    jmp v2_protected_accessed
.failed:
    ret

; Validation snapshots architectural cache fields only. CALL supplies its
; stack-before-target ordering; no descriptor accessed store occurs here.
v2_protected_validate:
    mov byte [v2_pm_outer_return], 0
    jmp v2_protected_validate_entry
v2_protected_validate_outer:
    mov byte [v2_pm_outer_return], 1
    jmp v2_protected_validate_entry
v2_protected_validate_return:
    mov byte [v2_pm_outer_return], 2
v2_protected_validate_entry:
    mov [v2_pm_selector], ax
    mov [v2_pm_destination], bx
    and ax, 0fffch
    jz .null
    test al, 4
    jnz .LDT
    mov ax, [v2_pm_selector]
    and ax, 0fff8h
    mov dx, ax
    add dx, 7
    cmp dx, [v2_gdtr]
    ja .GP
    xor dx, dx
    add ax, [v2_gdtr+2]
    adc dx, [v2_gdtr+4]
    jc .address_domain
.descriptor_address_ready:
    mov [v2_pm_descriptor_address], ax
    mov [v2_pm_descriptor_address+2], dx
    mov byte [v2_operand_width], 8
    mov byte [v2_operand_write], 0
    call v2_descriptor_lookup
    jnc .ready
    mov ax, [v2_pm_descriptor_address]
    mov dx, [v2_pm_descriptor_address+2]
    mov cx, 7
    mov byte [v2_page_system], 1
    call v2_operand_ready.linear_ready
    mov byte [v2_page_system], 0
    jc .failed
    mov es, [v2_operand_first_frame]
    mov si, [v2_operand_first]
    and si, 0fffh
    mov di, v2_pm_descriptor
    mov cx, 4
.read:
    call v2_pointer_word
    mov [di], ax
    add di, 2
    loop .read
    mov al, [v2_pm_descriptor+5]
    test al, 10h
    jz .system
    mov bx, [v2_pm_destination]
    cmp bx, 2
    je .code
    cmp bx, 4
    je .stack
    test al, 8
    jz .data_privilege
    test al, 2
    jz .GP
    test al, 4
    jnz .conforming_data
.data_privilege:
    mov ah, al
    and ah, 60h
%rep 5
    shr ah, 1
%endrep
    mov dl, [v2_pm_selector]
    and dl, 3
    cmp dl, ah                    ; CPL0, max(CPL,RPL) = RPL
    ja .GP
    cmp [v2_cpl], ah
    ja .GP
    jmp .type_valid
.conforming_data:
    jmp .type_valid
.stack:
    test al, 8
    jnz .GP
    test al, 2
    jz .GP
    cmp byte [v2_pm_outer_return], 3
    je .outer_stack
    mov ah, al
    and ah, 60h
%rep 5
    shr ah, 1
%endrep
    cmp ah, [v2_cpl]
    jne .GP
    mov dl, [v2_pm_selector]
    and dl, 3
    cmp dl, [v2_cpl]
    jne .GP
    jmp .type_valid
.outer_stack:
    mov ah, al
    and ah, 60h
    cmp ah, 60h
    jne .GP
    mov ah, [v2_pm_selector]
    and ah, 3
    cmp ah, 3
    jne .GP
    jmp .type_valid
.code:
    test al, 8
    jz .GP
    cmp byte [v2_pm_outer_return], 1
    je .outer_code
    mov ah, al
    and ah, 60h
%rep 5
    shr ah, 1
%endrep
    cmp ah, [v2_cpl]
    ja .GP
    test al, 4
    jnz .type_valid
    cmp ah, [v2_cpl]
    jne .GP
    mov dl, [v2_pm_selector]
    and dl, 3
    cmp dl, [v2_cpl]
    ja .GP
    cmp byte [v2_pm_outer_return], 2
    jne .type_valid
    cmp dl, [v2_cpl]
    jne .GP                       ; same-level return; outer route stays explicit
    jmp .type_valid
.outer_code:
    mov ah, al
    and ah, 60h
%rep 5
    shr ah, 1
%endrep
    mov dl, [v2_pm_selector]
    and dl, 3
    cmp ah, dl
    ja .GP
    test al, 4
    jnz .type_valid
    cmp ah, dl
    jne .GP
.type_valid:
    test byte [v2_pm_descriptor+6], 20h
    jz .defined_attributes
    test al, 8
    jnz .reserved_domain          ; code admission unchanged
    ; Original MOV load operation checks type/privilege/presence,not this
    ; data-descriptor field. Intel231630-001 Fig4-6 marks it zero for FUTURE
    ; compatibility. Decode only the original defined data-cache fields;
    ; leave all descriptor RAM bits intact (no later L-bit interpretation).
.defined_attributes:
    test al, 80h
    jz .not_present
    cmp bx, 2
    jne .data_domain
    cmp byte [v2_pm_outer_return], 0
    jne .return_code
    mov ah, [v2_cpl]
    and byte [v2_pm_selector], 0fch
    or [v2_pm_selector], ah       ; direct transfer publishes current CPL
.return_code:
    test al, 2
    jz .execute_only_domain
    jmp .decode_and_publish
.data_domain:
    test al, 8
    jz .decode_and_publish
    test al, 4
    jz .decode_and_publish
    test al, 60h
    jnz .privilege_domain
    jmp .decode_and_publish
.decode_and_publish:
    call .decode
    call v2_descriptor_publish
    ret
.decode:
    mov ax, [v2_pm_descriptor]
    xor dx, dx
    mov dl, [v2_pm_descriptor+6]
    and dx, 0fh
    test byte [v2_pm_descriptor+6], 80h
    jz .limit
%rep 12
    shl ax, 1
    rcl dx, 1
%endrep
    or ax, 0fffh
.limit:
    mov [v2_pm_new_limit], ax
    mov [v2_pm_new_limit+2], dx
.base:
    mov ax, [v2_pm_descriptor+2]
    mov dl, [v2_pm_descriptor+4]
    mov dh, [v2_pm_descriptor+7]
    mov [v2_pm_new_base], ax
    mov [v2_pm_new_base+2], dx
    mov al, [v2_pm_descriptor+5]
    or al, 1
    mov [v2_pm_new_access], al
    mov al, [v2_pm_descriptor+6]
    and al, 0d0h
    or al, 1
    mov [v2_pm_new_attributes], al
.ready:
    clc
    ret
.null:
    cmp bx, 2
    je .target_GP
    cmp bx, 4
    je .target_GP
    mov word [v2_pm_new_base], 0
    mov word [v2_pm_new_base+2], 0
    mov word [v2_pm_new_limit], 0
    mov word [v2_pm_new_limit+2], 0
    mov byte [v2_pm_new_access], 0
    mov byte [v2_pm_new_attributes], 0
    jmp .ready
.not_present:
    mov al, 11
    cmp byte [v2_pm_outer_return], 3
    je .selector_fault          ; original IRET outer-SS operation: NP,not MOVSS
    cmp bx, 4
    jne .selector_fault
    mov al, 12
    jmp .selector_fault
.GP:
    mov al, 13
.selector_fault:
    mov dx, [v2_pm_selector]
    and dx, 0fffch
    jmp v2_pm_fault
.target_GP:
    mov al, 13
    xor dx, dx
    jmp v2_pm_fault
.system:
    cmp byte [v2_pm_outer_return], 0
    jne .GP                       ; RET cannot select a gate or task
    cmp word [v2_pm_destination], 2
    jne .GP
    mov al, [v2_pm_descriptor+5]
    and al, 0fh
    cmp al, 1
    je .system_domain
    cmp al, 4
    je .system_domain
    cmp al, 5
    je .system_domain
    cmp al, 9
    je .system_domain
    cmp al, 0ch
    jne .GP
.system_domain:
    mov al, [v2_pm_descriptor+5]
    mov ah, al
    and ah, 60h
%rep 5
    shr ah, 1
%endrep
    mov dl, [v2_pm_selector]
    and dl, 3
    cmp dl, ah
    ja .GP
    cmp [v2_cpl], ah
    ja .GP
    test al, 80h
    jnz .system_present
    mov al, 11                   ; system selector, never the SS destination
    jmp .selector_fault
.system_present:
    cmp byte [v2_far_gate_request], 1
    jne .system_outside
    and al, 0fh
    cmp al, 4
    jne .system_outside
    mov byte [v2_far_gate_request], 2 ; admitted type, gate bytes still latched
    clc
    ret
.system_outside:
    mov al, 3
    jmp v2_pm_outside
.LDT:
    ; TI selects the already loaded LDTR cache,not a fresh GDT lookup.
    ; Keep the common type/privilege/presence/accessed/publication order.
    cmp byte [v2_system_LDTR+12], 0
    je .GP
    mov ax, [v2_pm_selector]
    and ax, 0fff8h
    mov dx, ax
    add dx, 7
    cmp word [v2_system_LDTR+8], 0
    jne .LDT_base
    cmp dx, [v2_system_LDTR+6]
    ja .GP
.LDT_base:
    xor dx, dx
    add ax, [v2_system_LDTR+2]
    adc dx, [v2_system_LDTR+4]
    jc .address_domain
    jmp .descriptor_address_ready
.privilege_domain:
    mov al, 2
    jmp v2_pm_outside
.stack32_domain:
    mov al, 6
    jmp v2_pm_outside
.execute_only_domain:
    mov al, 10
    jmp v2_pm_outside
.reserved_domain:
    mov al, 11
    jmp v2_pm_outside
.address_domain:
    mov al, 16
    jmp v2_pm_outside
.failed:
    stc
    ret

; Target check is separate so CALL can check the old stack first.
v2_protected_target:
    cmp word [v2_pm_destination], 2
    jne .valid
    mov ax, [v2_pm_new_limit]
    mov dx, [v2_pm_new_limit+2]
    cmp dx, [v2_far_offset+2]
    jb .invalid
    ja .valid
    cmp ax, [v2_far_offset]
    jb .invalid
.valid:
    clc
    ret
.invalid:
    mov al, 13
    xor dx, dx
    jmp v2_pm_fault

; Prepare the sole architectural accessed-byte destination. A caller may
; defer its actual store until after explicit frame bytes, without pointers.
v2_protected_accessed_prepare:
    mov byte [v2_pm_accessed_pending], 0
    test byte [v2_pm_new_attributes], 1
    jz .ready                    ; null data cache
    test byte [v2_pm_descriptor+5], 1
    jnz .ready
    mov ax, [v2_pm_descriptor_address]
    mov dx, [v2_pm_descriptor_address+2]
    add ax, 5
    adc dx, 0
    mov byte [v2_operand_width], 1
    mov byte [v2_operand_write], 2
    xor cx, cx
    mov byte [v2_page_system], 1
    call v2_operand_ready.linear_ready
    mov byte [v2_page_system], 0
    jc .failed
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    mov [v2_pm_accessed_physical], ax
    mov [v2_pm_accessed_physical+2], dx
    cmp word [v2_operand_first_frame], 0
    je .ready                    ; unchanged virtual readonly-ROM policy
    mov byte [v2_pm_accessed_pending], 1
.ready:
    clc
.failed:
    ret
v2_protected_accessed:
    call v2_protected_accessed_prepare
    jc .failed
    cmp byte [v2_pm_accessed_pending], 0
    je .ready
    mov al, [v2_pm_new_access]
    mov [v2_operand_value], al
    call v2_operand_store
.ready:
    clc
.failed:
    ret

; Complete validated architectural cache, after its accessed update. No native
; provider, validation or allocation may occur after this publication starts.
v2_protected_commit:
    mov bx, [v2_pm_destination]
    mov ax, [v2_pm_selector]
    mov [v2_segments+bx], ax
    ; Validation/accessed-byte effects already completed. A descriptor reload
    ; may retain explicit proofs only if EVERY hidden address/rights field
    ; is identical. Provider eviction and mode/CPL/CR3 expiry remain separate.
    mov si, bx
    shl si, 1
    mov ax, [v2_pm_new_base]
    cmp [v2_segment_bases+si], ax
    jne .changed
    mov ax, [v2_pm_new_base+2]
    cmp [v2_segment_bases+si+2], ax
    jne .changed
    mov ax, [v2_pm_new_limit]
    cmp [v2_segment_limits+si], ax
    jne .changed
    mov ax, [v2_pm_new_limit+2]
    cmp [v2_segment_limits+si+2], ax
    jne .changed
    shr bx, 1
    mov al, [v2_pm_new_access]
    cmp [v2_segment_access+bx], al
    jne .changed
    mov al, [v2_pm_new_attributes]
    cmp [v2_segment_attributes+bx], al
    je .proof_kept
.changed:
    mov bx, [v2_pm_destination]
    call v2_scalar_forget_segment
    mov word [v2_segment_frames+bx], 0
    mov word [v2_segment_page_keys+bx], 0ffffh
    mov word [v2_segment_references+bx], 0
    mov si, bx
    shl bx, 1
    mov ax, [v2_pm_new_base]
    mov dx, [v2_pm_new_base+2]
    mov [v2_segment_bases+bx], ax
    mov [v2_segment_bases+bx+2], dx
    mov ax, [v2_pm_new_limit]
    mov dx, [v2_pm_new_limit+2]
    mov [v2_segment_limits+bx], ax
    mov [v2_segment_limits+bx+2], dx
    mov bx, si
    shr bx, 1
    mov al, [v2_pm_new_access]
    mov [v2_segment_access+bx], al
    mov al, [v2_pm_new_attributes]
    mov [v2_segment_attributes+bx], al
.proof_kept:
    ; Keep the existing native publication ABI as well as all architectural
    ; values,including CS invalidation and an SS shadow on identical reloads.
    mov si, [v2_pm_destination]
    mov bx, si
    shr bx, 1
    mov ax, [v2_pm_new_limit]
    mov dx, [v2_pm_new_limit+2]
    mov al, [v2_pm_new_attributes]
    cmp bx, 1
    jne .stack
    and al, 40h
%rep 6
    shr al, 1
%endrep
    mov [v2_code32], al
    V2_FLAT_CONTEXT_CHANGED
    mov word [v2_window_frame], 0
    mov word [v2_window_length], 0
    mov word [v2_window_end], v2_fetch_window
    mov word [v2_buffer_safe_end], v2_fetch_window-1
    V2_CODE_INVALID
.stack:
    cmp bx, 2
    jne .code_work
    mov byte [v2_interrupt_shadow], 3
    jmp .boundary
.code_work:
    cmp bx, 1
    jne .done
.boundary:
    ; CS changes decoding and SS changes the interrupt shadow. The other
    ; data loads already expired their own proofs above and queue no event.
    V2_COLD_WORK_SET
.done:
    clc
    ret

; Strict admitted PE-clear domain plus source-qualified retained writable data.
v2_real_return_cache_check:
    xor bx, bx
.cache:
    test byte [v2_segment_attributes+bx], 1
    jz .outside
    mov si, bx
    shl si, 1
    shl si, 1
    mov al, [v2_segment_access+bx]
    and al, 0feh
    cmp bx, 1
    je .canonical_code
    cmp bx, 2
    je .canonical_stack
    and al, 09fh                 ; data DPL is immaterial after PE clears
    cmp al, 92h
    jne .outside
    jmp .next
.canonical_stack:
    cmp al, 92h
    jne .outside
    jmp .canonical_limit
.canonical_code:
    and al, 0fbh
    cmp al, 9ah
    jne .outside
.canonical_limit:
    test byte [v2_segment_attributes+bx], 0c0h
    jnz .outside
    cmp word [v2_segment_limits+si], 0ffffh
    jne .outside
    cmp word [v2_segment_limits+si+2], 0
    jne .outside
.next:
    inc bx
    cmp bx, 6
    jb .cache
    clc
    ret
.outside:
    mov al, 12
    jmp v2_pm_outside

%include "src/v2/descriptor_cache.inc"
%endif ; shared cold implementation

%ifndef V2_CHECKED_COPY
section .data
v2_pm_metadata db 'V2PM0001'
dw v2_pm_fault_vector,v2_pm_fault_error,v2_pm_reason
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_pm_fault_vector resw 1
v2_pm_fault_error resw 1
v2_pm_reason resw 1
v2_code32 resb 1
v2_pm_selector resw 1
v2_pm_destination resw 1
v2_pm_descriptor_address resd 1
v2_pm_descriptor resb 8
v2_pm_new_base resd 1
v2_pm_new_limit resd 1
v2_pm_new_access resb 1
v2_pm_new_attributes resb 1

v2_pm_accessed_pending resb 1
v2_pm_accessed_physical resd 1
v2_pm_outer_return resb 1
%endif ; shared native data
