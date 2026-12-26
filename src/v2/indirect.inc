; Scalar FE/FF groups. Complete source before implicit stack access; native
; arithmetic kernels do not mutate context. Memory far JMP reads a complete
; checked4/6byte pointer before CS/IP publication. Far CALL adds two checked
; old-SS slots only after the source/target is complete.
section .text
v2_indirect:
    call v2_stack_width
    cmp byte [v2_opcode], 0feh
    jne .fetch
    mov byte [v2_operand_width], 1
.fetch:
    V2_FETCH8 v2_step_return
    mov [v2_modrm], al
    mov ah, al
    and ah, 38h
    cmp ah, 8
    jbe .decode
    cmp byte [v2_opcode], 0feh
    je v2_mode_frontier
    cmp ah, 10h
    je .stack_domain
    cmp ah, 18h
    je .stack_far_memory
    cmp ah, 20h
    je .decode
    cmp ah, 28h
    je .far_memory
    cmp ah, 30h
    jne v2_mode_frontier
.stack_domain:
    V2_STACK_MODE v2_mode_frontier
    jmp .decode
.stack_far_memory:
    V2_STACK_MODE v2_mode_frontier
.far_memory:
    cmp al, 0c0h
    jae v2_mode_frontier           ; no register-source far pointer exists
.decode:
    mov [v2_indirect_kind], ah
    call v2_modrm_after_byte
    jc v2_step_return
    cmp byte [v2_indirect_kind], 18h
    je .far_pointer
    cmp byte [v2_indirect_kind], 28h
    je .far_pointer
    mov byte [v2_alu_memory_destination], 0
    cmp byte [v2_modrm_memory], 0
    je .register
    mov byte [v2_operand_write], 0
    cmp byte [v2_indirect_kind], 8
    ja .ready
    mov byte [v2_operand_write], 4 ; read old ROM value, ignore only its store
    mov byte [v2_alu_memory_destination], 1
.ready:
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    jmp .source
.register:
    mov bx, [v2_modrm_rm_pointer]
    mov [v2_alu_destination], bx
    call v2_read_register
.source:
    cmp byte [v2_indirect_kind], 8
    ja .control
    mov cl, [v2_operand_width]
    mov [v2_alu_width], cl
    mov byte [v2_alu_no_write], 0
    mov word [v2_immediate], 1
    mov word [v2_immediate+2], 0
    cmp byte [v2_indirect_kind], 0
    jne .decrement
    mov byte [v2_alu_operation], 0
    call v2_alu_add
    jmp v2_incdec.preserve_carry
.decrement:
    mov byte [v2_alu_operation], 28h
    call v2_alu_sub
    jmp v2_incdec.preserve_carry
.control:
    cmp byte [v2_indirect_kind], 30h
    je .push
    call V2_CHECK_CS
    jc v2_step_return
    cmp byte [v2_indirect_kind], 10h
    je v2_near_call
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    jmp v2_retire_target
.push:
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    mov byte [v2_stack_call], 0
    jmp v2_stack_push
.far_pointer:
    add byte [v2_operand_width], 2
    mov byte [v2_operand_write], 0
    call v2_operand_ready
    jc v2_step_return
    mov es, [v2_operand_first_frame]
    mov si, [v2_operand_first]
    and si, 0fffh
    call v2_pointer_word
    mov [v2_far_offset], ax
    mov word [v2_far_offset+2], 0
    cmp byte [v2_operand32], 0
    je .far_selector
    call v2_pointer_word
    mov [v2_far_offset+2], ax
.far_selector:
    call v2_pointer_word
    mov [v2_far_selector], ax
    jmp v2_far_jump_target

; Immediate real far JMP16:16/16:32. Entire immediate/target checks precede
; CS or EIP publication. New CS preserves selected real hidden-cache policy.
v2_far_jump:
    V2_FETCH8 v2_step_return
    mov [v2_far_offset], al
    V2_FETCH8 v2_step_return
    mov [v2_far_offset+1], al
    mov word [v2_far_offset+2], 0
    cmp byte [v2_operand32], 0
    je .selector
    V2_FETCH8 v2_step_return
    mov [v2_far_offset+2], al
    V2_FETCH8 v2_step_return
    mov [v2_far_offset+3], al
.selector:
    V2_FETCH8 v2_step_return
    mov [v2_far_selector], al
    V2_FETCH8 v2_step_return
    mov [v2_far_selector+1], al
v2_far_jump_target:
    test word [v2_eflags+2], 2
    jnz .real
    test word [v2_cr0], 1
    jz .real
    cmp byte [v2_opcode], 9ah
    je v2_protected_far_call
    cmp byte [v2_opcode], 0ffh
    jne .prepare
    cmp byte [v2_indirect_kind], 18h
    je v2_protected_far_call
.prepare:
    mov ax, [v2_far_selector]
    mov bx, 2
    call v2_protected_prepare
    jc v2_step_return
    call v2_protected_commit
    jmp v2_far_transfer_publish.protected_target
.real:
    mov ax, [v2_far_offset]
    mov dx, [v2_far_offset+2]
    call V2_CHECK_CS
    jc v2_step_return
    cmp byte [v2_opcode], 9ah
    je v2_far_call
    cmp byte [v2_opcode], 0ffh
    jne v2_far_transfer_publish
    cmp byte [v2_indirect_kind], 18h
    je v2_far_call
v2_far_transfer_publish:
    mov ax, [v2_far_selector]
    mov bx, 2
    call v2_publish_real_segment
.protected_target:
    mov ax, [v2_far_offset]
    mov dx, [v2_far_offset+2]
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    jmp v2_retire_target

; Source/target already validated; complete both wrapped old-SS slots before
; physical preparation. Reuse event address bookkeeping, not its three-slot
; source model/PIC/context commit. No provider or allocating call after stores.
v2_far_call:
    ; The selected BIOS15 payload returns a WORD frame. Reject the known
    ; DWORD call before either stack slot is touched, not at its later IRET.
    cmp byte [v2_operand32], 0
    je .frame_valid
    cmp word [v2_far_selector], 0f000h
    jne .frame_valid
    cmp word [v2_far_offset+2], 0
    jne .frame_valid
    cmp word [v2_far_offset], 0fe40h
    je v2_mode_frontier
.frame_valid:
    test word [v2_eflags+2], 2
    jz .vm_span_valid
    xor ax, ax
    mov al, 4
    cmp byte [v2_operand32], 0
    je .vm_span
    shl ax, 1
.vm_span:
    cmp word [v2_regs+16], 0
    je .vm_span_valid
    cmp [v2_regs+16], ax
    jb v2_mode_frontier           ; wrapped VM compound frame not admitted
.vm_span_valid:
    test byte [v2_segment_attributes+2], 40h
    jnz v2_mode_frontier
    call v2_stack_width
    call v2_decode_next_ip
    mov ax, [v2_decode_ip]
    mov dx, [v2_decode_ip+2]
    mov [v2_stack_target], ax
    mov [v2_stack_target+2], dx
    mov ax, [v2_regs+16]
    xor cx, cx
    mov cl, [v2_operand_width]
    sub ax, cx
    mov [v2_event_slots], ax       ; first push: oldCS, padded zero for32
    mov word [v2_far_slot_high], 0
    sub ax, cx
    mov [v2_event_slots+2], ax     ; top: full nextIP
    mov word [v2_far_slot_high+2], 0
    mov word [v2_event_index], 0
.logical:
    mov bx, [v2_event_index]
    mov ax, [v2_event_slots+bx]
    call v2_return_logical
    jc v2_step_return
    add word [v2_event_index], 2
    cmp word [v2_event_index], 4
    jb .logical
    mov byte [v2_event_pass], 2
.prepare:
    mov word [v2_event_index], 0
.slot:
    mov bx, [v2_event_index]
    mov ax, [v2_event_slots+bx]
    mov [v2_immediate], ax
    mov word [v2_immediate+2], 0
    mov byte [v2_data_segment], 2
    mov byte [v2_operand_write], 2
    call v2_operand_ready
    jc v2_step_return
    add word [v2_event_index], 2
    cmp word [v2_event_index], 4
    jb .slot
    dec byte [v2_event_pass]
    jnz .prepare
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
    inc byte [v2_event_pass]
    cmp byte [v2_event_pass], 2
    jb .bytes_pass
    mov ax, [v2_event_slots+2]
    mov [v2_regs+16], ax
    jmp v2_far_transfer_publish
.ownership:
    mov ax, 0fe02h
    jmp v2_event_native_error

%ifndef V2_CHECKED_COPY
section .bss
v2_indirect_kind resb 1
v2_far_offset resd 1
v2_far_selector resw 1
v2_far_slot_high resw 2
%endif ; shared native data
