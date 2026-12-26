; Real INT16 resident hit. VM/PE,private firmware service calls,missing proofs,
; crossings/wrapping and physical vector/frame aliases retain the complete
; checked route BEFORE guest effects. No hardware IRQ acceptance or BIOS
; callback. Actual guest handler executes at the original vector target.
section .text
v2_tight_int16:
%ifdef V2_TEMPLATE_TRANSLATION
    jmp v2_tight_to_checked       ; closed experiment retains historical ABI
%else
    test word [v2_cr0], 1
    V2_TIGHT_FALLBACK jnz,1       ; VM must use its actual IDT/TSS transition
    mov al, [v2_provider_active]
    or al, [v2_page_system]
    V2_TIGHT_FALLBACK jnz,1
    es lodsb
    cmp al, 0f1h
    jb .ordinary
    cmp al, 0f5h
    V2_TIGHT_FALLBACK jbe,2       ; ownership-sensitive private service ABI
.ordinary:
    xor ah, ah
    shl ax, 1
    shl ax, 1
    mov [v2_event_vector_index], ax
    mov di, [v2_regs+16]
    sub di, 6
    V2_TIGHT_FALLBACK jc,2
    mov [v2_event_slots+4], di
    V2_SCALAR_LAST bp,5 ; complete SS16 write proof
    sub di, [bp+SC_FIRST]
    mov cx, [bp+SC_STACK_END]
    sub cx, 4                    ; six bytes,not just a complete first word
    V2_TIGHT_FALLBACK jbe,2
    cmp di, cx
    V2_TIGHT_FALLBACK jae,2
    add di, [bp+SC_OFFSET]
    add ax, 3
    cmp ax, [v2_idtr]
    V2_TIGHT_FALLBACK ja,2
    sub ax, 3
    xor cx, cx
    add ax, [v2_idtr+2]
    adc cx, [v2_idtr+4]
    V2_TIGHT_FALLBACK jc,2
    cmp byte [v2_a20], 0
    jne .a20
    and cx, 0ffefh               ; exactly one bus-map operation
.a20:
    cmp cx, [v2_ram_limit_hi]
    V2_TIGHT_FALLBACK jae,2
    cmp cx, 0ah
    jb .ram
    cmp cx, 0ch
    V2_TIGHT_FALLBACK jb,2        ; no direct device read as a vector lookup
.ram:
    mov [v2_event_ivt], ax
    mov [v2_event_ivt+2], cx
    mov bx, ax
    and bx, 0fffh
    cmp bx, 0ffch
    V2_TIGHT_FALLBACK ja,2
    ; All four vector bytes must be in a single resident physical RAM frame.
    mov bl, ah
    mov bh, cl
    and bl, 0f0h
    shr bx, 1
    shr bx, 1
    shr bx, 1
    mov cx, [bp+SC_CODE_PAGE]
    shl cx, 1
    cmp bx, cx
    jne .unaliased
    mov cx, ax
    and cx, 0fffh
    cmp di, cx
    ja .after_vector_start
    mov ax, di
    add ax, 5
    cmp ax, cx
    V2_TIGHT_FALLBACK jae,2
    jmp .unaliased
.after_vector_start:
    add cx, 3
    cmp di, cx
    V2_TIGHT_FALLBACK jbe,2       ; checked push-forwarding,not fake atomicity
.unaliased:
    mov ax, [v2_physical_frames+bx]
    or ax, ax
    V2_TIGHT_FALLBACK jz,2
    mov es, ax
    mov bx, [v2_event_ivt]
    and bx, 0fffh
    mov ax, [es:bx]
    cmp word [v2_segment_limits+6], 0
    jne .target_valid
    cmp ax, [v2_segment_limits+4]
    ja v2_tight_int_late_miss
.target_valid:
    mov [v2_event_vector], ax
    mov ax, [es:bx+2]
    mov [v2_event_vector+2], ax
    ; Complete proofs and target pass. Only nonallocating actions remain.
    mov bx, es
    sub bx, [v2_first_frame]
    mov bl, bh
    xor bh, bh
    mov byte [v2_frame_reference+bx], V2_FRAME_TOUCHED
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    mov byte [v2_opcode], 0cdh
    mov byte [v2_event_external], 0
    push si
    sub si, 2
    mov [v2_instruction_start], si
    call v2_tight_publish_cursor ; first-prefix diagnostic identity
    pop si
    call v2_tight_leave_interval ; publish previous successes,not this INT
    mov ax, si
    add ax, [v2_tight_ip_bias]
    mov [v2_decode_ip], ax
    mov word [v2_decode_ip+2], 0
    mov es, [bp+SC_FRAME]
    mov ax, [v2_eflags]
    and ax, 7fd5h
    or ax, 2
    mov [es:di+4], ax            ; FLAGS,CS,returnIP in architectural push order
    mov ax, [v2_segments+2]
    mov [es:di+2], ax
    mov ax, [v2_decode_ip]
    mov [es:di], ax
v2_tight_int_frame_ready:
    mov ax, [bp+SC_PHYSICAL]
    mov dx, [bp+SC_PHYSICAL+2]
    add ax, di
    call v2_operand_written      ; one proved page,dirty/code effects after data
    mov ax, [v2_event_vector+2]
    mov bx, 2
    call v2_publish_real_segment
    mov ax, [v2_event_slots+4]
    mov [v2_regs+16], ax
    and word [v2_eflags], 0fcffh
    V2_WORK_SET
    mov ax, [v2_event_vector]
    xor dx, dx
v2_tight_retire_1003:
    jmp v2_complex_retire_publish ; required RF/clock/shadow boundary,one retire
v2_tight_int_late_miss:
    mov es, [v2_direct_frame]
    jmp v2_tight_to_checked_2
%endif

; Real/VM IRET16 only. Protected privilege/task returns and all misses keep
; the existing checked routine. The read memo proves all six old-SS bytes
; before any read; target/FLAGS validation precedes architectural publication.
v2_tight_iret16:
%ifdef V2_TEMPLATE_TRANSLATION
    jmp v2_tight_to_checked
%else
    test word [v2_eflags+2], 2
    jnz .vm
    test word [v2_cr0], 1
    V2_TIGHT_FALLBACK jnz,1
    jmp .domain
.vm:
    mov ax, [v2_eflags]
    and ax, 3000h
    cmp ax, 3000h
    V2_TIGHT_FALLBACK jne,1       ; actual GP0 must precede stack reads
.domain:
    mov al, [v2_provider_active]
    or al, [v2_page_system]
    V2_TIGHT_FALLBACK jnz,1
    mov di, [v2_regs+16]
    V2_SCALAR_LAST bp,4
    sub di, [bp+SC_FIRST]
    mov cx, [bp+SC_STACK_END]
    sub cx, 4
    V2_TIGHT_FALLBACK jbe,1
    cmp di, cx
    V2_TIGHT_FALLBACK jae,1
    add di, [bp+SC_OFFSET]
    mov es, [bp+SC_FRAME]
    mov ax, [es:di]
    mov [v2_far_offset], ax
    mov word [v2_far_offset+2], 0
    mov ax, [es:di+2]
    mov [v2_far_selector], ax
    mov ax, [es:di+4]
    and ax, 7fd5h
    or ax, 2
    test word [v2_eflags+2], 2
    jz .flags_valid
    test ax, 0100h
    jnz v2_tight_iret_late_miss  ; retained unscheduled VM TF frontier
    and ax, 0cfffh
    or ax, 3000h                ; VM IRET16 cannot replace its current IOPL
.flags_valid:
    mov [v2_return_flags], ax
    cmp word [v2_segment_limits+6], 0
    jne .target_valid
    mov ax, [v2_far_offset]
    cmp ax, [v2_segment_limits+4]
    ja v2_tight_iret_late_miss
.target_valid:
v2_tight_iret_frame_ready:
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    mov byte [v2_opcode], 0cfh    ; cold retirement preserves restored RF
    dec si
    mov [v2_instruction_start], si
    call v2_tight_publish_cursor
    inc si
    call v2_tight_leave_interval
    mov ax, [v2_far_selector]
    mov bx, 2
    call v2_publish_real_segment ; real/VM reload cannot allocate or fault
    mov ax, [v2_far_offset]
    mov [v2_decode_ip], ax
    mov word [v2_decode_ip+2], 0
    mov ax, [v2_return_flags]
    mov [v2_eflags], ax          ; word return preserves high RF/VM state
    V2_WORK_SET
    add word [v2_regs+16], 6     ; low SP movement,upper ESP unchanged
    mov ax, [v2_far_offset]
    xor dx, dx
v2_tight_retire_1004:
    jmp v2_complex_retire_publish
v2_tight_iret_late_miss:
    mov es, [v2_direct_frame]
    jmp v2_tight_to_checked
%endif
