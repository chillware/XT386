; First v2 execution slice. Native8086; no v1 fast-path gates or guest callbacks.
; Deliberately incomplete: unsupported instructions/modes/events stop BEFORE
; architectural publication. This is not the complete PhaseA interpreter.
;
; ABI: DS=SS native data, BP near decode cursor, ES:SI current far bytes.
; AX/BX/CX/DX/SI/DI/ES/FLAGS volatile; BP is owned until instruction ends.
; A provider call can evict any frame. The ordinary decoder restores/re-resolves
; its code pointer before any later immediate fetch; the careful boundary body
; uses near bytes. No resident pointer survives a provider without validation.
%ifnmacro V2_REQUIRE_BIOS_TIMER_PIC 1
%macro V2_REQUIRE_BIOS_TIMER_PIC 1
    cmp byte [v2_pic_state], 8   ; master IRQ0 maps to the BIOS timer vector
    jne %1
    cmp byte [v2_pic_state+4], 0 ; initialization must be complete
    jne %1
    cmp byte [v2_pic_state+2], 1 ; normal EOI in 8086 mode
    jne %1
    cmp byte [v2_pic_state+5], 7 ; default priority
    jne %1
    cmp byte [v2_pic_state+6], 0 ; no special mask mode
    jne %1
%endmacro
%endif
%ifndef V2_CHECKED_COPY
V2_RUN equ 0
%endif
%ifndef V2_CHECKED_COPY
V2_HALT equ 1
%endif
%ifndef V2_CHECKED_COPY
V2_FRONTIER equ 2
%endif
%ifndef V2_CHECKED_COPY
V2_NATIVE_ERROR equ 3
%endif
%ifndef V2_CHECKED_COPY
V2_EVENT_FRONTIER equ 4
V2_GUEST_RESET equ 21
%endif

; AL result, CF0 success. Failure labels belong to the actual caller frame.
; The ordinary instruction-start interval proves its fetches; the careful body
; checks page/CS/15-byte boundaries when each actual byte is requested.
%unmacro V2_RETIRE_END 0
%macro V2_RETIRE_END 0
%ifdef V2_COMPLEX_COPY
%ifndef V2_SINGLE_STEP
    jmp v2_tight_after_complex
%else
    call v2_clock_account
    ret
%endif
%else
    call v2_clock_account
    ret
%endif
%endmacro

%unmacro V2_FETCH8 1
%macro V2_FETCH8 1
%ifdef V2_CAREFUL_FETCH
    cmp bp, [v2_window_end]
    jb %%ready
    call v2_window_refill
    jc %1
%%ready:
    mov al, [bp]
    inc bp
%else
    ; Direct resident byte, no per-byte range or provenance operation.
    ; BP remains the functional cursor across existing volatile-SI helpers.
    mov si, bp
    es lodsb
    mov bp, si
%endif
    clc
%endmacro

%unmacro V2_RESUME_FETCH 1
%macro V2_RESUME_FETCH 1
%ifndef V2_CAREFUL_FETCH
    call v2_direct_resume
    jc %1
%endif
%endmacro

%unmacro V2_PREFIX_BOUND 0
%macro V2_PREFIX_BOUND 0
%ifndef V2_CAREFUL_FETCH
    mov ax, bp
    sub ax, [v2_instruction_start]
    cmp ax, 4
    ja v2_use_checked            ; before operands/effects, restart prefix only
%endif
%endmacro

section .text
v2_core_discard:
    call v2_tight_reset
    mov word [v2_stop], V2_RUN
    mov word [v2_native_error], 0
    mov word [v2_clock_countdown], 256
    mov byte [v2_sample_countdown], 0 ; byte zero encodes256, not due yet
    mov ax, [v2_retired]
    mov [v2_clock_accounted], ax
    mov byte [v2_clock_pending], 0
    mov byte [v2_irq_inservice], 0
    mov byte [v2_interrupt_shadow], 0
    mov byte [v2_trace_sample], 0
    mov byte [v2_decoded_length], 0
    mov byte [v2_stop_bytes_read], 0
    mov byte [v2_stop_byte_policy], 0
    mov byte [v2_diag_write_valid], 0
    mov byte [v2_event_external], 0
    mov byte [v2_ve_kind], 0       ; no origin survives a cold CPU reset
    mov byte [v2_event_pass], 0
    mov byte [v2_disk_active], 0
    mov byte [v2_b87_active], 0
    mov word [v2_b87_done], 0
    mov byte [v2_segment_limit_fault], 0
    V2_COLD_WORK_SET             ; cold reset;CODE_INVALID follows below
    mov word [v2_irq_acceptances], 0
    mov word [v2_irq_acceptances+2], 0
    mov word [v2_irq_entry_failure], 0
    call v2_io_reset
    call v2_clock_reset
    call v2_pm_reset
    call v2_page_reset
    call v2_system_reset
    mov word [v2_ve_count], 0
    mov word [v2_ve_count+2], 0
    mov bp, v2_fetch_window
    mov [v2_instruction_start], bp
    mov [v2_buffer_end], bp
    mov word [v2_buffer_safe_end], v2_fetch_window-1
%ifndef V2_CHECKED_COPY
    V2_CODE_INVALID
    mov word [v2_direct_frame], 0
%endif
    call v2_gp_reset
%ifdef V2_HOST_HEARTBEAT
    call v2_heartbeat_restore
    call v2_heartbeat_reset
%endif
    ret

; One complete guest instruction, or a precise nonretiring frontier. Caller
; enters only at a normal boundary. Nothing here consumes an IRQ or shadow.
v2_step:
    cmp word [v2_stop], V2_RUN
    jne v2_existing_stop
    cmp byte [v2_work_pending], 0
    je .start
    call v2_clock_account          ; timer arithmetic only at a cold boundary
    test word [v2_eflags+2], 0fffch ; RF/VM admitted, reserved-high closed
    jnz v2_mode_before_fetch
    ; Sample before execution. POPF/IRET enabling TF trap only after the
    ; following instruction. A taken interrupt cancels the old sample.
    mov al, [v2_eflags+1]
    mov [v2_trace_sample], al
    cmp word [v2_clock_countdown], 0
    jne .clock_ready
    call v2_clock_sample
    cmp word [v2_stop], V2_RUN
    jne v2_boundary_before_fetch
.clock_ready:
    cmp byte [v2_serial_due], 0
    je .serial_ready
    call v2_serial_poll
    cmp word [v2_stop], V2_RUN
    jne v2_boundary_before_fetch
.serial_ready:
    test word [v2_eflags], 0200h
    jz .start
    cmp byte [v2_interrupt_shadow], 0
    jne .start
    call v2_pic_select
    jc .start
.irq_selected:
    mov [v2_event_vector_index], ax
    cmp byte [v2_pic_selected_irq], 1
    jbe .pending_mode
    cmp byte [v2_pic_selected_irq], 4
    jne .protected_event          ; other new device sources remain closed
    cmp byte [v2_uart_binding], 0
    je .protected_event
.pending_mode:
    test word [v2_cr0], 1
    jz .real_pending
    test word [v2_eflags+2], 2
    jz .protected_pending
    call v2_vm_irq_selected
    ret
.protected_pending:
    call v2_pm_irq_selected
    ret
.real_pending:
    test word [v2_eflags+2], 1
    jnz .protected_event          ; only checked V86 external RF1 is admitted
    call v2_irq_selected
    ret
.protected_event:
    mov word [v2_stop], V2_EVENT_FRONTIER
    jmp v2_boundary_before_fetch
.start:
.execution_domain:
    mov al, [v2_code32]
    mov [v2_operand32], al
    mov [v2_address32], al
    mov byte [v2_data_segment], 3
    mov byte [v2_segment_override], 0
%ifdef V2_CAREFUL_FETCH
    cmp bp, [v2_buffer_safe_end]
    jbe .window_ready
    mov bp, v2_fetch_window
    mov [v2_buffer_end], bp
    mov [v2_window_end], bp        ; first requested byte performs checked refill
    mov [v2_instruction_start], bp
    jmp v2_decode_opcode
.window_ready:
    mov [v2_instruction_start], bp
    mov ax, bp
    add ax, 15
    mov [v2_window_end], ax       ; independent architectural15-byte limit
%else
    mov [v2_instruction_start], bp
    cmp bp, [v2_direct_safe_end]
    jae .resolve
.direct:
    mov es, [v2_direct_frame]
    jmp v2_decode_opcode
.resolve:
    call v2_window_refill
    jc v2_step_return
    mov [v2_instruction_start], bp
    cmp cx, 15
    jb v2_use_checked
    jmp .direct
%endif
v2_decode_opcode:
    V2_FETCH8 v2_step_return
    mov [v2_opcode], al
    xor bx, bx
    mov bl, al
    shl bx, 1
    jmp word [v2_dispatch+bx]

%ifdef V2_CHECKED_COPY
; Signed lower and upper bounds. Check the entire pair before reading
; either endpoint. Keep both reads ordered even on a lower-bound miss.
v2_bound:
    mov byte [v2_operand_width], 4
    call v2_modrm_decode
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je v2_invalid_opcode
    cmp byte [v2_operand32], 0
    je .pair
    mov byte [v2_operand_width], 8
.pair:
    mov byte [v2_operand_write], 0
    call v2_operand_ready
    jc v2_step_return
    mov es, [v2_operand_first_frame]
    mov si, [v2_operand_first]
    and si, 0fffh
    mov bx, [v2_modrm_reg_pointer]
    call v2_pointer_word
    mov cx, ax
    call v2_pointer_word
    cmp byte [v2_operand32], 0
    jne .wide
    cmp [v2_regs+bx], cx
    jl .outside
    cmp [v2_regs+bx], ax
    jg .outside
    jmp v2_retire
.wide:
    mov dx, ax
    call v2_pointer_word
    mov di, ax
    call v2_pointer_word
    sub di, [v2_regs+bx]
    sbb ax, [v2_regs+bx+2]
    jl .outside
    mov ax, [v2_regs+bx+2]
    cmp [v2_regs+bx], cx
    sbb ax, dx
    jge v2_retire
.outside:
    mov byte [v2_segment_limit_fault], 5
    jmp v2_step_return

; No bus peer runs inside an instruction. Validate the opcode and memory
; destination in the careful window, then reuse the ordinary RMW handler.
v2_lock_prefix:
    mov [v2_decode_ip], bp       ; cursor after LOCK, before other prefixes
.scan:
    V2_FETCH8 v2_step_return
    cmp al, 64h
    jb .legacy
    cmp al, 67h
    jbe .scan
.legacy:
    cmp al, 0fh
    je .extended
    mov ah, al
    and ah, 0e7h
    cmp ah, 26h
    je .scan
    cmp al, 38h
    jae .other
    test al, 6                  ; ADD..XOR r/m,reg
    jz .memory
    jmp v2_invalid_opcode
.other:
    and al, 0feh
    cmp al, 86h
    je .memory
    mov cl, 38h                 ; immediate ALU except CMP
    cmp al, 80h
    je .group
    cmp al, 82h
    je .group
    mov cl, 10h                 ; NOT, NEG
    cmp al, 0f6h
    je .unary
    xor cl, cl                  ; INC, DEC
    cmp al, 0feh
    jne v2_invalid_opcode
.unary:
    V2_FETCH8 v2_step_return
    mov ah, al
    and ah, 30h
    cmp ah, cl
    jne v2_invalid_opcode
    jmp .check
.extended:
    V2_FETCH8 v2_step_return
    cmp al, 0abh                ; BTS, BTR, BTC
    je .memory
    cmp al, 0b3h
    je .memory
    cmp al, 0bbh
    je .memory
    cmp al, 0bah
    jne v2_invalid_opcode
    mov cl, 20h                 ; immediate bit forms /5../7
.group:
    V2_FETCH8 v2_step_return
    mov ah, al
    and ah, 38h
    cmp ah, cl
    je v2_invalid_opcode
    cmp cl, 20h
    jne .check
    cmp ah, cl
    jb v2_invalid_opcode
    jmp .check
.memory:
    V2_FETCH8 v2_step_return
.check:
    cmp al, 0c0h
    jae v2_invalid_opcode
    mov bp, [v2_decode_ip]
    jmp v2_decode_opcode
%endif

v2_prefix_operand:
    V2_PREFIX_BOUND
    mov al, [v2_code32]
    xor al, 1
    mov [v2_operand32], al
    jmp v2_decode_opcode
v2_prefix_address:
    V2_PREFIX_BOUND
    mov al, [v2_code32]
    xor al, 1
    mov [v2_address32], al
    jmp v2_decode_opcode
%assign SEG 0
%rep 6
v2_prefix_segment%+SEG:
    mov byte [v2_data_segment], SEG
    jmp v2_prefix_segment
%assign SEG SEG+1
%endrep
v2_prefix_segment:
    V2_PREFIX_BOUND
    mov byte [v2_segment_override], 1
    jmp v2_decode_opcode

section .data
v2_dispatch:
%assign OP 0
%rep 256
%if OP = 66h
    dw v2_prefix_operand
%elif OP = 67h
    dw v2_prefix_address
%elif OP = 26h
    dw v2_prefix_segment0
%elif OP = 2eh
    dw v2_prefix_segment1
%elif OP = 36h
    dw v2_prefix_segment2
%elif OP = 3eh
    dw v2_prefix_segment3
%elif OP = 64h
    dw v2_prefix_segment4
%elif OP = 65h
    dw v2_prefix_segment5
%elif OP <= 03dh && (OP & 7) <= 3
    dw v2_binary_modrm
%elif (OP <= 03dh && ((OP & 7) = 4 || (OP & 7) = 5)) || OP = 0a8h || OP = 0a9h
    dw v2_alu_immediate
%elif OP = 06h || OP = 0eh || OP = 16h || OP = 1eh || OP = 07h || OP = 17h || OP = 1fh
    dw v2_stack_segment_legacy
%elif OP = 027h || OP = 02fh || OP = 037h || OP = 03fh || OP = 0d4h || OP = 0d5h
%ifdef V2_COMPLEX_COPY
    dw v2_use_checked            ; infrequent byte decimal profile,one body
%else
    dw v2_decimal_adjust
%endif
%elif OP = 0fh
    dw v2_escape
%elif OP >= 40h && OP <= 4fh
    dw v2_incdec
%elif OP >= 50h && OP <= 5fh
    dw v2_stack_register
%elif OP = 60h || OP = 61h
    dw v2_stack_group
%elif OP = 68h || OP = 6ah
    dw v2_stack_immediate
%elif OP = 69h || OP = 6bh
    dw v2_imul_explicit
%elif OP >= 6ch && OP <= 6fh
    dw v2_string_io
%elif OP >= 70h && OP <= 7fh
    dw v2_conditional_short
%elif OP = 80h || OP = 81h || OP = 83h || OP = 0c6h || OP = 0c7h
    dw v2_group_immediate
%elif OP = 84h || OP = 85h || (OP >= 88h && OP <= 8bh)
    dw v2_binary_modrm
%elif OP = 86h || OP = 87h
    dw v2_exchange
%elif OP = 8ch || OP = 8eh
    dw v2_move_real_segment
%elif OP = 8dh
    dw v2_lea
%elif OP = 8fh
    dw v2_stack_pop_rm
%elif OP = 90h
    dw v2_retire
%elif OP = 98h || OP = 99h
    dw v2_accumulator_extend
%elif OP = 9ah
    dw v2_far_jump              ; complete pointer decode, then far CALL frame
%elif OP >= 91h && OP <= 97h
    dw v2_exchange_accumulator
%elif OP = 9ch || OP = 9dh
    dw v2_flags_stack
%elif OP = 09bh || (OP >= 0d8h && OP <= 0dfh)
%ifdef V2_CAREFUL_FETCH
    dw v2_no_fpu
%else
    dw v2_use_checked            ; cold probe keeps complete byte-fetch checks
%endif
%elif OP = 9eh || OP = 9fh
    dw v2_status_transfer
%elif OP >= 0a0h && OP <= 0a3h
    dw v2_moffs
%elif OP = 0a4h || OP = 0a5h || OP = 0a6h || OP = 0a7h || (OP >= 0aah && OP <= 0afh)
    dw v2_string
%elif OP >= 0b0h && OP <= 0bfh
    dw v2_mov_immediate
%elif OP = 62h
%ifdef V2_COMPLEX_COPY
    dw v2_use_checked
%else
    dw v2_bound
%endif
%elif OP = 63h
    dw v2_arpl_mode
%elif OP = 0c2h || OP = 0c3h
    dw v2_near_return
%elif OP = 0cah || OP = 0cbh
    dw v2_far_return
%elif OP = 0c8h || OP = 0c9h
    dw v2_enter_leave
%elif OP = 0c4h || OP = 0c5h
    dw v2_pointer_legacy
%elif OP = 0c0h || OP = 0c1h || (OP >= 0d0h && OP <= 0d3h)
    dw v2_shift
%elif OP = 0cfh
    dw v2_iret
%elif OP >= 0cch && OP <= 0ceh
    dw v2_real_interrupt
%elif OP = 0d7h
    dw v2_xlat
%elif OP >= 0e0h && OP <= 0e3h
    dw v2_loop
%elif OP = 0e8h || OP = 0e9h
    dw v2_jump_near
%elif OP = 0eah
    dw v2_far_jump
%elif OP = 0ebh
    dw v2_jump_short
%elif OP = 0e4h || OP = 0ech
%ifdef V2_COMPLEX_COPY
    dw v2_use_checked            ; cold I/O uses one careful-fetch body
%else
    dw v2_port_in
%endif
%elif OP = 0e6h || OP = 0eeh
%ifdef V2_COMPLEX_COPY
    dw v2_use_checked
%else
    dw v2_port_eoi
%endif
%elif OP = 0e5h || OP = 0e7h || OP = 0edh || OP = 0efh
%ifdef V2_COMPLEX_COPY
    dw v2_use_checked
%else
    dw v2_port_wide
%endif
%elif OP = 0f0h
%ifdef V2_COMPLEX_COPY
    dw v2_use_checked
%else
    dw v2_lock_prefix
%endif
%elif OP = 0f2h || OP = 0f3h
    dw v2_repeat_prefix
%elif OP = 0f4h
    dw v2_halt
%elif OP = 0f5h
    dw v2_cmc
%elif OP = 0f6h || OP = 0f7h
    dw v2_group3
%elif OP = 0f8h
    dw v2_clc
%elif OP = 0f9h
    dw v2_stc
%elif OP = 0fah
    dw v2_cli
%elif OP = 0fbh
    dw v2_sti
%elif OP = 0fch
    dw v2_cld
%elif OP = 0fdh
    dw v2_std
%elif OP = 0feh || OP = 0ffh
    dw v2_indirect
%else
    dw v2_mode_frontier
%endif
%assign OP OP+1
%endrep
section .text

v2_cli:
%ifdef MZ_LAYOUT_ENABLED
    cmp word [v2_segments+2], 0f000h
    jne .ordinary
    cmp word [v2_eip], 0e05bh
    jne .ordinary
%ifdef V2_COMPLEX_COPY
    jmp v2_use_checked
%else
    ; The owned ROM reset vector jumps here. Check the real-mode entry
    ; before consulting the IBM boot word.
    cmp word [v2_eip+2], 0
    jne .ordinary
    cmp word [v2_segment_bases+4], 0
    jne .ordinary
    cmp word [v2_segment_bases+6], 0fh
    jne .ordinary
    test word [v2_cr0], 1
    jnz .ordinary
    test word [v2_cr0+2], 8000h
    jnz .ordinary
    cmp word [v2_eflags+2], 0
    jne .ordinary
    test word [v2_eflags], 100h
    jnz .ordinary
    mov bx, bp
    sub bx, [v2_instruction_start]
    cmp bx, 1
    jne .ordinary
    mov ax, 472h
    xor dx, dx
    call v2_resolve_ram
    jc .warm_error
    cmp word [es:si], 1234h
    je .firmware_reset
    cmp word [es:si], 0
    je .cold_boot_word
    jmp .ordinary
.firmware_reset:
    mov word [v2_stop], V2_GUEST_RESET
    jmp v2_step_return
.warm_error:
    cmp word [v2_stop], V2_RUN
    jne v2_step_return
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    jmp v2_step_return
%endif
.ordinary:
%endif
    call v2_cli_iopl
    jc v2_step_return
    V2_COLD_WORK_SET             ; checked handler;retirement gates fast reentry
    and word [v2_eflags], 0fdffh
    jmp v2_retire
%ifdef MZ_LAYOUT_ENABLED
%ifndef V2_COMPLEX_COPY
.cold_boot_word:
    ; A zero boot word selects cold POST. The virtual firmware owns its
    ; post-BIOS state, so hand off only at the matching ROM entry and vector.
    mov ax, 0e05ch
    mov dx, 0fh
    call v2_resolve_ram
    jc .warm_error
    cmp word [es:si], 0b8fch      ; CLD / MOV AX,731Dh after the decoded CLI
    jne .ordinary
    cmp word [es:si+2], 731dh
    jne .ordinary
    mov ax, 0fff0h
    mov dx, 0fh
    call v2_resolve_ram
    jc .warm_error
    cmp word [es:si], 5beah      ; JMP FAR F000:E05B at physical FFFF0h
    jne .ordinary
    cmp word [es:si+2], 00e0h
    jne .ordinary
    cmp byte [es:si+4], 0f0h
    jne .ordinary
    jmp .firmware_reset
%endif
%endif
v2_sti:
    call v2_cli_iopl
    jc v2_step_return
    V2_COLD_WORK_SET             ; checked handler;shadow work stays mandatory
    ; A second STI consumes the first shadow, without extending it.
    cmp byte [v2_interrupt_shadow], 2
    je .enabled
    mov byte [v2_interrupt_shadow], 4
.enabled:
    or word [v2_eflags], 0200h
    jmp v2_retire
v2_cld:
    and word [v2_eflags], 0fbffh
    jmp v2_retire
v2_std:
    or word [v2_eflags], 0400h
    jmp v2_retire
v2_clc:
    and word [v2_eflags], 0fffeh
    jmp v2_retire
v2_stc:
    or word [v2_eflags], 1
    jmp v2_retire
v2_cmc:
    xor word [v2_eflags], 1
    jmp v2_retire

; Original17-88/146: only five status bits. LAHF's indeterminate positions
; retain selected v1 D5|2 image; SAHF preserves every other stored flag bit.
v2_status_transfer:
    cmp byte [v2_opcode], 9eh
    je .store
    mov al, [v2_eflags]
    and al, 0d5h
    or al, 2
    mov [v2_regs+1], al
    jmp v2_retire
.store:
    mov al, [v2_regs+1]
    and al, 0d5h
    and byte [v2_eflags], 2ah
    or [v2_eflags], al
    jmp v2_retire

v2_mov_immediate:
    mov [v2_opcode], al
    V2_FETCH8 v2_step_return
    mov [v2_immediate], al
    cmp byte [v2_opcode], 0b8h
    jb .byte
    V2_FETCH8 v2_step_return
    mov [v2_immediate+1], al
    cmp byte [v2_operand32], 0
    je .word
    V2_FETCH8 v2_step_return
    mov [v2_immediate+2], al
    V2_FETCH8 v2_step_return
    mov [v2_immediate+3], al
.word:
    xor bx, bx
    mov bl, [v2_opcode]
    and bl, 7
    shl bx, 1
    shl bx, 1
    mov ax, [v2_immediate]
    mov [v2_regs+bx], ax
    cmp byte [v2_operand32], 0
    je v2_retire
    mov ax, [v2_immediate+2]
    mov [v2_regs+bx+2], ax
    jmp v2_retire
.byte:
    xor bx, bx
    mov bl, [v2_opcode]
    and bl, 3
    shl bx, 1
    shl bx, 1
    test byte [v2_opcode], 4
    jz .low
    inc bx
.low:
    mov al, [v2_immediate]
    mov [v2_regs+bx], al
    jmp v2_retire

v2_jump_short:
    V2_FETCH8 v2_step_return
    cbw
    mov si, ax
    cwd
    mov [v2_displacement+2], dx
    call v2_decode_next_ip
    add ax, si
    adc dx, [v2_displacement+2]
    cmp byte [v2_operand32], 0
    jne v2_branch_target
    xor dx, dx
    jmp v2_branch_target
%undef V2_CHECK_CS
%ifdef V2_CHECKED_COPY
%define V2_CHECK_CS v2_checked_cs_limit
%else
%define V2_CHECK_CS v2_complex_cs_limit
%endif
; Preserve DX:AX on success. A failed fetch must unwind through the same
; architectural limit path as a rejected target before changing SP or ECX.
V2_CHECK_CS:
    cmp [v2_segment_limits+6], dx
    jb .fault
    ja .done
    cmp [v2_segment_limits+4], ax
    jae .done
.fault:
    mov byte [v2_segment_limit_fault], 13
.done:
    ret
v2_jump_near:
    V2_FETCH8 v2_step_return
    mov [v2_immediate], al
    V2_FETCH8 v2_step_return
    mov [v2_immediate+1], al
    mov word [v2_immediate+2], 0
    cmp byte [v2_operand32], 0
    je .next
    V2_FETCH8 v2_step_return
    mov [v2_immediate+2], al
    V2_FETCH8 v2_step_return
    mov [v2_immediate+3], al
.next:
    call v2_decode_next_ip
    mov ax, [v2_immediate]
    mov dx, [v2_immediate+2]
    add ax, [v2_decode_ip]
    adc dx, [v2_decode_ip+2]
    cmp byte [v2_operand32], 0
    jne v2_branch_target
    xor dx, dx
v2_branch_target:
    call V2_CHECK_CS
    jc v2_step_return
    cmp byte [v2_opcode], 0e8h
    je v2_near_call
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    jmp v2_retire_target

; Nonsequential handlers already computed and checked their target. Keep
; this load/jump off the ordinary sequential retirement fall-through.
v2_retire_ready:
%ifndef V2_CAREFUL_FETCH
    mov bx, bp
    sub bx, [v2_instruction_start]
    cmp bx, 15
    ja v2_mode_frontier
%endif
    mov ax, [v2_decode_ip]
    mov dx, [v2_decode_ip+2]
%ifndef V2_CAREFUL_FETCH
    call v2_direct_branch
%endif
    jmp v2_retire_publish
v2_halt:
    call v2_vm_privileged
    jc v2_step_return
    call v2_capture_length         ; functional length, no consumed-byte journal
    call v2_diagnostic_capture     ; re-read current frames only at actual stop
    mov word [v2_stop], V2_HALT
v2_retire:
    mov bx, bp
    sub bx, [v2_instruction_start]
%ifndef V2_CHECKED_COPY
    cmp bx, 15
    ja v2_mode_frontier
%endif
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    add ax, bx
    adc dx, 0
v2_retire_publish:
    mov [v2_eip], ax
    mov [v2_eip+2], dx
    dec byte [v2_sample_countdown]
    jz .sample_due
.count:
    inc word [v2_retired]
    jz .carry
.no_carry:
    cmp byte [v2_work_pending], 0
    jne v2_retire_cold
    V2_RETIRE_END
.sample_due:
    V2_COLD_WORK_SET             ; already in checked retirement,not a hot tail
    jmp .count
.carry:
    inc word [v2_retired+2]
    jnz .epoch_ready
    mov byte [v2_diag_write_valid], 0 ; no diagnostic epoch alias at32-bit wrap
.epoch_ready:
%ifdef V2_HOST_HEARTBEAT
    call v2_heartbeat_update
%endif
    jmp .no_carry
v2_retire_cold:
    cmp byte [v2_opcode], 0cfh
    je .RF_ready
    cmp byte [v2_opcode], 09dh
    je .RF_ready
    and word [v2_eflags+2], 0fffeh ; successful completion, never fault attempt
.RF_ready:
    cmp byte [v2_interrupt_shadow], 0
    je .clock
    cmp byte [v2_interrupt_shadow], 3
    jb .expire_shadow
    sub byte [v2_interrupt_shadow], 2 ; successful MOV/POPSS or STI publishes
    jmp .clock
.expire_shadow:
    mov byte [v2_interrupt_shadow], 0 ; only a successfully completed instruction
.clock:
    call v2_clock_completed        ; cold credit/folding path; never a guest IRQ
    test byte [v2_trace_sample], 1
    jz .resume
    mov byte [v2_trace_sample], 0
    cmp byte [v2_interrupt_shadow], 1
    je .resume                    ; SS load inhibits the debug trap
    or word [v2_debug_registers+6*4], 4000h
    mov word [v2_stop], V2_RUN    ; #DB also wakes HLT
    mov byte [v2_segment_limit_fault], 1
    jmp v2_step_return            ; EIP already published, no second retirement
.resume:
%ifdef V2_COMPLEX_COPY
%ifndef V2_SINGLE_STEP
    call v2_recheck_work
    jmp v2_tight_after_complex
%else
    jmp v2_recheck_work
%endif
%else
    jmp v2_recheck_work
%endif

; All delivery/FLAGS producers mark the byte. A quiescent real-mode interval
; can skip domain/credit/fold/shadow work until its actual next producer. Keep
; timer counters above exact; no queued edge is cleared to obtain quiescence.
v2_recheck_work:
    ; Cold classification only:every caller dispatches on this result before
    ; admitting another fast interval. A quiescent result does not invalidate
    ; a still-proved code pointer. Actual producers use V2_WORK_SET to expire it.
    mov byte [v2_work_pending], 1
    cmp word [v2_clock_countdown], 0
    je .done
    ; A due mouse interval also publishes a zero byte budget. Keep it on
    ; the checked path so entry cannot mistake that zero for 256 instructions.
    ; Active TX also owns the zero budget with DTR/RTS off or in loopback.
    cmp byte [v2_serial_due], 0
    je .cpu_work
    cmp byte [v2_serial_active], 0
    jne .done
    cmp byte [v2_mouse_powered], 0
    jne .done
.cpu_work:
    test word [v2_eflags+2], 1
    jnz .done
    test word [v2_eflags], 0100h
    jnz .done
    cmp byte [v2_interrupt_shadow], 0
    jne .done
    cmp byte [v2_clock_credit], 0
    je .credit_ready
    ; Only the owned BIOS tick store or a matching return context can
    ; consume this credit. A CS/SS publication re-enters cold retirement.
    ; The BIOS layout needs per-retirement checks for a near return or
    ; stack adjustment. A remapped PIC can dispatch the held context.
    mov ax, [v2_segments+2]
    cmp ax, 0f000h
    je .done
    V2_REQUIRE_BIOS_TIMER_PIC .credit_ready
    cmp ax, [v2_clock_return_cs]
    jne .adaptive_return
    mov ax, [v2_segments+4]
    cmp ax, [v2_clock_return_ss]
    je .done
.adaptive_return:
    cmp byte [v2_clock_adapt_active], 0
    je .credit_ready
    mov ax, [v2_segments+2]
    cmp ax, [v2_clock_adapt_context]
    jne .credit_ready
    mov ax, [v2_segments+4]
    cmp ax, [v2_clock_adapt_context+2]
    je .done
.credit_ready:
    test word [v2_eflags], 0200h
    jz .clock_debt
    call v2_pic_select
    jnc .done
.clock_debt:
    test word [v2_cr0], 1
    jnz .quiet
    cmp byte [v2_clock_blocked], 0
    jne .blocked_debt
    test word [v2_eflags], 0200h
    jz .quiet
    test word [v2_eflags], 4000h    ; NT forbids folding, not a real-mode IRQ
    jnz .quiet
    cmp word [v2_clock_due+2], 0
    jne .done
    xor ax, ax
    mov al, [v2_clock_pending]
    cmp [v2_clock_due], ax
    ja .done
.quiet:
    ; Normal protected CS16 can reuse the same checked hidden-cache/page
    ; proofs as VM/real code. Privileged forms,segment reloads and misses
    ; keep their checked paths. RF/TF,shadow and eligibleIRQ guards above
    ; remain mandatory;CS32/highEIP still use the separate checked lane.
.quiet_domain:
    mov byte [v2_work_pending], 0
.done:
    ret
.blocked_debt:
    mov ax, [v2_clock_due]
    or ax, [v2_clock_due+2]
    jz .quiet
    ; Only clock_maintain's owned BIOS path can discard blocked debt.
    V2_REQUIRE_BIOS_TIMER_PIC .quiet
    ret
v2_retire_target:
%ifdef V2_TEMPLATE_TRANSLATION
    mov byte [v2_tx_resume_pending], 1 ; lookup only AFTER checked target retires
%endif
    mov word [v2_buffer_safe_end], v2_fetch_window-1
    jmp v2_retire_ready
v2_step_return:
    call v2_capture_length
    cmp byte [v2_segment_limit_fault], 0
    je .frontier
    ; Shared nonzero exception vector after unwind. EIP is the first prefix
    ; for faults and the published next instruction for a single step.
    xor ax, ax
    mov al, [v2_segment_limit_fault]
    mov byte [v2_segment_limit_fault], 0
    test word [v2_cr0], 1
    jz .real_fault
    xor dx, dx
    call v2_pm_fault
    jmp .frontier
.real_fault:
    shl ax, 1
    shl ax, 1
    mov [v2_event_vector_index], ax
    mov byte [v2_event_external], 2
    mov byte [v2_operand32], 0
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    call v2_event_entry
    jmp v2_capture_if_stopped
.frontier:
    call v2_gp_dispatch           ; actual operand/helper native unwind complete
v2_capture_if_stopped:
    cmp word [v2_stop], V2_RUN
    je .done
    call v2_diagnostic_capture
.done:
    ret
v2_existing_stop:
    ret
v2_mode_before_fetch:
    mov word [v2_stop], V2_FRONTIER
v2_boundary_before_fetch:
    mov byte [v2_decoded_length], 0
    mov byte [v2_stop_bytes_read], 0
    mov byte [v2_stop_byte_policy], 0
    stc
    ret
v2_mode_frontier:
    mov word [v2_stop], V2_FRONTIER
    jmp v2_step_return
v2_event_frontier:
    mov word [v2_stop], V2_EVENT_FRONTIER
    jmp v2_step_return

; Functional decode length for next-IP/frame handling; never copies bytes.
v2_capture_length:
    mov bx, bp
    sub bx, [v2_instruction_start]
    mov [v2_decoded_length], bl
    ret
v2_decode_next_ip:
    mov bx, bp
    sub bx, [v2_instruction_start]
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    add ax, bx
    adc dx, 0
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    ret

; Byte-current decode from a near window, at most15 needed bytes. A page/CS
; crossing refills only when an additional byte is actually requested. No
; speculative provider operation on a later page. Original ROM executes as
; ordinary read-only memory; reserved unimplemented owned firmware stays closed.
v2_fetch_byte:
    V2_FETCH8 .failed
    ret
.failed:
    stc
    ret

v2_window_refill:
%ifdef V2_CAREFUL_FETCH
    call v2_decode_next_ip
    cmp bx, 15
    jae .frontier
    call V2_CHECK_CS
    jc .failed
.limit_valid:
    cmp dx, [v2_segment_limits+6]
    jb .max_window
    mov cx, [v2_segment_limits+4]
    sub cx, ax
    cmp cx, 63
    jae .max_window
    inc cx
    jmp .span
.max_window:
    mov cx, 64
.span:
    mov bx, bp
    sub bx, v2_fetch_window
    neg bx
    add bx, 64
    cmp cx, bx
    jbe .remaining
    mov cx, bx
.remaining:
    add ax, [v2_segment_bases+4]
    adc dx, [v2_segment_bases+6]  ; linear addresses wrap modulo 2^32
    xor bx, bx                    ;instruction fetch is a linear read
    call v2_translate_linear
    jc .native_error
    cmp dx, 0ah
    jb .ram
    cmp dx, 0ch
    jb .frontier                 ; no speculative reads of video devices
    cmp dx, 0fh
    jne .ram
    ; Physical ROM identity/readonly semantics belong to the memory layer,
    ; not a per-original-routine execution whitelist. CS aliases are valid.
    ; Keep only explicit owned-firmware data/unimplemented service boundaries.
    cmp ax, 0fe24h
    jb .before_video_tag
    cmp ax, 0fe29h
    jb .frontier
    cmp ax, 0ffafh
    jb .before_keyboard
    cmp ax, 0ffb0h
    jb .frontier                 ; padding byte stays outside executable ABI
    cmp ax, 0ffb9h
    jb .before_keyboard_irq
    cmp ax, 0ffd0h
    jb .before_collision
    cmp ax, 0ffd1h
    jb .frontier                 ; reserved unsupported-vector sentinel
    jmp .ram
.before_video_tag:
    mov bx, 0fe24h
    jmp .owned_limit
.before_keyboard:
    mov bx, 0ffafh
    jmp .owned_limit
.before_keyboard_irq:
    mov bx, 0ffb9h
    jmp .owned_limit
.before_collision:
    mov bx, 0ffd0h
.owned_limit:
    sub bx, ax
    cmp cx, bx
    jbe .ram
    mov cx, bx
.ram:
    mov bx, ax
    and bx, 0fffh
    neg bx
    add bx, 4096
    cmp cx, bx
    jbe .page_span
    mov cx, bx
.page_span:
    mov [v2_refill_count], cx
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
    shr bx, 1
    shr bx, 1
    shr bx, 1
    shr bx, 1
    or byte [v2_has_code+bx], 1   ; retain an inactive translation-bank binding
    shl bx, 1
    mov di, bx                    ; full physical page after CS base/A20
    mov bx, 2                     ; CS memo, not the guest IP page number
    call v2_segment_resolve
    jc .native_error
    mov [v2_window_frame], es
    mov cx, [v2_refill_count]
    mov [v2_window_length], cx
    mov di, bp                    ; append; retain the bytes already consumed
    ; DS=SS native ABI supplies the restore segment without a preserving
    ; wrapper or stack pushes. No provider/guest callback while DS is far.
    mov ax, es
    mov ds, ax
    mov ax, ss
    mov es, ax
    rep movsb
    mov ds, ax
    mov [v2_buffer_end], di
    mov cx, di
    sub cx, 15
    mov [v2_buffer_safe_end], cx
    mov cx, [v2_instruction_start]
    add cx, 15
    cmp di, cx
    jbe .instruction_end
    mov di, cx
.instruction_end:
    mov [v2_window_end], di
    clc
    ret
.frontier:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret
.native_error:
    cmp word [v2_stop], V2_RUN
    jne .failed
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
.failed:
    stc
    ret
%else
    ; At most four prefixes and the longest implemented unprefixed form
    ; (C7 ModRM/SIB/disp32/imm32,11bytes) fit the validated15-byte interval.
    ; Short page/CS intervals and longer prefix trains use the careful body.
    call v2_decode_next_ip
; Shared cold resolver: AX/DX is an already published instruction start or
; the checked decoder's next requested byte. One implementation owns mapping,
; excluded ROM holes, span proof and code-pointer memo publication.
v2_direct_resolve_ip:
%ifdef V2_TEMPLATE_TRANSLATION
    mov byte [v2_tx_ok], 0
%endif
    call V2_CHECK_CS
    jc .failed
    cmp dx, [v2_segment_limits+6]
    jb .maximum
    mov cx, [v2_segment_limits+4]
    sub cx, ax
    cmp cx, 4095
    jae .maximum
    inc cx
    jmp .linear
.maximum:
    mov cx, 4096
.linear:
    ; A CS16 fast interval must leave before EIP acquires a high word,even
    ; when a protected descriptor has a larger limit. No per-byte wrap gate.
    cmp byte [v2_code32], 0
    jne .IP_window
    cmp word [v2_eip+2], 0
    jne .IP_window
    mov bx, ax
    neg bx
    jz .IP_window               ; EIP0 leaves65536bytes,larger than this page
    cmp cx, bx
    jbe .IP_window
    mov cx, bx
.IP_window:
    add ax, [v2_segment_bases+4]
    adc dx, [v2_segment_bases+6]  ; linear addresses wrap modulo 2^32
    mov [v2_refill_linear], ax
    mov [v2_refill_linear+2], dx
%ifndef V2_TEMPLATE_TRANSLATION
%ifndef V2_DECODED_CACHE
    ; Use the existing resident TLB as the recent code-page map. A hit
    ; requires the full linear tag, live rights and physical frame, and
    ; the same physical code validity bit that guest writes clear.
    test word [v2_cr0+2], 8000h
    jnz .paged_address
    ; PG=0 goes straight to the same physical mapper as the paging
    ; helper's bypass, without its cross-segment call and second test.
    call v2_map_physical
    jmp .address_ready
.paged_address:
    cmp byte [v2_provider_active], 0
    jne .checked_address
    mov bl, ah
    mov bh, dl
    and bx, 7ff0h
    shr bx, 1
    shr bx, 1
    shr bx, 1
    cmp [v2_tlb_tags+bx], dx
    jne .checked_address
    mov di, [v2_tlb_page_rights+bx]
    test di, 4000h
    jz .checked_address
    cmp byte [v2_cpl], 0
    je .recent_rights
    cmp byte [v2_cpl], 3
    jne .checked_address
    test di, 0800h
    jz .checked_address
.recent_rights:
    and di, 07ffh
    ; The ordinary resident RAM case has no ROM service holes and no
    ; video or host heartbeat side effects on a physical frame lookup.
    cmp di, 0a0h
    jb .recent_ram
    cmp di, 100h
    jb .checked_address
.recent_ram:
    test byte [v2_has_code+di], 1
    jz .checked_address
    mov si, [v2_tlb_frames+bx]
    or si, si
    jz .checked_address
    shl di, 1
    cmp si, [v2_physical_frames+di]
    jne .checked_address
    mov bx, si
    sub bx, [v2_first_frame]
    mov bl, bh
    xor bh, bh
    cmp bx, [v2_frame_count]
    jae .checked_address
    mov es, si
    mov [v2_segment_frames+2], si
    mov [v2_segment_page_keys+2], di
    mov byte [v2_frame_reference+bx], V2_FRAME_TOUCHED
    add bx, v2_frame_reference
    mov [v2_segment_references+2], bx
    shr di, 1
    mov [v2_direct_page], di
    mov [v2_page_linear], ax
    mov [v2_page_linear+2], dx
    mov byte [v2_page_intent], 0
    mov word [v2_page_reason], 0
    mov si, ax
    and si, 0fffh
    mov ax, 4096
    sub ax, si
    cmp cx, ax
    jbe .recent_span
    mov cx, ax
.recent_span:
    mov [v2_refill_count], cx
    jmp .resolved
.checked_address:
%endif
%endif
    xor bx, bx
    call v2_translate_linear
.address_ready:
    jc .native_error
    cmp dx, 0ah
    jb .ram
    cmp dx, 0ch
    jb .frontier
    cmp dx, 0fh
    jne .ram
    cmp ax, 0fe24h
    jb .video_limit
    cmp ax, 0fe29h
    jb .frontier
    cmp ax, 0ffafh
    jb .keyboard_limit
    cmp ax, 0ffb0h
    jb .frontier
    cmp ax, 0ffb9h
    jb .keyboard_irq_limit
    cmp ax, 0ffd0h
    jb .collision_limit
    cmp ax, 0ffd1h
    jb .frontier
    jmp .ram
.video_limit:
    mov bx, 0fe24h
    jmp .owned_limit
.keyboard_limit:
    mov bx, 0ffafh
    jmp .owned_limit
.keyboard_irq_limit:
    mov bx, 0ffb9h
    jmp .owned_limit
.collision_limit:
    mov bx, 0ffd0h
.owned_limit:
    sub bx, ax
    cmp cx, bx
    jbe .ram
    mov cx, bx
.ram:
    mov bx, ax
    and bx, 0fffh
    neg bx
    add bx, 4096
    cmp cx, bx
    jbe .span
    mov cx, bx
.span:
    mov [v2_refill_count], cx
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
%rep 4
    shr bx, 1
%endrep
    mov [v2_direct_page], bx
    shl bx, 1
    mov di, bx
    mov bx, 2
    call v2_segment_resolve
    jc .native_error
.resolved:
    mov [v2_direct_frame], es
    mov bx, [v2_direct_page]
    or byte [v2_has_code+bx], 1  ; validity after complete fill,bank nibble retained
    mov ax, [v2_refill_linear]
    and ax, 0f000h
    mov [v2_direct_linear_page], ax
    mov ax, [v2_refill_linear+2]
    mov [v2_direct_linear_page+2], ax
    mov bp, si
    mov cx, [v2_refill_count]
    cmp cx, 15
    jb .short_direct_window
    mov ax, si
    add ax, cx
    sub ax, 14
    jmp .direct_safe_end
.short_direct_window:
    xor ax, ax
.direct_safe_end:
    mov [v2_direct_safe_end], ax
    call v2_tight_publish_code
    clc
    ret
.frontier:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret
.native_error:
    cmp word [v2_stop], V2_RUN
    jne .failed
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
.failed:
    stc
    ret

v2_use_checked:
    V2_CODE_INVALID
    mov bp, v2_fetch_window
    mov word [v2_buffer_safe_end], v2_fetch_window-1
    jmp v2_checked_step.start

; Only a decoder which prepares an operand BEFORE its final immediate calls
; this. Restore ES after volatile memory helpers; actual eviction/write falls
; back to the checked mapping operation in its original provider order.
v2_direct_resume:
    cmp word [v2_direct_safe_end], 0
    je .resolve
    mov es, [v2_direct_frame]
    clc
    ret
.resolve:
    jmp v2_window_refill

; AX/DX is the already checked next EIP, unchanged on return. Same logical
; page keeps its native cursor. No fetch/provider/permission effect happens
; here; the next instruction still checks its span and code-resident byte.
; The owned-ROM page keeps the complete admission classifier because that
; physical page contains explicit excluded holes, not one continuous span.
v2_direct_branch:
    cmp word [v2_direct_safe_end], 0
    je .invalid
    cmp word [v2_direct_page], 0ffh
    je .invalid
    mov bx, ax
    mov cx, dx
    add bx, [v2_segment_bases+4]
    adc cx, [v2_segment_bases+6]
    jc .invalid
    cmp cx, [v2_direct_linear_page+2]
    jne .invalid
    mov cx, bx
    and cx, 0f000h
    cmp cx, [v2_direct_linear_page]
    jne .invalid
    and bx, 0fffh
    mov bp, bx
    ; The validated code window already owns its reference address.
    ; Adapter code uses the device sentinel, not a RAM-frame slot.
    mov bx, [v2_tight_reference]
    mov byte [bx], V2_FRAME_TOUCHED
    ret
.invalid:
    V2_CODE_INVALID
    ret
%endif

%include "src/v2/alu.inc"
%include "src/v2/operand.inc"
%include "src/v2/modrm.inc"
%include "src/v2/stack.inc"
%include "src/v2/stack_group.inc"
%include "src/v2/enter_leave.inc"
%include "src/v2/branch.inc"
%include "src/v2/bits.inc"
%include "src/v2/bit_scan.inc"
%include "src/v2/descriptor_query.inc"
%include "src/v2/group.inc"
%include "src/v2/shift.inc"
%include "src/v2/multiply.inc"
%include "src/v2/divide.inc"
%include "src/v2/data.inc"
%include "src/v2/string.inc"
%include "src/v2/string_io.inc"
%include "src/v2/repeat.inc"
%include "src/v2/indirect.inc"
%include "src/v2/return.inc"
%include "src/v2/v86_entry.inc"
%include "src/v2/v86_execution.inc"
%include "src/v2/v86_interrupt.inc"
%include "src/v2/event.inc"
%ifdef V2_CHECKED_COPY
%include "src/v2/no_fpu.inc"     ; one cold body,careful fetch ABI throughout
%endif
%ifdef V2_COMPLEX_COPY
%define V2_SHARED_DATA_ONLY 1
%endif
%include "src/v2/dma.inc"
%include "src/v2/io.inc"
%undef V2_SHARED_DATA_ONLY
%ifndef V2_CHECKED_COPY
%include "src/v2/pic_program.inc"
%include "src/v2/pit_counter.inc"
%include "src/v2/pit_bus.inc"
%include "src/v2/pit_speaker.inc"
%define V2_UART_CLOCK_SOURCE 1
%include "src/v2/pit_source.inc"
%undef V2_UART_CLOCK_SOURCE
section .text
v2_pit_reset:
    call v2_pit_bus_reset
    call v2_pit2_reset
    jmp v2_pit_source_reset
section .data
db 'V2PT0001'
dw v2_pit_mode,v2_pit0_reload,v2_pit_phase,v2_pit_output,v2_pit_enabled,v2_pit_load_wait,v2_pit_reload_pending,v2_pit_next_reload,v2_pit_access,v2_pit0_phase,v2_pit_read_phase,v2_pit_latched,v2_pit_latch_phase,v2_pit_latch_value,v2_pit_active,v2_pit_source_valid,v2_pit_source_reason,v2_pit_source_ambiguities,v2_pit_edge_count,v2_pit_source_tick,v2_pit_source_phase

%include "src/v2/uart.inc"
%include "src/v2/mouse.inc"
%include "src/v2/mouse_host.inc"
%include "src/v2/serial_clock.inc"
%include "src/v2/rtc.inc"
%include "src/v2/io_effect.inc"
%include "src/v2/crtc.inc"       ; one stateful virtual device, no host ports
%include "src/v2/keyboard_event.inc"
%include "src/v2/disk_mapping.inc"
%include "src/v2/irq_vm.inc"
%include "src/v2/video_mapping.inc"
%endif
%ifdef V2_COMPLEX_COPY
%define V2_SHARED_DATA_ONLY 1
%endif
%include "src/v2/clock.inc"
%undef V2_SHARED_DATA_ONLY
%ifdef V2_COMPLEX_COPY
%define V2_SHARED_DATA_ONLY 1
%endif
%include "src/v2/bios_disk.inc"
%undef V2_SHARED_DATA_ONLY
%ifdef V2_COMPLEX_COPY
%define V2_SHARED_DATA_ONLY 1
%endif
%include "src/v2/bios_video.inc"
%undef V2_SHARED_DATA_ONLY
%include "src/v2/decimal_adjust.inc"
%include "src/v2/bios_keyboard.inc"
%include "src/v2/bios_memory.inc"
%include "src/v2/control.inc"
%ifdef V2_COMPLEX_COPY
%define V2_SHARED_DATA_ONLY 1
%endif
%include "src/v2/protected.inc"
%undef V2_SHARED_DATA_ONLY
%ifdef V2_COMPLEX_COPY
%define V2_SHARED_DATA_ONLY 1
%endif
%include "src/v2/paging.inc"
%undef V2_SHARED_DATA_ONLY
%include "src/v2/system.inc"
%include "src/v2/protected_far.inc"
%ifdef V2_COMPLEX_COPY
%define V2_SHARED_DATA_ONLY 1
%endif
%include "src/v2/diagnostics.inc"
%undef V2_SHARED_DATA_ONLY

%ifndef V2_CHECKED_COPY
section .bss
v2_stop resw 1
v2_work_pending resb 1
v2_trace_sample resb 1
v2_segment_limit_fault resb 1
v2_native_error resw 1
v2_clock_countdown resw 1
v2_sample_countdown resb 1
v2_clock_accounted resw 1
v2_decode_ip resd 1
v2_operand32 resb 1
v2_address32 resb 1
v2_data_segment resb 1
v2_segment_override resb 1
v2_decoded_length resb 1
v2_opcode resb 1
v2_immediate resd 1
v2_window_end resw 1
v2_refill_count resw 1
v2_instruction_start resw 1
v2_buffer_end resw 1
v2_buffer_safe_end resw 1
v2_fetch_window resb 64
v2_stop_bytes resb 15
v2_direct_frame resw 1
v2_direct_page resw 1
v2_direct_safe_end resw 1       ; exclusive start bound,0 invalid even atSI0
v2_direct_linear_page resd 1
v2_refill_linear resd 1
%endif ; shared native data
