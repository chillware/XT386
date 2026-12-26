; Measured loop: DX owns the remaining boundary budget,ES:SI the code frame.
; EIP derives from SI plus the frame-entry bias; counts publish at boundaries.
; The closed opt-in translator keeps its historical register ABI in source.
%ifdef V2_TEMPLATE_TRANSLATION
%assign V2_FAST_SHIFTS 0
%else
%assign V2_FAST_SHIFTS 1
%endif
%macro V2_TIGHT_CURRENT_IP 2
%ifdef V2_TEMPLATE_TRANSLATION
    mov %1, dx
%else
    mov %1, si
    sub %1, %2
    add %1, [v2_tight_ip_bias]
%endif
%endmacro
%macro V2_TIGHT_PUBLISH_IP 0
    mov ax, si
    add ax, [v2_tight_ip_bias]
    mov cx, [v2_tight_ip_bias+2]
    adc cx, 0
    mov [v2_eip], ax
    mov [v2_eip+2], cx
%endmacro
%macro V2_TIGHT_FALLBACK 2
%ifdef V2_TEMPLATE_TRANSLATION
    %1 v2_tight_to_checked
%else
%if %2=1
    %1 v2_tight_to_checked
%else
    %1 v2_tight_to_checked_%+%2
%endif
%endif
%endmacro
%macro V2_TIGHT_DISPATCH 1
v2_tight_decode_%1:
    cmp si, [v2_direct_safe_end]
    jae v2_tight_refill
    es lodsb
v2_tight_dispatch_%1:
    xor ah, ah
    mov bp, ax
    shl bp, 1
    jmp word [v2_tight_dispatch+bp]
%endmacro
%macro V2_TIGHT_TAIL 1
    dec dx
    jz v2_tight_boundary
    V2_TIGHT_DISPATCH %1
%endmacro
%assign V2_TAIL 0
%macro V2_TIGHT_RETIRE 1
%assign V2_TAIL V2_TAIL+1
v2_tight_retire_%+V2_TAIL:
%ifdef V2_TEMPLATE_TRANSLATION
%if %1 > 0
    add dx, %1
    jnc %%IP_ready
    inc word [v2_eip+2]
    V2_CODE_INVALID
    mov si, 0ffffh
%%IP_ready:
%endif
    jmp v2_tight_commit
%else
%ifdef V2_SINGLE_STEP
    jmp v2_tight_commit
%else
; Top20ordinary DIR completion tails;SS-shadow completion stays cold.
%if V2_TAIL=85 || V2_TAIL=93 || V2_TAIL=19 || V2_TAIL=92 || V2_TAIL=58 || V2_TAIL=95 || V2_TAIL=94 || V2_TAIL=48 || V2_TAIL=43 || V2_TAIL=60 || V2_TAIL=59 || V2_TAIL=57 || V2_TAIL=9 || V2_TAIL=23 || V2_TAIL=8 || V2_TAIL=82 || V2_TAIL=15 || V2_TAIL=10 || V2_TAIL=11
    V2_TIGHT_TAIL V2_TAIL
%else
    jmp v2_tight_commit
%endif
%endif
%endif
%endmacro

; Native PUSHF captures arithmetic bits directly. The masked XOR merge
; changes only guest arithmetic flags;all guest control bits stay current.
; This replaces manual LAHF/OF unpacking without interval conversion work.
; Logical AF=0 is the retained selected policy;INC/DEC does not replace CF.
%macro V2_TIGHT_FLAGS 1
    pushf
    pop ax
%if %1=1
    and ax, 0ffefh
%endif
    xor ax, [v2_eflags]
%if %1=2
    and ax, 08d4h
%else
    and ax, 08d5h
%endif
    xor [v2_eflags], ax
%endmacro

%macro V2_TIGHT_REGS 2
    cmp al, 0c0h
    jae %%register
    mov cl, %2
    mov ch, al
    jmp v2_tight_memory
%%register:
    mov di, ax
    shl di, 1
    mov bp, [v2_tight_modrm_reg%1+di]
    mov di, [v2_tight_modrm_rm%1+di]
%endmacro

%macro V2_MEMORY_CF_JUMP 1
    test byte [v2_eflags], 1
    jz %%clear
    stc
    jmp word [%1+bx]
%%clear:
    clc
    jmp word [%1+bx]
%endmacro

section .text
v2_tight_reset:
%ifdef V2_TEMPLATE_TRANSLATION
    mov byte [v2_tx_resume_pending], 0
%endif
    mov word [v2_tight_checked_cursor], v2_fetch_window
    mov byte [v2_tight_was_fast], 0
    ret
v2_step:
    V2_MEASURE_BOUNDARY
    cmp word [v2_stop], V2_RUN
    jne v2_tight_return
    cmp byte [v2_work_pending], 0
    jne v2_tight_checked_entry
    cmp byte [v2_code32], 0
%ifndef V2_TEMPLATE_TRANSLATION
    jne v2_flat32_enter
%else
    jne v2_tight_checked_entry
%endif
    cmp word [v2_eip+2], 0
    jne v2_tight_checked_entry
    jmp v2_tight_resume
v2_tight_to_checked:
%ifdef V2_TEMPLATE_TRANSLATION
    mov [v2_eip], dx
    jmp v2_tight_checked_entry
%else
    dec si                      ; unknown opcode:only the opcode was consumed
    jmp v2_tight_fallback_cursor
%assign F 2
%rep 6
v2_tight_to_checked_%+F:
    sub si, F
    jmp v2_tight_fallback_cursor
%assign F F+1
%endrep
v2_tight_fallback_cursor:
    ; A nonretiring handoff publishes once,in place. No CALL/RET pair for
    ; the cursor followed by another pair for elapsed counts. The carry arm
    ; is retained even though the admitted budget ends before it can occur.
    V2_TIGHT_PUBLISH_IP          ; exact FIRST prefix,before re-decoding
    mov ax, [v2_tight_interval_budget]
    sub ax, dx
    jz .ready
    sub [v2_sample_countdown], al
    add [v2_retired], ax
    jnc .ready
    call v2_tight_publish_carry
.ready:
%ifdef V2_SINGLE_STEP
    call v2_clock_account
%endif
    jmp v2_tight_checked_entry
%endif
v2_tight_checked_entry:
    cmp byte [v2_tight_was_fast], 0
    je .cursor
    ; No instruction has committed since this EIP was exported. The direct
    ; complex decoder owns the same translated code page; rebase its cursor
    ; to the first byte, before any re-decode or operand/provider effects.
    mov bp, [v2_eip]
    add bp, [v2_segment_bases+4]
    and bp, 0fffh
    mov [v2_tight_checked_cursor], bp
    mov byte [v2_tight_was_fast], 0
.cursor:
    mov bp, [v2_tight_checked_cursor]
v2_tight_checked:
%ifdef V2_SINGLE_STEP
    call v2_complex_step
%else
    jmp v2_complex_step
%endif
v2_tight_after_complex:
    mov [v2_tight_checked_cursor], bp
    V2_MEASURE_BOUNDARY
%ifdef V2_SINGLE_STEP
    ret
%else
    cmp word [v2_stop], V2_RUN
    jne v2_tight_return
    cmp byte [v2_work_pending], 0
    jne v2_tight_checked
    cmp byte [v2_code32], 0
%ifndef V2_TEMPLATE_TRANSLATION
    jne v2_flat32_enter
%else
    jne v2_tight_checked
%endif
    cmp word [v2_eip+2], 0
    jne v2_tight_checked
    cmp word [v2_direct_safe_end], 0
    je v2_tight_resume
    cmp bp, [v2_direct_safe_end]
    jae v2_tight_resume
    mov si, bp
    mov es, [v2_direct_frame]
    jmp v2_tight_resume.ready
%endif
v2_tight_resume:
    cmp word [v2_direct_safe_end], 0
    je .resolve
    cmp word [v2_direct_page], 0ffh
    je .resolve                 ; owned-ROM page has excluded holes
    mov ax, [v2_eip]
    add ax, [v2_segment_bases+4]
    mov cx, [v2_segment_bases+6]
    adc cx, 0
    jc .resolve
    cmp cx, [v2_direct_linear_page+2]
    jne .resolve
    mov bp, ax
    and bp, 0f000h
    cmp bp, [v2_direct_linear_page]
    jne .resolve
    and ax, 0fffh
    cmp ax, [v2_direct_safe_end]
    jae .resolve
    mov si, ax
    mov es, [v2_direct_frame]
    jmp .ready
.resolve:
    call v2_tight_resolve
    jc v2_tight_resolve_failure
    cmp cx, 15
    jae .ready
%ifndef V2_TEMPLATE_TRANSLATION
%ifndef V2_DECODED_CACHE
    ; Admit just this start at a physical page tail. A shorter CS span,
    ; 16-bit IP wrap or device/firmware frame uses the checked decoder.
    mov ax, si
    add ax, cx
    cmp ax, 4096
    jne .checked_tail
    mov ax, [v2_eip]
    add ax, cx
    jc .checked_tail
    cmp word [v2_direct_page], 0ffh
    je .checked_tail
    cmp word [v2_tight_reference], v2_code_device_reference
    je .checked_tail
    mov al, [es:si]
    mov bx, v2_tight_page_tail_lengths
    xlat
    xor ah, ah
    test al, al
    jz .checked_tail
    cmp cx, ax
    jb .checked_tail
    cmp byte [es:si], 0ffh
    jne v2_tight_begin_tail
    test byte [es:si+1], 30h   ; only FF/0 and FF/1 (INC and DEC)
    jz v2_tight_begin_tail
.checked_tail:
%endif
%endif
    ; A completed checked indirect transfer can leave BP in its OLD page.
    ; Resolution above has already selected the new page. Publish its actual
    ; cursor before entering the short-span decoder; never reload the old BP.
    mov [v2_tight_checked_cursor], si
    mov byte [v2_tight_was_fast], 0
    jmp v2_tight_checked_entry
.ready:
%ifdef V2_TEMPLATE_TRANSLATION
    cmp byte [v2_tx_resume_pending], 0
    je .dispatch
    mov byte [v2_tx_resume_pending], 0
    mov dx, [v2_eip]
    mov bp, 08d5h
    jmp v2_tx_entry
.dispatch:
%endif
    ; Select the lane once on entry; no register-owned counting setup/export.
    mov al, [es:si]
v2_tight_entry_dispatch:
    xor ah, ah
    mov bp, ax
    shl bp, 1
    jmp word [v2_tight_entry_table+bp]
%macro V2_TIGHT_BEGIN_INTERVAL 0
%ifdef V2_DECODED_CACHE
    cmp word [v2_dc_current], 0
    je v2_tight_nointerval       ; uncached device/domain keeps checked execution
%endif
    mov bp, [v2_tight_reference]
    mov byte [bp], V2_FRAME_TOUCHED
%ifdef V2_TEMPLATE_TRANSLATION
    mov dx, [v2_eip]
%else
    xor dx, dx
    mov dl, [v2_sample_countdown]
    or dx, dx
    jnz %%budget
    mov dx, 256                 ; zero byte encodes256 at a quiescent entry
%%budget:
    cmp byte [v2_retired+1], 0ffh
    jne %%not_carry             ; at most256instructions;carry is impossible
    xor ax, ax
    sub ax, [v2_retired]
    jz %%not_carry
    cmp ax, dx
    jae %%not_carry
    mov dx, ax                  ; exact65536checkpoint cannot be skipped
%%not_carry:
%ifdef V2_STOP_AT_RETIRED
    call v2_measure_budget
%endif
%ifdef V2_SINGLE_STEP
    mov al, [v2_sample_countdown]
    mov [v2_tight_test_due], al   ; remember the real deadline before test clamp
    mov dx, 1
%endif
    mov [v2_tight_interval_budget], dx
%endif
    mov byte [v2_tight_was_fast], 1
    cld
%endmacro

v2_tight_begin_modrm:
v2_tight_begin_fast:
    V2_TIGHT_BEGIN_INTERVAL
    jmp v2_tight_decode
%ifndef V2_TEMPLATE_TRANSLATION
%ifndef V2_DECODED_CACHE
v2_tight_begin_tail:
    V2_TIGHT_BEGIN_INTERVAL
    mov ax, si
    inc ax
    mov [v2_direct_safe_end], ax
v2_tight_decode_4096:
v2_tight_tail_decode:
    es lodsb
    ; This proof is for one opcode. In particular, a branch back into the
    ; tail must resolve again instead of reusing a different opcode's bound.
    mov word [v2_direct_safe_end], 0
    jmp v2_tight_dispatch_entry
%endif
%endif
v2_tight_resolve_failure:
    mov bp, v2_fetch_window
    mov [v2_instruction_start], bp
    call v2_step_return          ; includes CS-limit faults on a fast fetch
v2_tight_return:
    call v2_clock_account
    ret
v2_tight_nointerval:
    mov [v2_tight_checked_cursor], si
    mov byte [v2_tight_was_fast], 0
    mov bp, si
    ; This dispatch is reached only after a quiescent instruction boundary.
    ; Do not repeat stop/event/TF/mode gates already discharged by the loop.
%ifdef V2_SINGLE_STEP
    call v2_complex_step.start
    jmp v2_tight_after_complex
%else
    jmp v2_complex_step.start
%endif

%ifdef V2_TEMPLATE_TRANSLATION
; One shared tail, without a register-owned counting interval. INC does not
; set CF on8086: ZF detects the low-word wrap. No EIP store on the hot path.
; Cold labels precede the tail so the quiescent case falls into decode.
v2_tight_count_due:
    V2_WORK_SET
    jmp v2_tight_commit.count
v2_tight_count_carry:
    inc word [v2_retired+2]
    jnz .heartbeat
    mov byte [v2_diag_write_valid], 0
.heartbeat:
    mov [v2_eip], dx
%ifdef V2_HOST_HEARTBEAT
    call v2_heartbeat_update
%endif
    call v2_retire              ; stable, already published65536 boundary
    jmp v2_tight_commit.work
v2_retire:
    ret
v2_tight_refill:
    mov [v2_eip], dx
    cmp byte [v2_work_pending], 0
    jne v2_tight_checked_entry
    cmp word [v2_eip+2], 0
    jne v2_tight_checked_entry
    jmp v2_tight_resume

v2_tight_commit:
    dec byte [v2_sample_countdown]
    jz v2_tight_count_due
.count:
    inc word [v2_retired]
    jz v2_tight_count_carry
.work:
%ifdef V2_SINGLE_STEP
    mov [v2_eip], dx
    call v2_clock_account
    jmp v2_retire
%else
    cmp byte [v2_work_pending], 0
    jne v2_tight_to_checked
%endif

%else
; Cold publication preserves DX and SI. AX/CX/FLAGS are scratch.
v2_tight_publish_cursor:
    V2_TIGHT_PUBLISH_IP
    ret
v2_tight_flush_interval:
    ; Only the fast code-write hook calls this continuing publication. All
    ; other callers leave the interval and need no remaining-budget store.
    mov ax, [v2_tight_interval_budget]
    mov [v2_tight_interval_budget], dx
    jmp v2_tight_publish_elapsed
v2_tight_leave_interval:
%ifdef V2_SINGLE_STEP
    call v2_tight_flush_interval
    call v2_clock_account        ; test seam only,never in measured transitions
    ret
%else
    mov ax, [v2_tight_interval_budget]
%endif
v2_tight_publish_elapsed:
    ; Every caller is a known fast path. No active flag, nested helper call
    ; or hot observer state is needed. AX/FLAGS volatile;DX/SI/BP survive.
    sub ax, dx
    jz .done
    sub [v2_sample_countdown], al ; the byte remains current across lane changes
    add [v2_retired], ax
    jc v2_tight_publish_carry     ; tail continuation returns to the real caller
.done:
    ret
v2_tight_publish_carry:
    inc word [v2_retired+2]
    jnz .heartbeat
    mov byte [v2_diag_write_valid], 0
.heartbeat:
%ifdef V2_HOST_HEARTBEAT
    call v2_heartbeat_update
%endif
    call v2_retire               ; exact stable65536architectural checkpoint
    ret
v2_retire:
    ret
v2_tight_boundary:
    cmp si, 0ffffh
    je .target_published
    call v2_tight_publish_cursor
.target_published:
    call v2_tight_leave_interval
    V2_COLD_WORK_SET            ; explicit cold jump;no pointer loss is implied
    jmp v2_step
v2_tight_refill:
    cmp si, 0ffffh
    je .target_published
    call v2_tight_publish_cursor
.target_published:
    call v2_tight_leave_interval
    jmp v2_step
v2_tight_commit:
%ifdef V2_SINGLE_STEP
    dec dx
    cmp si, 0ffffh
    je .test_target_ready
    call v2_tight_publish_cursor
.test_target_ready:
    call v2_tight_leave_interval
    cmp byte [v2_tight_test_due], 1
    jne .test_return
    V2_WORK_SET
.test_return:
    ret
%else
    dec dx
    jz v2_tight_boundary
%endif
%endif

v2_tight_decode:
%ifdef V2_TEMPLATE_TRANSLATION
v2_tx_interpret:
%endif
    cmp si, [v2_direct_safe_end]
    jae v2_tight_refill           ; exclusive bound:0 always means invalid
%ifdef V2_DECODED_CACHE
    jmp v2_dc_lookup
v2_tight_uncached_decode:
    mov es, [v2_direct_frame]
v2_tight_plain_decode:
%endif
    es lodsb
v2_tight_dispatch_entry:
    xor ah, ah
    mov bp, ax
    shl bp, 1
    jmp word [v2_tight_dispatch+bp]

; Handler definitions and data follow.
v2_tight_op_nop:
    V2_TIGHT_RETIRE 1
; Accumulator immediates share the checked literal arithmetic operations,
; without manufacturing a ModRM operand or passing the complex decoder.
v2_tight_accumulator:
    mov cl, al
    mov bp, v2_regs
    mov byte [v2_tight_memory_length], 1
    call v2_tight_immediate_fetch
    xor bx, bx
    mov bl, cl
    and bx, 38h
    shr bx, 1
    shr bx, 1
    test cl, 1
    jnz .word
    V2_MEMORY_CF_JUMP v2_tight_register_ops8
.word:
    V2_MEMORY_CF_JUMP v2_tight_register_ops16
v2_tight_exchange_ax:
    and ax, 7
    shl ax, 1
    mov bx, ax
    mov bp, [v2_tight_gpr16+bx]
    mov ax, [v2_regs]
    xchg ax, [bp]
    mov [v2_regs], ax
    V2_TIGHT_RETIRE 1
v2_tight_flag_clear_carry:
    and byte [v2_eflags], 0feh
    V2_TIGHT_RETIRE 1
v2_tight_flag_set_carry:
    or byte [v2_eflags], 1
    V2_TIGHT_RETIRE 1
v2_tight_flag_complement_carry:
    xor byte [v2_eflags], 1
    V2_TIGHT_RETIRE 1
v2_tight_flag_clear_direction:
    and word [v2_eflags], 0fbffh
    V2_TIGHT_RETIRE 1
v2_tight_flag_set_direction:
    or word [v2_eflags], 0400h
    V2_TIGHT_RETIRE 1
v2_tight_op_mov8:
%ifdef V2_DECODED_CACHE
    jmp v2_tight_to_checked
%else
    and ax, 7
    shl ax, 1
    mov bp, ax
    mov bp, [v2_tight_gpr8+bp]
    es lodsb
    mov [bp], al
    V2_TIGHT_RETIRE 2
%endif
v2_tight_op_mov16:
%ifdef V2_DECODED_CACHE
    jmp v2_tight_to_checked
%else
    and ax, 7
    shl ax, 1
    mov bp, ax
    mov bp, [v2_tight_gpr16+bp]
    es lodsw
    mov [bp], ax
    V2_TIGHT_RETIRE 3
%endif

%macro V2_TIGHT_INCDEC 2
%1:
    and ax, 7
    shl ax, 1
    mov bp, ax
    mov bp, [v2_tight_gpr16+bp]
    %2 word [bp]
    V2_TIGHT_FLAGS 2
    V2_TIGHT_RETIRE 1
%endmacro
V2_TIGHT_INCDEC v2_tight_op_inc, inc
V2_TIGHT_INCDEC v2_tight_op_dec, dec

%macro V2_TIGHT_MOVREG 4
%1:
%ifdef V2_DECODED_CACHE
    jmp v2_tight_to_checked
%else
    es lodsb
    V2_TIGHT_REGS %2,%4
%if %3
    xchg bp, di
%endif
%if %2 = 8
    mov al, [bp]
    mov [di], al
%else
    mov ax, [bp]
    mov [di], ax
%endif
    V2_TIGHT_RETIRE 2
%endif
%endmacro
V2_TIGHT_MOVREG v2_tight_op_mov8rm,8,0,088h
V2_TIGHT_MOVREG v2_tight_op_mov16rm,16,0,089h
V2_TIGHT_MOVREG v2_tight_op_mov8reg,8,1,08ah
V2_TIGHT_MOVREG v2_tight_op_mov16reg,16,1,08bh

%macro V2_TIGHT_ALUREG 6
%1:
%ifdef V2_DECODED_CACHE
    ; The single MZ configuration decodes these forms in its cache miss
    ; handler. An uncached domain retains the full checked interpreter.
    jmp v2_tight_to_checked
%else
    es lodsb
    V2_TIGHT_REGS %3,%6
%if %4
    xchg bp, di
%endif
%endif
%1 %+ _decoded:
%ifidni %2,adc
    mov cx, [v2_eflags]
    shr cx, 1
%elifidni %2,sbb
    mov cx, [v2_eflags]
    shr cx, 1
%endif
%if %3 = 8
    mov al, [bp]
    %2 byte [di], al
%else
    mov ax, [bp]
    %2 word [di], ax
%endif
    V2_TIGHT_FLAGS %5
    V2_TIGHT_RETIRE 2
%endmacro
%assign K 0
%rep 8
%if K = 0
%define OPER add
%elif K = 1
%define OPER or
%elif K = 2
%define OPER adc
%elif K = 3
%define OPER sbb
%elif K = 4
%define OPER and
%elif K = 5
%define OPER sub
%elif K = 6
%define OPER xor
%else
%define OPER cmp
%endif
%assign LOGICAL 0
%if K = 1 || K = 4 || K = 6
%assign LOGICAL 1
%endif
V2_TIGHT_ALUREG v2_tight_op_alu%+K%+_8rm,OPER,8,0,LOGICAL,K*8
V2_TIGHT_ALUREG v2_tight_op_alu%+K%+_16rm,OPER,16,0,LOGICAL,K*8+1
V2_TIGHT_ALUREG v2_tight_op_alu%+K%+_8reg,OPER,8,1,LOGICAL,K*8+2
V2_TIGHT_ALUREG v2_tight_op_alu%+K%+_16reg,OPER,16,1,LOGICAL,K*8+3
%undef OPER
%assign K K+1
%endrep

; Pure pointer selection after a validated16-bit branch. BX/DX survive.
; A miss marks SI invalid; translation occurs at the next real boundary,
; after any pending IRQ/shadow work, not before current retirement.
v2_tight_branch:
    cmp word [v2_direct_safe_end], 0
    je .invalid
    cmp word [v2_direct_page], 0ffh
    je .invalid
    mov bp, ax
    add bp, [v2_segment_bases+4]
    mov cx, [v2_segment_bases+6]
    adc cx, 0
    jc .invalid
    cmp cx, [v2_direct_linear_page+2]
    jne .invalid
    mov cx, bp
    and cx, 0f000h
    cmp cx, [v2_direct_linear_page]
    jne .invalid
    and bp, 0fffh
    mov si, bp
    mov di, [v2_tight_reference] ; DI volatile;branch retirement initializes BP
    mov byte [di], V2_FRAME_TOUCHED
    ret
.invalid:
    ; A due boundary can enter the complex decoder before tight_resume.
    ; Invalidate its old span too: a new offset is not an old-page cursor.
%ifndef V2_TEMPLATE_TRANSLATION
    mov [v2_eip], ax            ; only a branch leaving the current frame
    mov word [v2_eip+2], 0
%endif
    V2_CODE_INVALID
    mov si, 0ffffh
    ret

; A taken branch inside the current proved window needs no guest-IP export
; or linear-page reconstruction. The lower bound excludes offsets before CS:0
; in its first,possibly nonaligned page. BX/DX and the displacement survive a
; miss. LOOP publishes its decremented CX only after a valid target is proved.
%macro V2_TIGHT_WINDOW_BRANCH 3
%ifndef V2_TEMPLATE_TRANSLATION
    mov bp, si
    add bp, %1
    cmp bp, [v2_direct_safe_end]
    jae %%miss                  ; also rejects an expired proof (safe_end=0)
    cmp bp, [v2_tight_window_low]
    jb %%miss
    mov si, bp
%if %3
    mov [v2_regs+4], cx
%endif
    mov di, [v2_tight_reference]
    mov byte [di], V2_FRAME_TOUCHED            ; preserve second-chance replacement behavior
    jmp %2
%%miss:
%endif
%endmacro

v2_tight_op_jump8:
    es lodsb
    cbw
    V2_TIGHT_WINDOW_BRANCH ax,v2_tight_jump_done,0
%ifdef V2_TEMPLATE_TRANSLATION
    add ax, dx
    add ax, 2
%else
    add ax, si
    add ax, [v2_tight_ip_bias]
%endif
    cmp ax, [v2_tight_limit]
    V2_TIGHT_FALLBACK ja,2
    jmp v2_tight_jump_target
v2_tight_op_jump16:
    es lodsw
    V2_TIGHT_WINDOW_BRANCH ax,v2_tight_jump_done,0
%ifdef V2_TEMPLATE_TRANSLATION
    add ax, dx
    add ax, 3
%else
    add ax, si
    add ax, [v2_tight_ip_bias]
%endif
    cmp ax, [v2_tight_limit]
    V2_TIGHT_FALLBACK ja,3
v2_tight_jump_target:
%ifdef V2_TEMPLATE_TRANSLATION
    mov dx, ax
%endif
    call v2_tight_branch
%ifdef V2_TEMPLATE_TRANSLATION
    jmp v2_tx_branch_retire
%endif
v2_tight_jump_done:
    V2_TIGHT_RETIRE 0

%macro V2_TIGHT_JCC 3
%1:
    es lodsb
    cbw
    mov di, ax
    mov cx, [v2_eflags]
%if %2 = 0
    test cx, 0800h
%elif %2 = 1
    test cx, 1
%elif %2 = 2
    test cx, 40h
%elif %2 = 3
    test cx, 41h
%elif %2 = 4
    test cx, 80h
%elif %2 = 5
    test cx, 4
%else
%if %2 = 7
    test cx, 40h
    jnz %%true
%endif
    mov ax, cx
%rep 4
    shl ax, 1
%endrep
    xor ax, cx
    test ax, 0800h
%endif
    jnz %%true
%if %3
    jmp %%taken
%else
    jmp %%not_taken
%endif
%%true:
%if %3
    jmp %%not_taken
%endif
%%taken:
    V2_TIGHT_WINDOW_BRANCH di,%%done,0
    V2_TIGHT_CURRENT_IP ax,2
    add ax, 2
    add ax, di
    cmp ax, [v2_tight_limit]
    V2_TIGHT_FALLBACK ja,2
%ifdef V2_TEMPLATE_TRANSLATION
    mov dx, ax
%endif
    call v2_tight_branch
%ifdef V2_TEMPLATE_TRANSLATION
    jmp v2_tx_branch_retire
%endif
%%done:
    V2_TIGHT_RETIRE 0
%%not_taken:
    V2_TIGHT_RETIRE 2
%endmacro
%assign C 0
%rep 16
V2_TIGHT_JCC v2_tight_op_jcc%+C,(C>>1),(C&1)
%assign C C+1
%endrep

%macro V2_TIGHT_LOOP 2
%1:
    es lodsb
    cbw
    mov di, ax
    mov cx, [v2_regs+4]
%if %2 = 3
    or cx, cx
    jnz %%not_taken
%else
    dec cx
    jz %%not_taken
%if %2 = 0
    test word [v2_eflags], 40h
    jnz %%not_taken
%elif %2 = 1
    test word [v2_eflags], 40h
    jz %%not_taken
%endif
%endif
    V2_TIGHT_WINDOW_BRANCH di,%%done,(%2!=3)
    mov bp, cx
    V2_TIGHT_CURRENT_IP ax,2
    add ax, 2
    add ax, di
    cmp ax, [v2_tight_limit]
    V2_TIGHT_FALLBACK ja,2       ; old CX remains architectural on target fault
%if %2 != 3
    mov [v2_regs+4], bp
%endif
%ifdef V2_TEMPLATE_TRANSLATION
    mov dx, ax
%endif
    call v2_tight_branch
%ifdef V2_TEMPLATE_TRANSLATION
    jmp v2_tx_branch_retire
%endif
%%done:
    V2_TIGHT_RETIRE 0
%%not_taken:
%if %2 != 3
    mov [v2_regs+4], cx
%endif
    V2_TIGHT_RETIRE 2
%endmacro
V2_TIGHT_LOOP v2_tight_op_loopne,0
V2_TIGHT_LOOP v2_tight_op_loope,1
V2_TIGHT_LOOP v2_tight_op_loop,2
V2_TIGHT_LOOP v2_tight_op_jcxz,3

; Register-only word segment moves. Descriptor loads remain checked;
; real/VM publication uses the existing cache/SS-shadow producer unchanged.
v2_tight_segment_register:
    mov cl, al
    es lodsb
    mov ch, al
    cmp al, 0c0h
%ifdef V2_TEMPLATE_TRANSLATION
    V2_TIGHT_FALLBACK jb,2
%else
    jb v2_tight_segment_memory
%endif
    mov bx, ax
    and bx, 38h
    shr bx, 1
    shr bx, 1
    cmp bx, 10
    V2_TIGHT_FALLBACK ja,2
    mov di, ax
    and di, 7
    shl di, 1
    mov bp, [v2_tight_gpr16+di]
    cmp cl, 08ch
    je v2_tight_segment_read
    cmp bx, 2
    V2_TIGHT_FALLBACK je,2       ; no MOV CS or invented UD delivery
    test word [v2_cr0], 1
    jz .load
    test word [v2_eflags+2], 2
%ifdef V2_TEMPLATE_TRANSLATION
    V2_TIGHT_FALLBACK jz,2
%else
    jz v2_tight_segment_protected ; same checked descriptor/exception path
%endif
.load:
    mov ax, [bp]
    mov [v2_opcode], cl          ; functional SS-shadow retirement
    push dx
    push si
    call v2_publish_real_segment
    pop si
    pop dx
    cmp bx, 4                   ; only SS produced new boundary work
    je v2_tight_segment_cold_shadow
    V2_TIGHT_RETIRE 2
v2_tight_segment_cold_shadow:
    mov bp, si                  ; actual new decoder cursor, not the GPR slot
%ifdef V2_TEMPLATE_TRANSLATION
    mov ax, dx
    add ax, 2
    mov dx, [v2_eip+2]
    adc dx, 0
%else
    call v2_tight_publish_cursor
    call v2_tight_leave_interval
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
%endif
v2_tight_retire_1002:
    jmp v2_complex_retire_publish ; actual cold segment/shadow completion
v2_tight_segment_read:
    mov ax, [v2_segments+bx]
    mov [bp], ax
    V2_TIGHT_RETIRE 2

section .data
%ifndef V2_TEMPLATE_TRANSLATION
%ifndef V2_DECODED_CACHE
; Worst-case bytes read by each admitted CS16 handler including its
; opcode and a full ModR/M displacement. Zero selects checked decoding.
v2_tight_page_tail_lengths:
    times 03ch-($-v2_tight_page_tail_lengths) db 0
    db 2                       ; CMP AL,imm8
    times 040h-($-v2_tight_page_tail_lengths) db 0
    times 16 db 1              ; INC/DEC register
    times 070h-($-v2_tight_page_tail_lengths) db 0
    times 16 db 2              ; Jcc short
    times 088h-($-v2_tight_page_tail_lengths) db 0
    db 4                       ; MOV r/m8,r8
    times 0c2h-($-v2_tight_page_tail_lengths) db 0
    db 3                       ; RET imm16 with the existing stack/target checks
    times 0ffh-($-v2_tight_page_tail_lengths) db 0
    db 4                       ; FF/0 and FF/1
%endif
%endif
v2_tight_dispatch:
%assign OP 0
%rep 256
%if V2_FAST_SHIFTS && (OP = 0c0h || OP = 0c1h || (OP >= 0d0h && OP <= 0d3h))
    dw v2_tight_shift
%elif OP = 066h
    dw v2_tight_prefix_dword
%elif OP = 026h || OP = 02eh || OP = 036h || OP = 03eh || OP = 064h || OP = 065h
%assign SEG (OP >> 3) & 3
%if OP = 064h
%assign SEG 4
%elif OP = 065h
%assign SEG 5
%endif
    dw v2_tight_prefix_segment%+SEG
%elif OP < 040h && ((OP & 7) = 4 || (OP & 7) = 5)
    dw v2_tight_accumulator
%elif OP >= 091h && OP <= 097h
    dw v2_tight_exchange_ax
%elif OP = 0f8h
    dw v2_tight_flag_clear_carry
%elif OP = 0f9h
    dw v2_tight_flag_set_carry
%elif OP = 0f5h
    dw v2_tight_flag_complement_carry
%elif OP = 0fch
    dw v2_tight_flag_clear_direction
%elif OP = 0fdh
    dw v2_tight_flag_set_direction
%elif OP = 0fah
    dw v2_tight_cli
%elif OP = 0fbh
    dw v2_tight_sti
%elif OP = 0e4h
    dw v2_tight_in_immediate
%elif OP = 0ech
    dw v2_tight_in_dx
%elif OP = 0e6h
    dw v2_tight_out_immediate
%elif OP = 0eeh
    dw v2_tight_out_dx
%elif OP = 090h
    dw v2_tight_op_nop
%elif OP = 0cdh
    dw v2_tight_int16
%elif OP = 0cfh
    dw v2_tight_iret16
%elif OP = 0c4h || OP = 0c5h
    dw v2_tight_pointer16
%elif OP = 09ah || OP = 0eah
    dw v2_tight_far_immediate
%elif OP = 0cah || OP = 0cbh
    dw v2_tight_far_return16
%elif OP = 0ach
    dw v2_tight_op_lods8
%elif OP = 0adh
    dw v2_tight_op_lods16
%elif OP = 0a4h || OP = 0a5h
%assign W (OP & 1)+1
    dw v2_tight_string_movs%+W
%elif OP = 0a6h || OP = 0a7h
%assign W (OP & 1)+1
    dw v2_tight_string_cmps%+W
%elif OP = 0aah || OP = 0abh
%assign W (OP & 1)+1
    dw v2_tight_string_stos%+W
%elif OP = 0aeh || OP = 0afh
%assign W (OP & 1)+1
    dw v2_tight_string_scas%+W
%elif OP >= 0a0h && OP <= 0a3h
    dw v2_tight_memory_moffs
%elif OP >= 0b0h && OP <= 0b7h
    dw v2_tight_op_mov8
%elif OP >= 0b8h && OP <= 0bfh
    dw v2_tight_op_mov16
%elif OP >= 040h && OP <= 047h
    dw v2_tight_op_inc
%elif OP >= 048h && OP <= 04fh
    dw v2_tight_op_dec
%elif OP >= 050h && OP <= 05fh
    dw v2_tight_stack_register
%elif OP = 006h || OP = 007h || OP = 00eh || OP = 016h || OP = 017h || OP = 01eh || OP = 01fh
    dw v2_tight_stack_segment
%elif OP = 0e8h
    dw v2_tight_stack_call
%elif OP = 0c2h || OP = 0c3h
    dw v2_tight_stack_return
%elif OP >= 070h && OP <= 07fh
%assign COND OP-070h
    dw v2_tight_op_jcc%+COND
%elif OP = 0e0h
    dw v2_tight_op_loopne
%elif OP = 0e1h
    dw v2_tight_op_loope
%elif OP = 0e2h
    dw v2_tight_op_loop
%elif OP = 0e3h
    dw v2_tight_op_jcxz
%elif OP = 0e9h
    dw v2_tight_op_jump16
%elif OP = 0ebh
    dw v2_tight_op_jump8
%elif OP = 080h || OP = 081h || OP = 083h || (OP >= 084h && OP <= 087h) || OP = 08dh || OP = 0c6h || OP = 0c7h || OP = 0f6h || OP = 0f7h || OP = 0feh || OP = 0ffh
    dw v2_tight_memory_start
%elif OP = 08ch || OP = 08eh
    dw v2_tight_segment_register
%elif OP >= 088h && OP <= 08bh
%if OP = 088h
    dw v2_tight_op_mov8rm
%elif OP = 089h
    dw v2_tight_op_mov16rm
%elif OP = 08ah
    dw v2_tight_op_mov8reg
%else
    dw v2_tight_op_mov16reg
%endif
%elif OP < 040h && (OP & 7) < 4
%assign KIND OP >> 3
%if (OP & 3) = 0
    dw v2_tight_op_alu%+KIND%+_8rm
%elif (OP & 3) = 1
    dw v2_tight_op_alu%+KIND%+_16rm
%elif (OP & 3) = 2
    dw v2_tight_op_alu%+KIND%+_8reg
%else
    dw v2_tight_op_alu%+KIND%+_16reg
%endif
%else
    dw v2_tight_to_checked
%endif
%assign OP OP+1
%endrep
v2_tight_entry_table:
%assign OP 0
%rep 256
%if V2_FAST_SHIFTS && (OP = 0c0h || OP = 0c1h || (OP >= 0d0h && OP <= 0d3h))
    dw v2_tight_begin_modrm
%elif OP = 066h
    dw v2_tight_dword_entry
%elif OP = 026h || OP = 02eh || OP = 036h || OP = 03eh || OP = 064h || OP = 065h || (OP < 040h && ((OP & 7) = 4 || (OP & 7) = 5)) || (OP >= 091h && OP <= 097h) || OP = 0f8h || OP = 0f9h || OP = 0f5h || OP = 0fch || OP = 0fdh
    dw v2_tight_begin_fast
%elif OP = 090h
    dw v2_tight_begin_fast
%elif OP = 0cdh
    dw v2_tight_begin_fast
%elif OP = 0cfh
    dw v2_tight_begin_fast
%elif OP = 0c4h || OP = 0c5h
    dw v2_tight_begin_fast
%elif OP = 09ah || OP = 0eah || OP = 0cah || OP = 0cbh
    dw v2_tight_begin_fast
%elif OP >= 0a4h && OP <= 0afh && OP != 0a8h && OP != 0a9h
    dw v2_tight_begin_fast
%elif OP >= 0a0h && OP <= 0a3h
    dw v2_tight_begin_fast
%elif OP >= 0b0h && OP <= 0b7h
    dw v2_tight_begin_fast
%elif OP >= 0b8h && OP <= 0bfh
    dw v2_tight_begin_fast
%elif OP >= 040h && OP <= 047h
    dw v2_tight_begin_fast
%elif OP >= 048h && OP <= 04fh
    dw v2_tight_begin_fast
%elif (OP >= 050h && OP <= 05fh) || OP = 006h || OP = 007h || OP = 00eh || OP = 016h || OP = 017h || OP = 01eh || OP = 01fh || OP = 0e8h || OP = 0c2h || OP = 0c3h
    dw v2_tight_begin_fast
%elif OP >= 070h && OP <= 07fh
%assign COND OP-070h
    dw v2_tight_begin_fast
%elif OP = 0e0h
    dw v2_tight_begin_fast
%elif OP = 0e1h
    dw v2_tight_begin_fast
%elif OP = 0e2h
    dw v2_tight_begin_fast
%elif OP = 0e3h
    dw v2_tight_begin_fast
%elif OP = 0e9h
    dw v2_tight_begin_fast
%elif OP = 0ebh
    dw v2_tight_begin_fast
%elif OP = 080h || OP = 081h || OP = 083h || (OP >= 084h && OP <= 087h) || OP = 08dh || OP = 0c6h || OP = 0c7h || OP = 0f6h || OP = 0f7h || OP = 0feh || OP = 0ffh
    dw v2_tight_begin_fast
%elif OP = 08ch || OP = 08eh
    dw v2_tight_begin_fast
%elif OP >= 088h && OP <= 08bh
%if OP = 088h
    dw v2_tight_begin_modrm
%elif OP = 089h
    dw v2_tight_begin_modrm
%elif OP = 08ah
    dw v2_tight_begin_modrm
%else
    dw v2_tight_begin_modrm
%endif
%elif OP < 040h && (OP & 7) < 4
%assign KIND OP >> 3
%if (OP & 3) = 0
    dw v2_tight_begin_modrm
%elif (OP & 3) = 1
    dw v2_tight_begin_modrm
%elif (OP & 3) = 2
    dw v2_tight_begin_modrm
%else
    dw v2_tight_begin_modrm
%endif
%else
    dw v2_tight_nointerval
%endif
%assign OP OP+1
%endrep
v2_tight_gpr8 dw v2_regs,v2_regs+4,v2_regs+8,v2_regs+12
dw v2_regs+1,v2_regs+5,v2_regs+9,v2_regs+13
v2_tight_gpr16 dw v2_regs,v2_regs+4,v2_regs+8,v2_regs+12
dw v2_regs+16,v2_regs+20,v2_regs+24,v2_regs+28
; Static ISA register selection replaces the ModRM mask/shift chains.
; Byte codes4..7 are AH/CH/DH/BH,not the low bytes of SP/BP/SI/DI.
; Keep all REG16 encodings for memory LDS/LES. The other three
; lookups follow the Mod=11 guard in the tight and flat32 decoders.
; Bias their addresses so the full doubled ModR/M remains the index.
%macro V2_TIGHT_MODRM_POINTERS 4
%1 equ $-2*%4
%assign M %4
%rep 256-%4
%assign R ((M >> %2) & 7)
%if %3=8 && R>=4
    dw v2_regs+(R-4)*4+1
%else
    dw v2_regs+R*4
%endif
%assign M M+1
%endrep
%endmacro
V2_TIGHT_MODRM_POINTERS v2_tight_modrm_rm8,0,8,0c0h
V2_TIGHT_MODRM_POINTERS v2_tight_modrm_reg8,3,8,0c0h
V2_TIGHT_MODRM_POINTERS v2_tight_modrm_rm16,0,16,0c0h
V2_TIGHT_MODRM_POINTERS v2_tight_modrm_reg16,3,16,0
%ifdef V2_TEMPLATE_TRANSLATION
v2_tight_metadata db 'V2TC0002' ; retained historical closed-template ABI
%else
v2_tight_metadata db 'V2TC0004' ; DXcountdown,EIP=SI+bias,no active-flag traffic
%endif
dw v2_tight_after_complex         ; stable published complex retirement
%ifdef V2_SINGLE_STEP
dw 1
%else
dw 0
%endif
%ifndef V2_TEMPLATE_TRANSLATION
dw v2_tight_ip_bias,v2_tight_interval_budget,0 ; final word reserved,not live state
%endif
section .bss
v2_tight_checked_cursor resw 1
v2_tight_reference resw 1
v2_tight_limit resw 1
v2_tight_was_fast resb 1
%ifndef V2_TEMPLATE_TRANSLATION
v2_tight_ip_bias resd 1
v2_tight_interval_budget resw 1
v2_tight_window_low resw 1       ; first valid CS16 frame offset;4096 closes ROM
%ifdef V2_SINGLE_STEP
v2_tight_test_due resb 1
%endif
%endif

%include "src/v2/tight_fetch.inc"
%include "src/v2/tight_lods.inc"
%include "src/v2/tight_memory.inc"
%include "src/v2/tight_stack.inc"
%include "src/v2/tight32.inc"
%ifndef V2_TEMPLATE_TRANSLATION
%include "src/v2/tight_shifts.inc"
%include "src/v2/flat32_links.inc"
%ifdef V2_SPLIT_CORE
%define .text .devices
%define V2_FLAT32_SEGMENT 1
%endif
%include "src/v2/flat32.inc"
%ifdef V2_SPLIT_CORE
%undef V2_FLAT32_SEGMENT
%undef .text
%endif
%endif
%include "src/v2/tight_strings.inc"
%include "src/v2/tight_events.inc"
%ifndef V2_TEMPLATE_TRANSLATION
%include "src/v2/tight_real_segment.inc"
%endif
%include "src/v2/tight_pointers.inc"
%ifndef V2_TEMPLATE_TRANSLATION
%include "src/v2/tight_segment.inc"
%endif
%include "src/v2/tight_far.inc"
%include "src/v2/tight_io.inc"
