; REP has its own prefix path, never an extra gate on ordinary opcodes. The
; original REP pseudocode reverses the detailed prose's ZF exits: this uses
; REPE stop-on-ZF0 and REPNE stop-on-ZF1, like the frozen checked v1 route.
; Native errors/frontiers retain completed elements, with first-prefix IP.
; No per-element retirement or host callback implementing a guest primitive.
section .text
v2_repeat_prefix:
    ; RF suppresses an instruction-address debug fault,not this RAM string.
    ; Keep it through partial elements;ordinary retirement clears it once.
    mov [v2_repeat_kind], al
.fetch:
    V2_PREFIX_BOUND
    V2_FETCH8 v2_step_return
    cmp al, 0f2h
    je .repeat
    cmp al, 0f3h
    je .repeat
    cmp al, 66h
    je .operand
    cmp al, 67h
    je .address
    cmp al, 64h
    je .extended
    cmp al, 65h
    je .extended
    mov ah, al
    and al, 0e7h
    cmp al, 26h
    jne .opcode
    mov al, ah
    sub al, 26h
    shr al, 1
    shr al, 1
    shr al, 1
    jmp .segment
.extended:
    sub al, 60h
.segment:
    cmp byte [v2_segment_override], 0
    je .set_segment
    cmp al, [v2_data_segment]
    jne v2_mode_frontier          ; conflicting REP overrides not admitted
.set_segment:
    mov [v2_data_segment], al
    mov byte [v2_segment_override], 1
    jmp .fetch
.operand:
    mov al, [v2_code32]
    xor al, 1
    mov [v2_operand32], al
    jmp .fetch
.address:
    mov al, [v2_code32]
    xor al, 1
    mov [v2_address32], al
    jmp .fetch
.repeat:
    cmp al, [v2_repeat_kind]
    jne v2_mode_frontier          ; mixed F2/F3 remains the selected frontier
    jmp .fetch
.opcode:
    mov al, ah
    cmp al, 63h
    je v2_arpl_mode             ; mode-illegal opcode,not generic ignoredREP
    cmp al, 0fh
    je .escape
    cmp al, 6ch
    jb .ordinary_string
    cmp al, 6fh
    ja .ordinary_string
    test word [v2_eflags+2], 1
    jnz v2_mode_frontier          ; RF string-I/O scheduling remains closed
    cmp byte [v2_repeat_kind], 0f3h
    jne v2_mode_frontier          ; no guessed F2 string-I/O prefix behavior
    mov [v2_opcode], al
    jmp .count
.ordinary_string:
    cmp al, 0a4h
    jb v2_mode_frontier
    cmp al, 0afh
    ja v2_mode_frontier
    mov [v2_opcode], al
    and al, 0feh
    cmp al, 0a8h
    je v2_mode_frontier
    ; Original REP operation/prose: only CMPS/SCAS test ZF. The opcode table
    ; omits F2 MOVS/STOS/LODS.
    ; All listed RAM primitives use the existing checked count/element route.
    jmp .count
.escape:
    V2_FETCH8 v2_step_return
    jmp v2_reserved_escape
.count:
    mov ax, [v2_regs+4]
    cmp byte [v2_address32], 0
    je .count_ready
    or ax, [v2_regs+6]
.count_ready:
    or ax, ax
    jz v2_retire                  ; zero count: no data validation or I/O
    mov al, [v2_data_segment]
    mov [v2_repeat_source_segment], al
    mov word [v2_string_next], v2_repeat_after
v2_repeat_loop:
    ; The REP prefix remains the guest IP until the full instruction retires.
    ; Let the PIC select before dispatching an eligible event at that IP.
    test word [v2_eflags], 0200h
    jz .element
    cmp byte [v2_clock_pending], 0
    je .element
    cmp byte [v2_interrupt_shadow], 0
    jne .element
    cmp word [v2_clock_pace], 0
    jne .element
    call v2_pic_select
    jc .element
%ifdef V2_CHECKED_COPY
    jmp v2_checked_step.irq_selected
%else
    jmp v2_complex_step.irq_selected
%endif
.element:
    mov al, [v2_repeat_source_segment]
    mov [v2_data_segment], al
    cmp byte [v2_opcode], 6fh
    jbe .scalar                  ; string I/O is never a native RAM REP copy
    call v2_repeat_bulk
    jnc .scalar
    mov ax, [v2_regs+4]
    cmp byte [v2_address32], 0
    je .bulk_count
    or ax, [v2_regs+6]
.bulk_count:
    or ax, ax
    jz v2_retire
    cmp byte [v2_string_kind], 0a6h
    je .bulk_compare
    cmp byte [v2_string_kind], 0aeh
    jne v2_repeat_loop
.bulk_compare:
    test word [v2_eflags], 40h
    jz .bulk_not_equal
    cmp byte [v2_repeat_kind], 0f2h
    je v2_retire
    jmp v2_repeat_loop
.bulk_not_equal:
    cmp byte [v2_repeat_kind], 0f3h
    je v2_retire
    jmp v2_repeat_loop
.scalar:
    mov al, [v2_opcode]            ; element ABI consumes opcode, not segment
    cmp al, 6fh
    jbe v2_string_io_element
    jmp v2_string_element
v2_repeat_after:
    cmp byte [v2_address32], 0
    jne .wide
    dec word [v2_regs+4]
    jz v2_retire
    jmp .condition
.wide:
    sub word [v2_regs+4], 1
    sbb word [v2_regs+6], 0
    mov ax, [v2_regs+4]
    or ax, [v2_regs+6]
    jz v2_retire
.condition:
    cmp byte [v2_string_kind], 0a6h
    je .compare
    cmp byte [v2_string_kind], 0aeh
    jne v2_repeat_loop
.compare:
    test word [v2_eflags], 40h
    jz .not_equal
    cmp byte [v2_repeat_kind], 0f2h
    je v2_retire
    jmp v2_repeat_loop
.not_equal:
    cmp byte [v2_repeat_kind], 0f3h
    je v2_retire
    jmp v2_repeat_loop

%include "src/v2/repeat_bulk.inc"

%ifndef V2_CHECKED_COPY
section .bss
v2_repeat_kind resb 1
v2_repeat_source_segment resb 1
%endif ; shared native data
