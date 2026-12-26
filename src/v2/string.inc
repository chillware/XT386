; MOVS/CMPS/STOS/LODS/SCAS primitive and ordinary handler. String I/O is outside.
; Word-pair8086 ABI, BP decode cursor survives. Compound accesses preflight
; both logical/physical ranges before provider I/O. Only the architectural
; source value is latched, never a guest RAM/span shadow or commit journal.
section .text
v2_string:
    mov word [v2_string_next], v2_retire
v2_string_element:
    and al, 0feh
    mov [v2_string_kind], al
    mov byte [v2_operand_width], 1
    test byte [v2_opcode], 1
    jz .width
    mov byte [v2_operand_width], 2
    cmp byte [v2_operand32], 0
    je .width
    mov byte [v2_operand_width], 4
.width:
    cmp al, 0aah
    je .accumulator
    cmp al, 0aeh
    je .accumulator
    call v2_string_source
    cmp byte [v2_string_kind], 0ach
    je .load
    ; MOVS/CMPS: validate both ranges before the first provider can spill.
    mov [v2_string_source_index], bx
    mov byte [v2_operand_write], 0
    call v2_string_check
    jc v2_step_return
    call v2_string_destination_offset
    xor bx, bx                    ; ES is the fixed destination segment
    cmp byte [v2_string_kind], 0a4h
    jne .destination_read
    mov byte [v2_operand_write], 2
.destination_read:
    call v2_string_check
    jc v2_step_return
    mov bx, [v2_string_source_index]
    mov byte [v2_operand_write], 0
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    call v2_operand_ready.limit_valid
    jc v2_step_return
    call v2_operand_read
    mov [v2_string_left], ax
    mov [v2_string_left+2], dx
    call v2_scalar_publish        ; successful explicit source, not system access
    jmp .destination
.load:
    mov byte [v2_operand_write], 0
    call v2_scalar_prepare
    jc v2_step_return
    call v2_scalar_read
    cmp byte [v2_operand_width], 1
    jne .load_word
    mov [v2_regs], al
    jmp .indices
.load_word:
    mov [v2_regs], ax
    cmp byte [v2_operand_width], 4
    jne .indices
    mov [v2_regs+2], dx
    jmp .indices
.accumulator:
    mov ax, [v2_regs]
    mov dx, [v2_regs+2]
    mov [v2_string_left], ax
    mov [v2_string_left+2], dx
.destination:
    call v2_string_destination_offset
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    mov byte [v2_data_segment], 0
    mov byte [v2_operand_write], 2
    cmp byte [v2_string_kind], 0a6h
    je .read_destination
    cmp byte [v2_string_kind], 0aeh
    jne .prepare_destination
.read_destination:
    mov byte [v2_operand_write], 0
.prepare_destination:
    cmp byte [v2_string_kind], 0aah
    jae .single_destination
    xor bx, bx
    xor cx, cx                    ; source residency/read may clobber CX
    mov cl, [v2_operand_width]
    dec cx
    call v2_operand_ready.limit_valid ; both compound ranges already checked
    jmp .prepared
.single_destination:
    call v2_operand_ready
.prepared:
    jc v2_step_return
    call v2_scalar_publish        ; complete checked destination proof, before use
    cmp byte [v2_operand_write], 0
    je .compare
    mov ax, [v2_string_left]
    mov dx, [v2_string_left+2]
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    call v2_operand_store
    jmp .indices
.compare:
    call v2_operand_read
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
.indices:
    xor ax, ax
    mov al, [v2_operand_width]
    test word [v2_eflags], 0400h
    jz .delta
    neg ax
.delta:
    cwd
    cmp byte [v2_string_kind], 0aah
    je .dest_index
    cmp byte [v2_string_kind], 0aeh
    je .dest_index
    cmp byte [v2_address32], 0
    je .source16
    add [v2_regs+24], ax
    adc [v2_regs+26], dx
    jmp .source_done
.source16:
    add [v2_regs+24], ax
.source_done:
    cmp byte [v2_string_kind], 0ach
    je .done
.dest_index:
    cmp byte [v2_address32], 0
    je .dest16
    add [v2_regs+28], ax
    adc [v2_regs+30], dx
    jmp .done
.dest16:
    add [v2_regs+28], ax
.done:
    cmp byte [v2_string_kind], 0a6h
    je .flags
    cmp byte [v2_string_kind], 0aeh
    jne .complete
.flags:
    mov al, [v2_operand_width]
    mov [v2_alu_width], al
    mov byte [v2_alu_operation], 38h
    mov byte [v2_alu_no_write], 1
    mov ax, [v2_string_left]
    mov dx, [v2_string_left+2]
    call v2_alu_sub               ; source/accumulator minus ES destination
    mov cx, [v2_eflags]
    and cx, 0f72ah
    or cx, bx
    mov [v2_eflags], cx
.complete:
    jmp word [v2_string_next]     ; ordinary retirement or another REP element

; Set the existing scalar operand address from the unchanged source index.
v2_string_source:
    mov ax, [v2_regs+24]
    xor dx, dx
    cmp byte [v2_address32], 0
    je .address
    mov dx, [v2_regs+26]
.address:
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    xor bx, bx
    mov bl, [v2_data_segment]
    shl bx, 1
    shl bx, 1
    ret
v2_string_destination_offset:
    mov ax, [v2_regs+28]
    xor dx, dx
    cmp byte [v2_address32], 0
    je .done
    mov dx, [v2_regs+30]
.done:
    ret

; Pure compound preflight. BX=segment-DWORD index, DX:AX=offset. No provider,
; mapping/reference mutation or guest effects. On success BX survives. Later
; direct accesses reuse the checked-address entry, not another limit pass.
v2_string_check:
    test word [v2_cr0], 1
    jz .rights_valid
    push bx
    shr bx, 1
    shr bx, 1
    call v2_pm_memory_rights
    pop bx
    jc .failed_rights
.rights_valid:
    mov si, bx
    shr si, 1
    shr si, 1
    mov cl, [v2_segment_access+si]
    and cl, 0ch
    cmp cl, 4
    je .expand_down
    mov si, ax
    mov di, dx
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    add ax, cx
    adc dx, 0
    jc .limit_fault
    cmp dx, [v2_segment_limits+bx+2]
    ja .limit_fault
    jb .base
    cmp ax, [v2_segment_limits+bx]
    ja .limit_fault
.base:
    mov ax, si
    mov dx, di
    add ax, [v2_segment_bases+bx]
    adc dx, [v2_segment_bases+bx+2]  ; linear addresses wrap modulo 2^32
    mov si, ax                    ; unmapped linear address, before A20
    mov di, dx
    test word [v2_cr0+2], 8000h
    jnz .linear_only              ;pure compound check cannot walk/allocate
    call v2_map_physical
    jc .native_error
    mov ax, si
    mov dx, di
    add ax, cx
    adc dx, 0
    jc .frontier
    call v2_map_physical           ; last address, no second A20 application
    jc .native_error
    ret
.linear_only:
    add ax, cx
    adc dx, 0
    jc .frontier
    ret
.expand_down:
    mov bx, si
    mov si, ax
    mov di, dx
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    call V2_EXPAND_DOWN_RANGE
    jnc .base
.limit_fault:
    ; Original3869.8.13/INT real operation: fault at first prefix, word
    ; FLAGS/CS/IP and no error code. Source and destination logical checks
    ; happen before provider I/O. Other outside-domain mapping errors below
    ; remain explicit frontiers; native provider failure is never #GP.
    mov byte [v2_segment_limit_fault], 13
    cmp bx, 8                    ; source SS override, segment-DWORD index
    jne .recorded_fault
    mov byte [v2_segment_limit_fault], 12
.recorded_fault:
    stc
    ret
.frontier:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret
.native_error:
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    stc
    ret
.failed_rights:
    stc
    ret

%ifndef V2_CHECKED_COPY
section .bss
v2_string_kind resb 1
v2_string_left resd 1
v2_string_source_index resw 1
v2_string_next resw 1
%endif ; shared native data
