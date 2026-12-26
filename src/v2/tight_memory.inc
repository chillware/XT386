; Prefixless16-bit ModRM memory lane. Every hit reuses a complete checked
; scalar interval, separately for read/write. No operand staging or provider
; calls remain after the first guest effect. Misses re-decode before effects.
; DX=countdown in the measured loop,SI=code;CX=opcode/ModRM,DI=EA/frameoffset.
section .text
; One segment prefix for admitted scalar memory forms. Repeated/size/REP
; prefixes and register forms re-decode before effects. Normal instructions
; pay no override flag test or reset. The selected memo contains the complete
; current segment/permission proof, including CS read or SS override rights.
%assign SEG 0
%rep 6
v2_tight_prefix_segment%+SEG:
    mov word [v2_tight_override_memo], v2_scalar_memos+SEG*2*V2_SCALAR_ENTRY_BYTES
    jmp v2_tight_prefix_memory
%assign SEG SEG+1
%endrep
v2_tight_prefix_memory:
    es lodsb
    mov cl, al
    xor ah, ah
    mov bx, ax
    test byte [v2_tight_memory_access+bx], 8
%ifdef V2_TEMPLATE_TRANSLATION
    V2_TIGHT_FALLBACK jz,2
%else
    jz v2_tight_real_segment_prefixed
%endif
    cmp al, 0a0h
    jb .modrm
    cmp al, 0a3h
    ja .modrm
    xor ch, ch
    es lodsw
    mov di, ax
    mov byte [v2_tight_memory_length], 4
    mov bp, [v2_tight_override_memo]
    jmp v2_tight_memory_preflight
.modrm:
    es lodsb
    mov ch, al
    cmp al, 0c0h
    V2_TIGHT_FALLBACK jae,3
    mov byte [v2_tight_memory_length], 3
    cmp cl, 0c6h
    jb .inc_group
    cmp cl, 0c7h
    ja .inc_group
    test ch, 38h
    V2_TIGHT_FALLBACK jnz,3
.inc_group:
    cmp cl, 0feh
    jb .test_group
    test ch, 30h
%ifdef V2_TEMPLATE_TRANSLATION
    V2_TIGHT_FALLBACK jnz,3
%else
    jnz v2_tight_prefixed_push_group
%endif
.test_group:
    cmp cl, 0f6h
    jb .ea
    cmp cl, 0f7h
    ja .ea
    test ch, 38h
    V2_TIGHT_FALLBACK jnz,3
.ea:
    xor bx, bx
    mov bl, ch
    shl bx, 1
    call word [v2_tight_ea_table+bx]
    cmp cl, 08dh
    je v2_tight_memory_lea
    mov bp, [v2_tight_override_memo]
    jmp v2_tight_memory_preflight

v2_tight_memory_start:
    mov cl, al
    es lodsb
    mov ch, al
    cmp al, 0c0h
    jae v2_tight_register_group
v2_tight_memory:
    mov byte [v2_tight_memory_length], 2
    cmp cl, 0c6h
    jb .inc_group
    cmp cl, 0c7h
    ja .inc_group
    test ch, 38h               ; MOV r/m,imm requires /0
    V2_TIGHT_FALLBACK jnz,2
.inc_group:
    cmp cl, 0feh
    jb .test_group
    test ch, 30h               ; only /0 INC and /1 DEC, not CALL/etc
    jnz v2_tight_far_group     ; excluded groups keep checked decode
.test_group:
    cmp cl, 0f6h
    jb .ea
    cmp cl, 0f7h
    ja .ea
    test ch, 38h               ; TEST /0 only
    V2_TIGHT_FALLBACK jnz,2
.ea:
    xor bx, bx
    mov bl, ch
    shl bx, 1
    call word [v2_tight_ea_table+bx]
    cmp cl, 08dh
    je v2_tight_memory_lea
v2_tight_memory_preflight:
    ; Narrow bounds carry the complete context/rights/residency proof.
    ; Provider and implicit-system entry expire them before reentry.
    xor bx, bx
    mov bl, cl
    mov al, [v2_tight_memory_access+bx]
    test al, 2
    jz .select
    test al, 4
    jz .write
    mov al, ch
    and al, 38h
    cmp al, 38h                ; immediate CMP is a read
    je .select
.write:
    V2_SCALAR_WRITE_CURRENT bp
.select:
.memo:
    sub di, [bp+SC_FIRST]
    test cl, 1
    jnz .word_end
    cmp di, [bp+SC_BYTE_END]
%if V2_SCALAR_PAGES > 1
    jae .recent
%else
    jae v2_tight_memory_miss
%endif
    jmp .span_ready
.word_end:
    cmp di, [bp+SC_WORD_END]
%if V2_SCALAR_PAGES > 1
    jae .recent
%else
    jae v2_tight_memory_miss
%endif
.span_ready:
    add di, [bp+SC_OFFSET]
    mov [v2_tight_memory_memo], bp
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    ; Functional decoder pointer only; no address/diagnostic journal.
    mov al, ch
    xor ah, ah
    and ax, 38h
    shr ax, 1
    shr ax, 1
    mov bx, ax
    test cl, 1
    jnz .word_reg
    mov bp, [v2_tight_gpr8+bx]
    mov al, [bp]
    jmp .dispatch
.word_reg:
    mov bp, [v2_tight_gpr16+bx]
    mov ax, [bp]
.dispatch:
    xor bx, bx
    mov bl, cl
    shl bx, 1
    jmp word [v2_tight_memory_table+bx]
%if V2_SCALAR_PAGES > 1
.recent:
    add di, [bp+SC_FIRST]       ; restore original wrapped address16 EA
    call v2_segment_proof_lookup
    jnc .recent_width
    cmp byte [v2_scalar_saved_active], 0
    je .resident
    xor ax, ax                 ; address16 has no high offset in the bank key
    call v2_scalar_recent
    jc .resident
.recent_width:
    sub di, [bp+SC_FIRST]
    test cl, 1
    jnz .recent_word
    cmp di, [bp+SC_BYTE_END]
    jae .restore_ea
    jmp .span_ready
.recent_word:
    cmp di, [bp+SC_WORD_END]
    jb .span_ready
.restore_ea:
    add di, [bp+SC_FIRST]
.resident:
    cmp byte [v2_cpl], 3
    jne .device_miss
    call v2_tight_user_fill_resident
    jc .device_miss
    sub di, [bp+SC_FIRST]
    jmp .span_ready
.device_miss:
%ifdef V2_FAST_VGA_STORES
    cmp byte [v2_video_store_seen], 0
    je v2_tight_memory_miss
    call v2_tight_video_resolve16
    jnc v2_tight_video_mov16
%endif
%endif
v2_tight_memory_miss:
    mov es, [v2_direct_frame]
%ifndef V2_TEMPLATE_TRANSLATION
    xor ax, ax
    mov al, [v2_tight_memory_length]
    sub si, ax
    jmp v2_tight_fallback_cursor
%else
    jmp v2_tight_to_checked
%endif

%if V2_SCALAR_PAGES > 1
; Address16 caller with no live scalar interval. Use a fully permitted and
; already accessed (and, for writes, dirty) TLB entry for normal ring-3 RAM.
; Retain the checked decoder for segment/page faults and anything that can
; allocate, update page-table memory or interact with devices.
v2_tight_user_fill_resident:
    test word [v2_cr0+2], 8000h
    jz .not_user
    push cx
    push dx
    push si
    mov al, [v2_page_system]
    or al, [v2_provider_active]
    jnz .decline
    mov bx, bp
    sub bx, v2_scalar_memos
    xor dx, dx
    test bl, V2_SCALAR_ENTRY_BYTES
    jz .read
    inc dx
.read:
%rep 6
    shr bx, 1
%endrep
    test byte [v2_segment_attributes+bx], 1
    jz .decline
    mov al, [v2_segment_access+bx]
    test dl, dl
    jz .data
    test al, 2
    jz .decline
.data:
    and al, 9ch                 ; present, normal data, expand-up
    cmp al, 90h
    jne .decline
    mov ch, bl
    shl bx, 1
    shl bx, 1
    mov si, di
    test cl, 1
    jz .limit
    inc si
    jz .decline                 ; no address16 interval can include this end
.limit:
    cmp word [v2_segment_limits+bx+2], 0
    jne .linear
    cmp si, [v2_segment_limits+bx]
    ja .decline
.linear:
    mov ax, di
    mov si, [v2_segment_bases+bx+2]
    add ax, [v2_segment_bases+bx]
    adc si, 0
    jc .decline
    mov bx, ax
    and bx, 0fffh
    test cl, 1
    jz .slot
    cmp bx, 0fffh
    je .decline
.slot:
    mov bx, si
    mov bh, bl
    mov bl, ah
    and bx, 7ff0h
%rep 3
    shr bx, 1
%endrep
    cmp [v2_tlb_tags+bx], si
    jne .decline
    mov si, [v2_tlb_page_rights+bx]
    mov dh, ch                 ; preserve the segment ordinal
    mov cx, 4800h              ; live entry with user permission
    test dl, dl
    jz .test_rights
    mov ch, 78h                ; writes also require R/W and existing D
.test_rights:
    not cx
    or cx, si
    cmp cx, -1
    jne .decline
    and si, 07ffh
    cmp si, 0a0h
    jb .ram
    cmp si, 100h
    jb .decline
.ram:
    shl si, 1
    mov bx, [v2_tlb_frames+bx]
    or bx, bx
    jz .decline
    cmp bx, [v2_physical_frames+si]
    jne .decline
    mov [v2_operand_first_frame], bx
    mov [v2_data_segment], dh
    mov [v2_operand_write], dl
    mov [v2_immediate], di
    mov word [v2_immediate+2], 0
    and ax, 0fffh
    shr si, 1
%rep 4
    ror si, 1
%endrep
    mov dx, si
    and dx, 007fh
    and si, 0f000h
    or ax, si
    mov [v2_operand_first], ax
    mov [v2_operand_first+2], dx
    mov word [v2_operand_second_count], 0
    cmp word [bp+SC_BIT], 0
    jne .publish
    mov si, bp
    call v2_scalar_save
.publish:
    call v2_scalar_publish
    or si, si
    jz .decline
    mov bp, si
    mov di, [v2_immediate]
.published:
    pop si
    pop dx
    pop cx
    mov es, [v2_direct_frame]
    clc
    ret
.decline:
    pop si
    pop dx
    pop cx
.not_user:
    stc
    ret
%endif

v2_tight_memory_moffs:
    mov cl, al
    xor ch, ch
    es lodsw
    mov di, ax
    mov byte [v2_tight_memory_length], 3
    V2_SCALAR_LAST bp,6
    jmp v2_tight_memory_preflight

; Table routes encode EA form, displacement length and defaultDS/SS. All
; arithmetic here is guest address16 wrapping, before the complete interval.
%assign EA 0
%rep 8
v2_tight_ea_%+EA:
%if EA = 0 || EA = 1 || EA = 7
    mov di, [v2_regs+12]
%elif EA = 2 || EA = 3 || EA = 6
    mov di, [v2_regs+20]
%elif EA = 4
    mov di, [v2_regs+24]
%else
    mov di, [v2_regs+28]
%endif
%if EA = 0 || EA = 2
    add di, [v2_regs+24]
%elif EA = 1 || EA = 3
    add di, [v2_regs+28]
%endif
%if EA = 2 || EA = 3 || EA = 6
    V2_SCALAR_LAST bp,4
%else
    V2_SCALAR_LAST bp,6
%endif
    jmp v2_tight_ea_displacement
%assign EA EA+1
%endrep
v2_tight_ea_direct:
    es lodsw
    mov di, ax
    V2_SCALAR_LAST bp,6
    add byte [v2_tight_memory_length], 2
    ret
v2_tight_ea_displacement:
    test ch, 0c0h
    jz .done
    es lodsb
    inc byte [v2_tight_memory_length]
    test ch, 80h
    jnz .wide
    cbw
    add di, ax
    ret
.wide:
    mov ah, [es:si]
    inc si
    inc byte [v2_tight_memory_length]
    add di, ax
.done:
    ret
v2_tight_memory_lea:
    xor bx, bx
    mov bl, ch
    and bx, 38h
    shr bx, 1
    shr bx, 1
    mov bp, [v2_tight_gpr16+bx]
    mov [bp], di
    jmp v2_tight_memory_finish

; Memory values remain in their frame. AX is only the native operation's
; source register/immediate. Select all ALU forms before priming native CF.
%macro V2_MEMORY_FRAME 0
    mov bx, [v2_tight_memory_memo]
    mov es, [bx+SC_FRAME]
%endmacro
%macro V2_MEMORY_ALU 5
%1:
    V2_MEMORY_FRAME
%if %4
%if %3 = 8
    mov al, [es:di]
    %2 byte [bp], al
%else
    mov ax, [es:di]
    %2 word [bp], ax
%endif
%else
%if %3 = 8
    %2 byte [es:di], al
%else
    %2 word [es:di], ax
%endif
%endif
%if %5
    jmp v2_tight_memory_logical_%+%4
%else
    jmp v2_tight_memory_flags_%+%4
%endif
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
; CMP's memory-destination form still uses the read-only completion tail.
%if K = 7
v2_tight_memory_alu7_8rm:
    V2_MEMORY_FRAME
    cmp byte [es:di], al
    jmp v2_tight_memory_flags_1
v2_tight_memory_alu7_16rm:
    V2_MEMORY_FRAME
    cmp word [es:di], ax
    jmp v2_tight_memory_flags_1
%else
V2_MEMORY_ALU v2_tight_memory_alu%+K%+_8rm,OPER,8,0,LOGICAL
V2_MEMORY_ALU v2_tight_memory_alu%+K%+_16rm,OPER,16,0,LOGICAL
%endif
V2_MEMORY_ALU v2_tight_memory_alu%+K%+_8reg,OPER,8,1,LOGICAL
V2_MEMORY_ALU v2_tight_memory_alu%+K%+_16reg,OPER,16,1,LOGICAL
%undef OPER
%assign K K+1
%endrep

v2_tight_memory_alu_dispatch:
    mov bl, cl
    and bx, 38h
    shr bx, 1
    shr bx, 1
    test cl, 2
    jnz .register
    test cl, 1
    jnz .mem16
    V2_MEMORY_CF_JUMP v2_tight_memory_ops8
.mem16:
    V2_MEMORY_CF_JUMP v2_tight_memory_ops16
.register:
    test cl, 1
    jnz .reg16
    V2_MEMORY_CF_JUMP v2_tight_memory_regops8
.reg16:
    V2_MEMORY_CF_JUMP v2_tight_memory_regops16

v2_tight_memory_immediate:
    call v2_tight_immediate_fetch
    cmp cl, 0c6h
    je v2_tight_memory_store8
    cmp cl, 0c7h
    je v2_tight_memory_store16
    cmp cl, 0f6h
    je v2_tight_memory_test8
    cmp cl, 0f7h
    je v2_tight_memory_test16
    mov bl, ch
    and bx, 38h
    shr bx, 1
    shr bx, 1
    test cl, 1
    jnz .word
    V2_MEMORY_CF_JUMP v2_tight_memory_ops8
.word:
    V2_MEMORY_CF_JUMP v2_tight_memory_ops16
v2_tight_immediate_fetch:
    es lodsb
    inc byte [v2_tight_memory_length]
    cmp cl, 083h
    je .signed
    test cl, 1
    jz .decoded
    mov ah, [es:si]
    inc si
    inc byte [v2_tight_memory_length]
    jmp .decoded
.signed:
    cbw
.decoded:
    ret
v2_tight_memory_test8:
    V2_MEMORY_FRAME
    test byte [es:di], al
    jmp v2_tight_memory_logical_1
v2_tight_memory_test16:
    V2_MEMORY_FRAME
    test word [es:di], ax
    jmp v2_tight_memory_logical_1
%ifdef V2_FAST_VGA_STORES
; Only plain stores may borrow the device interval. Never publish one into
; the ordinary write memos, which also serve read-modify-write instructions.
v2_tight_video_resolve16:
    mov al, cl
    and al, 0feh
    cmp al, 88h
    je .try
    cmp al, 0a2h
    je .try
    cmp al, 0c6h
    jne v2_tight_video_pointer16.decline
.try:
    mov bx, bp
    sub bx, v2_scalar_memos
    cmp bx, 12*V2_SCALAR_ENTRY_BYTES
    jae .saved
%rep 6
    shr bx, 1
%endrep
    jmp v2_tight_video_pointer16
.saved:
    mov bx, [bp+SC_OWNER]
    test bx, bx
    jz v2_tight_video_pointer16.decline
    mov bx, [bx+36]             ; current pointer slot for the saved proof
    sub bx, v2_scalar_current
    shr bx, 1
    shr bx, 1
v2_tight_video_pointer16:
    push di
    push cx
    push dx
    push si
    xor dx, dx
    and cx, 1
    inc cx
    mov ax, di
    call v2_video_store_pointer
    pop si
    pop dx
    pop cx
    jc .restore
    pop ax
    ret
.restore:
    pop di
.decline:
    stc
    ret

v2_tight_video_mov16:
    cmp cl, 0c6h
    jb .register
    call v2_tight_immediate_fetch
    jmp .value
.register:
    mov bl, ch
    and bx, 38h
    shr bx, 1
    shr bx, 1
    test cl, 1
    jnz .word
    mov bp, [v2_tight_gpr8+bx]
    mov al, [bp]
    jmp .value
.word:
    mov bp, [v2_tight_gpr16+bx]
    mov ax, [bp]
.value:
    mov es, [v2_bulk_video_interval+SC_FRAME]
    test cl, 1
    jnz .wide
    mov [es:di], al
    jmp v2_tight_video_written
.wide:
    mov [es:di], ax
    jmp v2_tight_video_written
%endif
v2_tight_memory_store8:
    V2_MEMORY_FRAME
    mov [es:di], al
    jmp v2_tight_memory_written
v2_tight_memory_store16:
    V2_MEMORY_FRAME
    mov [es:di], ax
    jmp v2_tight_memory_written
v2_tight_memory_load8:
    V2_MEMORY_FRAME
    mov al, [es:di]
    mov [bp], al
    jmp v2_tight_memory_finish
v2_tight_memory_load16:
    V2_MEMORY_FRAME
    mov ax, [es:di]
    mov [bp], ax
    jmp v2_tight_memory_finish
v2_tight_memory_xchg8:
    V2_MEMORY_FRAME
    xchg al, [es:di]
    mov [bp], al
    jmp v2_tight_memory_written
v2_tight_memory_xchg16:
    V2_MEMORY_FRAME
    xchg ax, [es:di]
    mov [bp], ax
    jmp v2_tight_memory_written
v2_tight_memory_incdec:
    V2_MEMORY_FRAME
    test ch, 8
    jnz .decrement
    test cl, 1
    jnz .inc16
    inc byte [es:di]
    jmp .flags
.inc16:
    inc word [es:di]
    jmp .flags
.decrement:
    test cl, 1
    jnz .dec16
    dec byte [es:di]
    jmp .flags
.dec16:
    dec word [es:di]
.flags:
    V2_TIGHT_FLAGS 2
    jmp v2_tight_memory_written
v2_tight_memory_flags_0:
    V2_TIGHT_FLAGS 0
    jmp v2_tight_memory_written
v2_tight_memory_flags_1:
    V2_TIGHT_FLAGS 0
    jmp v2_tight_memory_finish
v2_tight_memory_logical_0:
    V2_TIGHT_FLAGS 1
    jmp v2_tight_memory_written
v2_tight_memory_logical_1:
    V2_TIGHT_FLAGS 1
    jmp v2_tight_memory_finish
%macro V2_TIGHT_WRITTEN 2-3 0
%if %3
    mov bx, v2_bulk_video_interval
%else
    mov bx, [v2_tight_memory_memo]
    mov bp, [bx+SC_REFERENCE]
    mov byte [bp+v2_frame_dirty-v2_frame_reference], 1
%endif
    mov bp, [bx+SC_CODE_PAGE]
    ; A retained bank must see writes even after an unrelated store cleared
    ; the low code-valid bit. The high tag intentionally keeps this hook live.
    cmp byte [v2_has_code+bp], 0
    je %1
    ; Cold code-alias effects use the existing ordered publication hook.
    push dx
    push si
    push cx
%ifdef V2_TEMPLATE_TRANSLATION
    mov [v2_eip], dx
%else
    mov bp, si
%if %2=0
    xor ax, ax
    mov al, [v2_tight_memory_length]
    sub bp, ax
%else
    sub bp, %2
%endif
    mov [v2_instruction_start], bp
    push si
    mov si, bp
%ifdef V2_FLAT32_SEGMENT
    V2_FLAT32_CALL v2_tight_publish_cursor
%else
    call v2_tight_publish_cursor ; cold write epoch,not hot provenance
%endif
    pop si
    mov bp, si
%ifdef V2_FLAT32_SEGMENT
    V2_FLAT32_CALL v2_tight_flush_interval
%else
    call v2_tight_flush_interval ; current operation has NOT retired yet
%endif
%endif
    mov ax, [bx+SC_PHYSICAL]
    add ax, di
    mov dx, [bx+SC_PHYSICAL+2]
%ifdef V2_FLAT32_SEGMENT
    V2_FLAT32_CALL v2_operand_written
%else
    call v2_operand_written
%endif
    pop cx
    pop si
    pop dx
    jmp %1
%endmacro
%ifdef V2_FAST_VGA_STORES
v2_tight_video_written:
    V2_TIGHT_WRITTEN v2_tight_memory_finish,0,1
%endif
v2_tight_memory_written:
    V2_TIGHT_WRITTEN v2_tight_memory_finish,0
v2_tight_memory_finish:
    mov es, [v2_direct_frame]
%ifdef V2_TEMPLATE_TRANSLATION
    xor ax, ax
    mov al, [v2_tight_memory_length]
    add dx, ax
    jnc .retire
    inc word [v2_eip+2]
    V2_CODE_INVALID
    mov si, 0ffffh
.retire:
%endif
v2_tight_retire_1000:
%ifdef V2_TEMPLATE_TRANSLATION
    jmp v2_tight_commit
%else
%ifdef V2_SINGLE_STEP
    jmp v2_tight_commit
%else
    V2_TIGHT_TAIL 1000
%endif
%endif

; Register forms do not enter an operand helper or a memory memo. These
; were the dominant group-immediate fallbacks in the actual DIR profile.
v2_tight_register_group:
    mov byte [v2_tight_memory_length], 2
    cmp cl, 08dh
    V2_TIGHT_FALLBACK je,2
    cmp cl, 0c6h
    jb .inc_check
    cmp cl, 0c7h
    ja .inc_check
    test ch, 38h
    V2_TIGHT_FALLBACK jnz,2
.inc_check:
    cmp cl, 0feh
    jb .test_check
    test ch, 30h
    V2_TIGHT_FALLBACK jnz,2
.test_check:
    cmp cl, 0f6h
    jb .register
    cmp cl, 0f7h
    ja .register
    test ch, 38h
    V2_TIGHT_FALLBACK jnz,2
.register:
    xor bx, bx
    mov bl, ch
    and bx, 7
    shl bx, 1
    test cl, 1
    jnz .word
    mov bp, [v2_tight_gpr8+bx]
    jmp .dispatch
.word:
    mov bp, [v2_tight_gpr16+bx]
.dispatch:
    xor bx, bx
    mov bl, cl
    shl bx, 1
    jmp word [v2_tight_register_table+bx]
v2_tight_register_immediate:
    call v2_tight_immediate_fetch
    cmp cl, 0c6h
    je .mov8
    cmp cl, 0c7h
    je .mov16
    cmp cl, 0f6h
    je .test8
    cmp cl, 0f7h
    je .test16
    xor bx, bx
    mov bl, ch
    and bx, 38h
    shr bx, 1
    shr bx, 1
    test cl, 1
    jnz .word
    V2_MEMORY_CF_JUMP v2_tight_register_ops8
.word:
    V2_MEMORY_CF_JUMP v2_tight_register_ops16
.mov8:
    mov [bp], al
    jmp v2_tight_memory_finish
.mov16:
    mov [bp], ax
    jmp v2_tight_memory_finish
.test8:
    test [bp], al
    jmp v2_tight_memory_logical_1
.test16:
    test [bp], ax
    jmp v2_tight_memory_logical_1
v2_tight_register_test_xchg:
    xor bx, bx
    mov bl, ch
    and bx, 38h
    shr bx, 1
    shr bx, 1
    test cl, 1
    jnz .word
    mov di, [v2_tight_gpr8+bx]
    mov al, [di]
    test cl, 2
    jnz .xchg8
    test [bp], al
    jmp v2_tight_memory_logical_1
.xchg8:
    xchg al, [bp]
    mov [di], al
    jmp v2_tight_memory_finish
.word:
    mov di, [v2_tight_gpr16+bx]
    mov ax, [di]
    test cl, 2
    jnz .xchg16
    test [bp], ax
    jmp v2_tight_memory_logical_1
.xchg16:
    xchg ax, [bp]
    mov [di], ax
    jmp v2_tight_memory_finish
v2_tight_register_incdec:
    test ch, 8
    jnz .decrement
    test cl, 1
    jnz .inc16
    inc byte [bp]
    jmp .flags
.inc16:
    inc word [bp]
    jmp .flags
.decrement:
    test cl, 1
    jnz .dec16
    dec byte [bp]
    jmp .flags
.dec16:
    dec word [bp]
.flags:
    V2_TIGHT_FLAGS 2
    jmp v2_tight_memory_finish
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
v2_tight_register_alu%+K%+_8:
    OPER byte [bp], al
%if K = 1 || K = 4 || K = 6
    jmp v2_tight_memory_logical_1
%else
    jmp v2_tight_memory_flags_1
%endif
v2_tight_register_alu%+K%+_16:
    OPER word [bp], ax
%if K = 1 || K = 4 || K = 6
    jmp v2_tight_memory_logical_1
%else
    jmp v2_tight_memory_flags_1
%endif
%undef OPER
%assign K K+1
%endrep

section .data
v2_tight_memory_access:
%assign OP 0
%rep 256
%assign ACCESS 0
%if V2_FAST_SHIFTS && (OP = 0c0h || OP = 0c1h || (OP >= 0d0h && OP <= 0d3h))
%assign ACCESS 2
%elif (OP < 038h && (OP & 7) < 2) || OP = 086h || OP = 087h || OP = 088h || OP = 089h || OP = 0a2h || OP = 0a3h || OP = 0c6h || OP = 0c7h || OP = 0feh || OP = 0ffh
%assign ACCESS 2
%elif OP = 080h || OP = 081h || OP = 083h
%assign ACCESS 6
%endif
%if (OP < 040h && (OP & 7) < 4) || (OP >= 080h && OP <= 08bh && OP != 082h) || OP = 08dh || (OP >= 0a0h && OP <= 0a3h) || OP = 0c6h || OP = 0c7h || OP = 0f6h || OP = 0f7h || OP = 0feh || OP = 0ffh
%assign ACCESS ACCESS | 8
%endif
    db ACCESS
%assign OP OP+1
%endrep
v2_tight_ea_table:
%assign MR 0
%rep 256
%if MR >= 0c0h
    dw v2_tight_ea_direct        ; register forms never reach the table
%elif (MR & 0c7h) = 6
    dw v2_tight_ea_direct
%else
%assign EA MR & 7
    dw v2_tight_ea_%+EA
%endif
%assign MR MR+1
%endrep
v2_tight_memory_table:
%assign OP 0
%rep 256
%if V2_FAST_SHIFTS && (OP = 0c0h || OP = 0c1h || (OP >= 0d0h && OP <= 0d3h))
    dw v2_tight_shift_memory_ready
%elif OP < 040h && (OP & 7) < 4
    dw v2_tight_memory_alu_dispatch
%elif OP = 080h || OP = 081h || OP = 083h || OP = 0c6h || OP = 0c7h || OP = 0f6h || OP = 0f7h
    dw v2_tight_memory_immediate
%elif OP = 084h
    dw v2_tight_memory_test8
%elif OP = 085h
    dw v2_tight_memory_test16
%elif OP = 086h
    dw v2_tight_memory_xchg8
%elif OP = 087h
    dw v2_tight_memory_xchg16
%elif OP = 088h
    dw v2_tight_memory_store8
%elif OP = 089h
    dw v2_tight_memory_store16
%elif OP = 08ah
    dw v2_tight_memory_load8
%elif OP = 08bh
    dw v2_tight_memory_load16
%elif OP = 0a0h
    dw v2_tight_memory_load8
%elif OP = 0a1h
    dw v2_tight_memory_load16
%elif OP = 0a2h
    dw v2_tight_memory_store8
%elif OP = 0a3h
    dw v2_tight_memory_store16
%elif OP = 0feh || OP = 0ffh
    dw v2_tight_memory_incdec
%else
    dw v2_tight_memory_miss
%endif
%assign OP OP+1
%endrep
v2_tight_register_table:
%assign OP 0
%rep 256
%if OP = 080h || OP = 081h || OP = 083h || OP = 0c6h || OP = 0c7h || OP = 0f6h || OP = 0f7h
    dw v2_tight_register_immediate
%elif OP >= 084h && OP <= 087h
    dw v2_tight_register_test_xchg
%elif OP = 0feh || OP = 0ffh
    dw v2_tight_register_incdec
%else
%ifdef V2_TEMPLATE_TRANSLATION
    dw v2_tight_to_checked
%else
    dw v2_tight_to_checked_2
%endif
%endif
%assign OP OP+1
%endrep
v2_tight_register_ops8:
%assign K 0
%rep 8
    dw v2_tight_register_alu%+K%+_8
%assign K K+1
%endrep
v2_tight_register_ops16:
%assign K 0
%rep 8
    dw v2_tight_register_alu%+K%+_16
%assign K K+1
%endrep
v2_tight_memory_ops8:
%assign K 0
%rep 8
    dw v2_tight_memory_alu%+K%+_8rm
%assign K K+1
%endrep
v2_tight_memory_ops16:
%assign K 0
%rep 8
    dw v2_tight_memory_alu%+K%+_16rm
%assign K K+1
%endrep
v2_tight_memory_regops8:
%assign K 0
%rep 8
    dw v2_tight_memory_alu%+K%+_8reg
%assign K K+1
%endrep
v2_tight_memory_regops16:
%assign K 0
%rep 8
    dw v2_tight_memory_alu%+K%+_16reg
%assign K K+1
%endrep
section .bss
v2_tight_override_memo resw 1
v2_tight_memory_memo resw 1
v2_tight_memory_length resb 1
