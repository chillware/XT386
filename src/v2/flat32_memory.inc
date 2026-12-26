; CS32 scalar operands. DX=countdown, ES:SI=code.
; Full32 EA/SIB/default-segment decoding is scratch only. A complete scalar
; memo hit proves rights, limit, page, D-bit and residency before execution.
; Misses rewind to the FIRST opcode; no guest access or flags change occurred.
section .text
%macro V2_K32_CURRENT_SLOT 1
%if V2_SCALAR_PAGES > 1
    mov word [v2_flat32_memory_segment], v2_scalar_current+%1*2
%else
    mov word [v2_flat32_memory_segment], v2_scalar_banks+%1*V2_SCALAR_META_BYTES
%endif
%endmacro

; Internal decoded tags outside the ordinary scalar opcode subset. Odd tags
; use the existing four-byte interval proof. Word forms require only two
; bytes, but decline when that stronger proof fails. Bit 1 selects a read.
%define V2_KMEM_WORD_STORE 091h
%define V2_KMEM_WORD_LOAD  093h
%define V2_KMEM_WORD_CMP16 097h
%define V2_KMEM_WORD_CMP8  09bh
%define V2_KMEM_BIT_WRITE  09dh
%define V2_KMEM_BIT_READ   09fh
%define V2_KMEM_WORD_ALU   0a7h

v2_flat32_word_memory:
    mov [v2_flat32_memory_start], si
    dec word [v2_flat32_memory_start]
    es lodsb
    cmp al, 0a3h
    je .absolute_store
    cmp al, 0a1h
    je .absolute_load
    mov cl, V2_KMEM_WORD_STORE
    cmp al, 089h
    je .move
    mov cl, V2_KMEM_WORD_LOAD
    cmp al, 08bh
    je .move
    mov cl, V2_KMEM_WORD_CMP16
    cmp al, 081h
    je .compare
    mov cl, V2_KMEM_WORD_CMP8
    cmp al, 083h
    jne .additional
.compare:
    es lodsb
    mov ch, al
    and al, 038h
    cmp al, 038h               ; Only /7 selects CMP.
    jne v2_flat32_memory_decoded.miss
    cmp ch, 0c0h
    jae .compare_register
    jmp .memory
.compare_register:
    mov bl, ch
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    cmp cl, V2_KMEM_WORD_CMP8
    jne .compare_imm16
    es lodsb
    cbw
    jmp .compare_value
.compare_accumulator:
    mov bp, v2_regs
.compare_imm16:
    es lodsw
.compare_value:
    cmp [bp], ax
    jmp v2_flat32_scalar_flags
.move:
    es lodsb
    mov ch, al
.memory:
    cmp ch, 0c0h
    jae v2_flat32_memory_decoded.miss
    jmp v2_flat32_memory_decoded.ea
.additional:
    cmp al, 0adh
    je v2_flat32_lodsw
    cmp al, 0abh
    je v2_flat32_stosw
    cmp al, 3dh
    je .compare_accumulator
    cmp al, 2bh
    je .word_alu
    cmp al, 39h
    je .word_alu
    cmp al, 3bh
    je .word_alu
    dec si                      ; let the prefix decoder see the next byte
    mov al, 66h
    jmp v2_flat32_form_prefix
.word_alu:
    mov [v2_flat32_form_opcode], al
    mov cl, V2_KMEM_WORD_ALU
    jmp .move
.absolute_store:
    mov cl, V2_KMEM_WORD_STORE
    jmp .absolute
.absolute_load:
    mov cl, V2_KMEM_WORD_LOAD
.absolute:
    xor ch, ch
    V2_K32_CURRENT_SLOT 6
    jmp v2_flat32_memory_decoded.absolute

v2_flat32_bit_memory:
    mov [v2_flat32_memory_start], si
    sub word [v2_flat32_memory_start], 2
    es lodsb
    mov ch, al
    cmp al, 0c0h
    jae v2_flat32_memory_decoded.miss
    and al, 038h
    cmp al, 020h               ; /0..3 and /7 stay checked.
    jb v2_flat32_memory_decoded.miss
    cmp al, 038h
    je v2_flat32_memory_decoded.miss
    mov cl, V2_KMEM_BIT_READ
    cmp al, 020h
    je v2_flat32_memory_decoded.ea
    mov cl, V2_KMEM_BIT_WRITE
    jmp v2_flat32_memory_decoded.ea

; BT with a register index addresses a signed bit string. Decode the
; base and default segment, then prove the adjusted dword in that segment.
v2_flat32_bit_string:
    es lodsb
    cmp al, 0c0h
    jae v2_flat32_memory_decoded.miss
    mov ch, al
    call v2_flat32_form_ea
    push bx
    xor bx, bx
    mov bl, ch
    and bl, 38h
    shr bx, 1
    mov bp, [v2_regs+bx]
    mov cx, bp
    mov [v2_bit_index], cl
    mov cx, [v2_regs+bx+2]
%rep 3
    sar cx, 1
    rcr bp, 1
%endrep
    and bp, 0fffch
    add di, bp
    adc ax, cx
    pop bx
    mov cl, 0e3h                 ; four-byte read, with the form action below
    mov word [v2_flat32_form_action], .test
    jmp v2_flat32_form_segment
.test:
    mov al, [v2_bit_index]
    mov cl, V2_KMEM_BIT_READ
    jmp v2_flat32_bit_memory_ready.bit

v2_flat32_byte_memory:
    mov cl, al
    mov [v2_flat32_memory_start], si
    dec word [v2_flat32_memory_start]
    cmp al, 0a0h
    jb .modrm
    cmp al, 0a3h
    jbe v2_flat32_memory_decoded.moffs
.modrm:
    es lodsb
    cmp al, 0c0h
    jae v2_flat32_scalar_register
v2_flat32_memory_decoded:
    mov ch, al
    mov [v2_flat32_memory_start], si
    sub word [v2_flat32_memory_start], 2
    mov bl, cl
    and bl, 0feh
    cmp bl, 0c6h
    je .group_zero
    cmp bl, 0f6h
    jne .ea
.group_zero:
    test ch, 38h
    jnz .miss
.ea:
    xor bx, bx
    mov bl, ch
    shl bx, 1
    jmp word [cs:v2_flat32_memory_ea+bx]
.direct_modrm:
    V2_K32_CURRENT_SLOT 6
    jmp .absolute
.moffs:
    mov cl, al
    and cl, 3
    add cl, 88h                 ; A0/A1 store-dir normalization needs inversion
    xor cl, 2                  ; A0/A1 read, A2/A3 write
    xor ch, ch
    V2_K32_CURRENT_SLOT 6
.absolute:
    es lodsw
    mov di, ax
    es lodsw
    jmp .ready_ea
.sib:
    V2_K32_CURRENT_SLOT 6
    es lodsb
    mov [v2_flat32_memory_sib], al
    mov bl, al
    and bx, 38h
    cmp bl, 20h
    je .no_index
    shr bx, 1
    shr bx, 1
    mov bp, [v2_tight_gpr16+bx]
    mov di, [bp]
    mov ax, [bp+2]
    push cx
    mov cl, [v2_flat32_memory_sib]
    mov ch, cl
    and ch, 0c0h
    jz .scaled
.scale:
    shl di, 1
    rcl ax, 1
    sub ch, 40h
    jnz .scale
.scaled:
    pop cx
    jmp .sib_base
.no_index:
    xor di, di
    xor ax, ax
.sib_base:
    mov bl, [v2_flat32_memory_sib]
    and bx, 7
    cmp bl, 5
    jne .sib_has_base
    test ch, 0c0h
    jz .disp32
.sib_has_base:
    cmp bl, 4
    je .ss_base
    cmp bl, 5
    jne .sib_ds
.ss_base:
    V2_K32_CURRENT_SLOT 4
.sib_ds:
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    add di, [bp]
    adc ax, [bp+2]
.displacement:
    test ch, 0c0h
    jz .ready_ea
    test ch, 80h
    jnz .disp32
.disp8:
    mov bp, ax
    es lodsb
    cbw
    xor bx, bx
    test ax, 8000h
    jz .disp8_positive
    dec bx
.disp8_positive:
    add di, ax
    mov ax, bp
    adc ax, bx
    jmp .ready_ea
.disp32:
    mov bp, ax
    es lodsw
    add di, ax
    es lodsw
    adc ax, bp
.ready_ea:
    ; Select read versus write proof BEFORE touching the operand.
    mov bp, [v2_flat32_memory_segment]
    xor bx, bx
    mov bl, cl
    mov bl, [cs:v2_flat32_memory_access+bx]
    test bl, 2
    jz .fixed_access
    mov bl, ch
    and bl, 38h
    cmp bl, 38h
    je .select
    jmp .write_proof
.fixed_access:
    test bl, 1
    jz .select
.write_proof:
%if V2_SCALAR_PAGES > 1
    add bp, 2
%else
    add bp, V2_SCALAR_META_BYTES
%endif
.select:
%if V2_SCALAR_PAGES > 1
    mov bp, [bp]
%endif
.proof:
    cmp word [bp+SC_FRAME], 0
%if V2_SCALAR_PAGES > 1
    je .recent
%else
    je .miss
%endif
    mov bx, di
    sub bx, [bp+SC_FIRST]
    sbb ax, [bp+SC_FIRST+2]
%if V2_SCALAR_PAGES > 1
    jnz .restore_recent
%else
    jnz .miss
%endif
    test cl, 1
    jz .byte_end
    add bx, 3
%if V2_SCALAR_PAGES > 1
    jc .restore_recent
%else
    jc .miss
%endif
.byte_end:
    cmp bx, [bp+SC_SPAN]
%if V2_SCALAR_PAGES > 1
    ja .restore_recent
%else
    ja .miss
%endif
    test cl, 1
    jz .offset
    sub bx, 3
.offset:
    add bx, [bp+SC_OFFSET]
    mov di, bx
.frame_ready:
    mov [v2_tight_memory_memo], bp
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
.decode_source:
    mov ax, si
    sub ax, [v2_flat32_memory_start]
    mov [v2_tight_memory_length], al
    mov bl, ch
    and bx, 38h
    shr bx, 1
    shr bx, 1
    test cl, 1
    jnz v2_flat32_memory_dword
    mov bp, [v2_tight_gpr8+bx]
    mov al, [bp]
    xor bx, bx
    mov bl, cl
    shl bx, 1
    jmp word [cs:v2_flat32_memory_byte_op+bx]
.memory_operand:
    mov bl, cl
    and bx, 38h
    shr bx, 1
    shr bx, 1
    V2_MEMORY_CF_JUMP v2_flat32_memory_ops
.register:
    mov bl, cl
    and bx, 38h
    shr bx, 1
    shr bx, 1
    V2_MEMORY_CF_JUMP v2_flat32_memory_regops
.immediate:
    mov bl, ch
    and bx, 38h
    shr bx, 1
    shr bx, 1
    es lodsb
    inc byte [v2_tight_memory_length]
    V2_MEMORY_CF_JUMP v2_flat32_memory_ops
.immediate_store:
    es lodsb
    inc byte [v2_tight_memory_length]
    jmp v2_flat32_memory_store
.immediate_test:
    es lodsb
    inc byte [v2_tight_memory_length]
    jmp v2_flat32_memory_test
%if V2_SCALAR_PAGES > 1
.restore_recent:
    ; Invert the high subtraction while FIRST still belongs to this proof.
    mov bx, di
    sub bx, [bp+SC_FIRST]
    adc ax, [bp+SC_FIRST+2]
.recent:
    cmp byte [v2_scalar_saved_active], 0
    je .resident_miss
    V2_FLAT32_CALL v2_scalar_recent_flat32
    jc .resident_miss
    cmp word [bp+SC_FRAME], 0
    je .resident_miss
    mov bx, di
    sub bx, [bp+SC_FIRST]
    sbb ax, [bp+SC_FIRST+2]
    jnz .restore_resident
    test cl, 1
    jz .recent_end
    add bx, 3
    jc .restore_resident
.recent_end:
    cmp bx, [bp+SC_SPAN]
    ja .restore_resident
    test cl, 1
    jz .offset
    sub bx, 3
    jmp .offset
.restore_resident:
    mov bx, di
    sub bx, [bp+SC_FIRST]
    adc ax, [bp+SC_FIRST+2]
.resident_miss:
%ifdef V2_FAST_VGA_STORES
    cmp byte [v2_video_store_seen], 0
    je .ordinary_miss
    call v2_flat32_video_pointer
    jc .ordinary_miss
    mov word [v2_tight_memory_memo], v2_bulk_video_interval
    jmp .decode_source
.ordinary_miss:
%endif
    call v2_flat32_fill_resident
    jc .miss
    jmp .frame_ready
%endif
.miss:
    mov si, [v2_flat32_memory_start]
    mov es, [v2_direct_frame]
    jmp v2_flat32_jump_v2_tight_fallback_cursor

; The memory dispatch also owns these unprefixed register encodings.
; CL retains the opcode and AL the ModR/M. ES:SI and DX stay in the lane.
v2_flat32_scalar_register:
    cmp cl, 0c6h
    jb .width
    test al, 38h                 ; C6/C7 require /0, even for a register.
    jnz v2_flat32_memory_decoded.miss
.width:
    mov bx, ax
    test cl, 1
    jnz .dword
    shl bx, 1
    mov bp, [v2_tight_modrm_rm8+bx]
    mov di, [v2_tight_modrm_reg8+bx]
    cmp cl, 80h
    jb .binary
    je .immediate
    cmp cl, 84h
    je .test8
    cmp cl, 0c6h
    je .mov_imm8
    test cl, 2
    jz .mov8
    xchg bp, di
.mov8:
    mov al, [di]
    jmp .store8
.mov_imm8:
    es lodsb
.store8:
    mov [bp], al
    jmp v2_tight_retire_2100
.test8:
    mov al, [di]
    test [bp], al
    jmp v2_flat32_scalar_logical
.binary:
    test cl, 2
    jz .direction
    xchg bp, di
.direction:
    mov al, [di]
    mov bl, cl
    jmp .operation
.immediate:
    mov bl, al
    es lodsb
.operation:
    and bx, 38h
    shr bx, 1
    shr bx, 1
    V2_MEMORY_CF_JUMP v2_flat32_scalar_alu8
.dword:
    and bx, 7
    shl bx, 1
    mov bp, [v2_tight_gpr16+bx]
    cmp cl, 0c7h
    je v2_flat32_mov_immediate.store
    and ax, 38h
    shr ax, 1
    shr ax, 1
    mov bx, ax
    mov di, [v2_tight_gpr16+bx]
    mov ax, [di]
    cmp cl, 85h
    je .test32
    mov cx, [di+2]
    xchg ax, [bp]
    xchg cx, [bp+2]
    mov [di], ax
    mov [di+2], cx
    jmp v2_tight_retire_2100
.test32:
    mov [v2_immediate], ax
    mov ax, [di+2]
    mov [v2_immediate+2], ax
    jmp v2_flat32_test_register

%macro V2_FLAT32_SCALAR_ALU8 3
v2_flat32_scalar_alu8_%1:
    %2 byte [bp], al
    jmp %3
%endmacro
V2_FLAT32_SCALAR_ALU8 0,add,v2_flat32_scalar_flags
V2_FLAT32_SCALAR_ALU8 1,or,v2_flat32_scalar_logical
V2_FLAT32_SCALAR_ALU8 2,adc,v2_flat32_scalar_flags
V2_FLAT32_SCALAR_ALU8 3,sbb,v2_flat32_scalar_flags
V2_FLAT32_SCALAR_ALU8 4,and,v2_flat32_scalar_logical
V2_FLAT32_SCALAR_ALU8 5,sub,v2_flat32_scalar_flags
V2_FLAT32_SCALAR_ALU8 6,xor,v2_flat32_scalar_logical
V2_FLAT32_SCALAR_ALU8 7,cmp,v2_flat32_scalar_flags
%unmacro V2_FLAT32_SCALAR_ALU8 3
v2_flat32_scalar_logical:
    V2_TIGHT_FLAGS 1
    jmp v2_tight_retire_2100
v2_flat32_scalar_flags:
    V2_TIGHT_FLAGS 0
    jmp v2_tight_retire_2100

section .data
v2_flat32_scalar_alu8:
%assign K 0
%rep 8
    dw v2_flat32_scalar_alu8_%+K
%assign K K+1
%endrep
section .text

%if V2_SCALAR_PAGES > 1
%ifdef V2_FAST_VGA_STORES
v2_flat32_video_pointer:
    mov bl, cl
    and bl, 0feh
    cmp bl, 88h
    je .try
    cmp bl, 0c6h
    jne .decline
.try:
    push di
    push ax
    push cx
    push dx
    push si
    mov bx, [v2_flat32_memory_segment]
    sub bx, v2_scalar_current
    shr bx, 1
    shr bx, 1
    mov dx, ax
    mov ax, di
    and cx, 1
    jz .byte
    mov cx, 3
.byte:
    inc cx
    V2_FLAT32_CALL v2_video_store_pointer
    pop si
    pop dx
    pop cx
    pop ax
    jc .restore
    pop bx
    ret
.restore:
    pop di
.decline:
    stc
    ret
%endif
%endif

%if V2_SCALAR_PAGES > 1
; Already decoded scalar at AX:DI. Only a proven base-zero data segment with
; a current TLB proof and owned RAM frame may use this path. The completed
; walk supplied A, and writes also require its D proof. No walk, provider,
; device or guest-byte effect happens here. Decline to the first opcode.
; Return the common scalar proof in BP and its native offset in DI. Keep
; opcode/ModRM CX, countdown DX and code SI/ES live across publication.
v2_flat32_fill_resident:
    push cx
    push dx
    push si
    test word [v2_cr0+2], 8000h
    jz .decline
    mov ch, [v2_page_system]
    or ch, [v2_provider_active]
    jnz .decline
    mov bx, di
    and bx, 0fffh
    test cl, 1
    jz .single_page
    cmp bx, 0ffch
    ja .decline
.single_page:
    mov si, bp
    sub si, v2_scalar_memos
    cmp si, 12*V2_SCALAR_ENTRY_BYTES
    jb .slot_index
    mov si, [bp+SC_OWNER]
    sub si, v2_scalar_banks
    shr si, 1                   ; bank metadata is twice the entry stride
.slot_index:
    xor dx, dx
    test si, V2_SCALAR_ENTRY_BYTES
    jz .read
    inc dx
.read:
    mov bx, si
    mov cl, 6                   ; two 32-byte proof slots per segment
    shr bx, cl
    cmp bx, 5
    ja .decline
    test byte [v2_segment_attributes+bx], 1
    jz .decline
    mov ch, [v2_segment_access+bx]
    test dx, dx
    jz .normal_data
    test ch, 2
    jz .decline
.normal_data:
    and ch, 9ch                 ; present S=1 data, preserve direction
    cmp ch, 94h
    jne .upward
    test byte [v2_segment_attributes+bx], 40h
    jz .decline                 ; only the checked route handles B=0 here
    jmp .base
.upward:
    cmp ch, 90h
    jne .decline
.base:
    mov cl, bl                  ; remember the segment ordinal for publish
    shl bx, 1
    shl bx, 1
    mov si, [v2_segment_bases+bx]
    or si, [v2_segment_bases+bx+2]
    jnz .decline
    cmp ch, 94h
    je .tlb                     ; scalar_publish proves the whole page > limit
    mov si, [v2_segment_limits+bx]
    and si, [v2_segment_limits+bx+2]
    cmp si, 0ffffh
    jne .decline
.tlb:
    mov bx, di
    mov bl, bh
    mov bh, al
    and bl, 0f0h
    and bh, 7fh
%rep 3
    shr bx, 1
%endrep
    cmp [v2_tlb_tags+bx], ax
    jne .decline
    mov si, [v2_tlb_page_rights+bx]
    cmp byte [v2_cpl], 3
    jne .present
    test si, 0800h              ; effective user bit from the existing walk
    jz .decline
    test dl, dl
    jz .present
    test si, 1000h              ; effective R/W, with D checked below
    jz .decline
.present:
    test si, 4000h
    jz .decline
    test dx, dx
    jz .physical
    test si, 2000h
    jz .decline
.physical:
    and si, 07ffh
    cmp si, 0a0h
    jb .ram
    cmp si, 100h                ; leave video and firmware to the checked path
    jb .decline
.ram:
    shl si, 1
    mov bx, [v2_tlb_frames+bx]
    or bx, bx
    jz .decline
    cmp bx, [v2_physical_frames+si]
    jne .decline
    mov [v2_operand_first_frame], bx
    mov [v2_data_segment], cl
    mov [v2_operand_write], dl
    mov [v2_immediate], di
    mov [v2_immediate+2], ax
    shr si, 1
    mov ax, si
%rep 4
    ror ax, 1
%endrep
    mov dx, ax
    and dx, 007fh
    and ax, 0f000h
    and di, 0fffh
    or ax, di
    mov [v2_operand_first], ax
    mov [v2_operand_first+2], dx
    mov word [v2_operand_second_count], 0
    ; Keep the displacement policy used by the checked scalar publisher.
    ; A copied proof with SC_BIT already has a saved entry.
    cmp word [bp+SC_BIT], 0
    jne .publish
    mov si, bp
    V2_FLAT32_CALL v2_scalar_save
.publish:
    V2_FLAT32_CALL v2_scalar_publish
    or si, si
    jz .decline
.published:
    mov bp, si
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
    stc
    ret
%endif

%macro V2_FLAT32_BYTE_ALU 4
%1:
    V2_MEMORY_FRAME
%if %3
    mov al, [es:di]
    %2 byte [bp], al
%else
    %2 byte [es:di], al
%endif
%if %4
    V2_TIGHT_FLAGS 1
%else
    V2_TIGHT_FLAGS 0
%endif
%if %3
    jmp v2_flat32_memory_finish
%elifidni %2,cmp
    jmp v2_flat32_memory_finish
%else
    jmp v2_flat32_memory_written
%endif
%endmacro
%assign K 0
%rep 8
%if K=0
%define OP add
%elif K=1
%define OP or
%elif K=2
%define OP adc
%elif K=3
%define OP sbb
%elif K=4
%define OP and
%elif K=5
%define OP sub
%elif K=6
%define OP xor
%else
%define OP cmp
%endif
V2_FLAT32_BYTE_ALU v2_flat32_memory_op%+K,OP,0,(K=1 || K=4 || K=6)
V2_FLAT32_BYTE_ALU v2_flat32_memory_regop%+K,OP,1,(K=1 || K=4 || K=6)
%undef OP
%assign K K+1
%endrep
; A dword hit proves the complete four-byte interval before any read/store.
; Crossed intervals return to the ordered checked path,never two fake hits.
%macro V2_K32_ALU_MEMORY 2
    mov byte [v2_alu_width], 4
    mov byte [v2_alu_no_write], %1
    mov byte [v2_alu_memory_destination], %2
%endmacro
v2_flat32_memory_dword:
    mov bp, [v2_tight_gpr16+bx]
    xor bx, bx
    mov bl, cl
    shl bx, 1
    jmp word [cs:v2_flat32_memory_dword_op+bx]
.binary_memory:
    V2_K32_ALU_MEMORY 0,1
    mov bl, cl
    and bl, 38h
    mov [v2_alu_operation], bl
.register_source:
    mov ax, [bp]
    mov [v2_immediate], ax
    mov ax, [bp+2]
    mov [v2_immediate+2], ax
    jmp .calculate
.register_destination:
    V2_K32_ALU_MEMORY 0,0
    mov bl, cl
    and bl, 38h
    mov [v2_alu_operation], bl
    V2_MEMORY_FRAME
    mov ax, [es:di]
    mov [v2_immediate], ax
    mov ax, [es:di+2]
    mov [v2_immediate+2], ax
    jmp .calculate
.test_register:
    V2_K32_ALU_MEMORY 1,1
    mov byte [v2_alu_operation], 20h
    jmp .register_source
.indirect:
    V2_K32_ALU_MEMORY 0,1
    jmp v2_flat32_indirect_memory_ready
.test_immediate:
    V2_K32_ALU_MEMORY 1,1
    mov byte [v2_alu_operation], 20h
    jmp .wide_immediate
.group:
    V2_K32_ALU_MEMORY 0,1
    mov bl, ch
    and bl, 38h
    mov [v2_alu_operation], bl
    cmp cl, 83h
    jne .wide_immediate
    es lodsb
    inc byte [v2_tight_memory_length]
    cbw
    mov [v2_immediate], ax
    push dx
    cwd
    mov [v2_immediate+2], dx
    pop dx
    jmp .calculate
.wide_immediate:
    es lodsw
    mov [v2_immediate], ax
    es lodsw
    mov [v2_immediate+2], ax
    add byte [v2_tight_memory_length], 4
.calculate:
    cmp byte [v2_alu_operation], 38h
    jne .left
    mov byte [v2_alu_no_write], 1
.left:
    push dx
    cmp byte [v2_alu_memory_destination], 0
    je .left_register
    V2_MEMORY_FRAME
    mov ax, [es:di]
    mov dx, [es:di+2]
    jmp .kernel
.left_register:
    mov ax, [bp]
    mov dx, [bp+2]
.kernel:
    xor bx, bx
    mov bl, [v2_alu_operation]
    shr bx, 1
    shr bx, 1
    V2_FLAT32_ALU_CALL
    mov cx, [v2_eflags]
    and cx, 0f72ah
    or cx, bx
    mov [v2_eflags], cx
    cmp byte [v2_alu_no_write], 0
    jne .read_done
    cmp byte [v2_alu_memory_destination], 0
    je .register_done
    mov [es:di], ax
    mov [es:di+2], dx
    pop dx
    jmp v2_flat32_memory_written
.register_done:
    mov [bp], ax
    mov [bp+2], dx
.read_done:
    pop dx
    jmp v2_flat32_memory_finish
.store_immediate:
    es lodsw
    mov cx, ax
    es lodsw
    add byte [v2_tight_memory_length], 4
    V2_MEMORY_FRAME
    mov [es:di], cx
    mov [es:di+2], ax
    jmp v2_flat32_memory_written
.store_register:
    mov ax, [bp]
    mov cx, [bp+2]
    V2_MEMORY_FRAME
    mov [es:di], ax
    mov [es:di+2], cx
    jmp v2_flat32_memory_written
.load_register:
    V2_MEMORY_FRAME
    mov ax, [es:di]
    mov cx, [es:di+2]
    mov [bp], ax
    mov [bp+2], cx
    jmp v2_flat32_memory_finish
.exchange:
    V2_MEMORY_FRAME
    mov ax, [bp]
    mov cx, [es:di]
    mov [es:di], ax
    mov [bp], cx
    mov ax, [bp+2]
    mov cx, [es:di+2]
    mov [es:di+2], ax
    mov [bp+2], cx
    jmp v2_flat32_memory_written
%unmacro V2_K32_ALU_MEMORY 2

; The proof is read-only even for SUB. Only a guest register is a destination.
v2_flat32_word_alu:
    V2_MEMORY_FRAME
    mov ax, [es:di]
    cmp byte [v2_flat32_form_opcode], 2bh
    je .subtract
    cmp byte [v2_flat32_form_opcode], 39h
    je .reverse
    cmp [bp], ax
    jmp .flags
.reverse:
    cmp ax, [bp]
    jmp .flags
.subtract:
    sub [bp], ax
.flags:
    V2_TIGHT_FLAGS 0
    jmp v2_flat32_memory_finish

v2_flat32_extra_memory:
    cmp cl, V2_KMEM_WORD_STORE
    je .store
    cmp cl, V2_KMEM_WORD_LOAD
    je .load
    cmp cl, V2_KMEM_BIT_WRITE
    jae v2_flat32_bit_memory_ready
    cmp cl, V2_KMEM_WORD_CMP8
    je .signed
    es lodsw
    add byte [v2_tight_memory_length], 2
    jmp .compare
.signed:
    es lodsb
    cbw
    inc byte [v2_tight_memory_length]
.compare:
    V2_MEMORY_FRAME
    cmp word [es:di], ax
    V2_TIGHT_FLAGS 0
    jmp v2_flat32_memory_finish
.store:
    mov ax, [bp]
    V2_MEMORY_FRAME
    mov [es:di], ax
    jmp v2_flat32_memory_written
.load:
    V2_MEMORY_FRAME
    mov ax, [es:di]
    mov [bp], ax
    jmp v2_flat32_memory_finish

v2_flat32_bit_memory_ready:
    es lodsb
    inc byte [v2_tight_memory_length]
    V2_MEMORY_FRAME
.bit:
    mov bl, al
    and bx, 000fh
    shl bx, 1
    mov bp, [v2_bit_operand_masks+bx]
    mov bx, di
    test al, 10h
    jz .test
    add bx, 2
.test:
    and word [v2_eflags], 0fffeh
    test [es:bx], bp
    jz .update
    or word [v2_eflags], 1
.update:
    cmp cl, V2_KMEM_BIT_READ
    je v2_flat32_memory_finish
    test ch, 10h               ; /5 sets, /6 clears.
    jnz .clear
    or [es:bx], bp
    jmp v2_flat32_memory_written
.clear:
    not bp
    and [es:bx], bp
    jmp v2_flat32_memory_written

v2_flat32_memory_store:
    V2_MEMORY_FRAME
    mov [es:di], al
    jmp v2_flat32_memory_written
v2_flat32_memory_load:
    V2_MEMORY_FRAME
    mov al, [es:di]
    mov [bp], al
    jmp v2_flat32_memory_finish
v2_flat32_memory_test:
    V2_MEMORY_FRAME
    test [es:di], al
    V2_TIGHT_FLAGS 1
    jmp v2_flat32_memory_finish
v2_flat32_memory_written:
%ifdef V2_FAST_VGA_STORES
    cmp word [v2_tight_memory_memo], v2_bulk_video_interval
    je .video
%endif
    V2_TIGHT_WRITTEN v2_flat32_memory_finish,0
%ifdef V2_FAST_VGA_STORES
.video:
    V2_TIGHT_WRITTEN v2_flat32_memory_finish,0,1
%endif
v2_flat32_memory_finish:
    mov es, [v2_direct_frame]
    jmp v2_tight_retire_2100

; Per-ModR/M routines select base, default segment and displacement size
; without comparing either field on the common non-SIB path.
%macro V2_K32_EA 3
%assign EA_MOD %1
%assign EA_RM %2
v2_flat32_ea_%+EA_MOD%+_%+EA_RM:
    V2_K32_CURRENT_SLOT %3
    mov di, [v2_regs+4*%2]
    mov ax, [v2_regs+4*%2+2]
%if %1=0
    jmp v2_flat32_memory_decoded.ready_ea
%elif %1=1
    jmp v2_flat32_memory_decoded.disp8
%else
    jmp v2_flat32_memory_decoded.disp32
%endif
%endmacro
%assign MOD 0
%rep 3
%assign RM 0
%rep 8
%if RM=5 && MOD!=0
    V2_K32_EA MOD,RM,4
%elif RM!=4 && RM!=5
    V2_K32_EA MOD,RM,6
%endif
%assign RM RM+1
%endrep
%assign MOD MOD+1
%endrep
%unmacro V2_K32_EA 3

v2_flat32_memory_ea:
%assign MR 0
%rep 256
%assign MOD MR >> 6
%assign RM MR & 7
%if MOD=3
    dw v2_flat32_memory_decoded.miss
%elif RM=4
    dw v2_flat32_memory_decoded.sib
%elif RM=5 && MOD=0
    dw v2_flat32_memory_decoded.direct_modrm
%else
    dw v2_flat32_ea_%+MOD%+_%+RM
%endif
%assign MR MR+1
%endrep

; Fixed read 0, fixed write 1, and the immediate group 2 (CMP /7 reads).
v2_flat32_memory_access:
%assign OP 0
%rep 256
%if OP>=80h && OP<=83h
    db 2
%elif OP=87h || (OP&0feh)=88h || (OP&0feh)=0c6h
    db 1
%elif (OP&2)!=0 || (OP&0feh)=38h || (OP&0feh)=84h || (OP&0feh)=0f6h
    db 0
%else
    db 1
%endif
%assign OP OP+1
%endrep

v2_flat32_memory_byte_op:
%assign OP 0
%rep 256
%if OP=0e0h || OP=0e2h
    dw v2_flat32_form_frame
%elif OP=88h
    dw v2_flat32_memory_store
%elif OP=8ah
    dw v2_flat32_memory_load
%elif OP=84h
    dw v2_flat32_memory_test
%elif OP=0c6h
    dw v2_flat32_memory_decoded.immediate_store
%elif OP=0f6h
    dw v2_flat32_memory_decoded.immediate_test
%elif OP>=80h
    dw v2_flat32_memory_decoded.immediate
%elif (OP&2)!=0
    dw v2_flat32_memory_decoded.register
%else
    dw v2_flat32_memory_decoded.memory_operand
%endif
%assign OP OP+1
%endrep

v2_flat32_memory_dword_op:
%assign OP 0
%rep 256
%if OP=0e1h || OP=0e3h
    dw v2_flat32_form_frame
%elif OP=V2_KMEM_WORD_ALU
    dw v2_flat32_word_alu
%elif OP>=90h && OP<0a0h
    dw v2_flat32_extra_memory
%elif OP=87h
    dw v2_flat32_memory_dword.exchange
%elif OP=89h
    dw v2_flat32_memory_dword.store_register
%elif OP=8bh
    dw v2_flat32_memory_dword.load_register
%elif OP=0c7h
    dw v2_flat32_memory_dword.store_immediate
%elif OP=85h
    dw v2_flat32_memory_dword.test_register
%elif OP=0f7h
    dw v2_flat32_memory_dword.test_immediate
%elif OP>0f7h
    dw v2_flat32_memory_dword.indirect
%elif OP=81h || OP=83h
    dw v2_flat32_memory_dword.group
%elif (OP&2)!=0
    dw v2_flat32_memory_dword.register_destination
%else
    dw v2_flat32_memory_dword.binary_memory
%endif
%assign OP OP+1
%endrep

section .data
v2_flat32_memory_start dw 0
v2_flat32_memory_segment dw 0
v2_flat32_memory_sib db 0
v2_flat32_memory_ops:
%assign K 0
%rep 8
    dw v2_flat32_memory_op%+K
%assign K K+1
%endrep
v2_flat32_memory_regops:
%assign K 0
%rep 8
    dw v2_flat32_memory_regop%+K
%assign K K+1
%endrep
