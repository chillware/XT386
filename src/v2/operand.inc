; One scalar operand,1/2/4bytes. Address metadata is NOT a span/value staging
; system. Whole logical bounds precede residency; final frame pointers are
; reacquired after the last possibly allocating call. No pins/generations.
; Checked segment then linear paging/bus map; unsupported forms stop before
; publication. Native provider partials and previous A/D stores are retained.
%ifdef V2_CHECKED_COPY
%define V2_EXPAND_DOWN_RANGE v2_checked_expand_down_range
%define V2_EXPAND_STACK_RANGE v2_checked_expand_stack_range
%else
%define V2_EXPAND_DOWN_RANGE v2_complex_expand_down_range
%define V2_EXPAND_STACK_RANGE v2_complex_expand_stack_range
%endif

%ifndef V2_CURRENT_STACK_DOWN
; AX:DX = first offset (low:high), CX = byte count minus 1. An upward
; stack keeps the caller's existing limit/wrap policy and falls through.
%macro V2_CURRENT_STACK_DOWN 2
    test byte [v2_segment_access+2], 4
    jz %%upward
    call V2_EXPAND_STACK_RANGE
    jc %1
    jmp %2
%%upward:
%endmacro
%endif
section .text

; BX=segment ordinal, DX:AX=first logical offset, CX=byte count minus 1.
; On success DX:AX is the last logical offset. Both results return BX as
; the dword index. No linear translation or provider I/O.
V2_EXPAND_DOWN_RANGE:
    push si
    mov si, bx
    shl bx, 1
    shl bx, 1
    cmp dx, [v2_segment_limits+bx+2]
    jb .outside
    ja .first_valid
    cmp ax, [v2_segment_limits+bx]
    jbe .outside                 ; the lower bound is exclusive
.first_valid:
    add ax, cx
    adc dx, 0
    jc .outside
    test byte [v2_segment_attributes+si], 40h
    jnz .valid                   ; B=1 admits the full dword upper bound
    or dx, dx
    jnz .outside                 ; B=0 ends at FFFFh, even with address32
.valid:
    pop si
    clc
    ret
.outside:
    pop si
    stc
    ret

V2_EXPAND_STACK_RANGE:
    push bx
    mov bx, 2
    call V2_EXPAND_DOWN_RANGE
    pop bx
    ret

v2_move_real_segment:
    mov byte [v2_operand_width], 2  ; selector word even under66
    V2_FETCH8 v2_step_return
    mov ah, al
    and ah, 38h
    cmp ah, 28h
    ja v2_mode_frontier
    cmp byte [v2_opcode], 8ch
    je .decode
    cmp ah, 08h
    je v2_mode_frontier           ; MOVCS is not admitted/fake-delivered UD
.decode:
    mov [v2_modrm], al
    call v2_modrm_after_byte
    jc v2_step_return
    cmp byte [v2_opcode], 8ch
    je .store
    cmp byte [v2_modrm_memory], 0
    je .register_source
    mov byte [v2_operand_write], 0
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    jmp .loaded
.register_source:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.loaded:
    mov bx, [v2_modrm_reg_pointer]
    shr bx, 1                      ; selector-byte index
    call v2_publish_real_segment
    jc v2_step_return
    jmp v2_retire
.store:
    mov bx, [v2_modrm_reg_pointer]
    shr bx, 1
    mov ax, [v2_segments+bx]
    cmp byte [v2_modrm_memory], 0
    je .register_destination
    mov [v2_operand_value], ax
    mov byte [v2_operand_write], 2
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_store
    jmp v2_retire
.register_destination:
    mov bx, [v2_modrm_rm_pointer]
    cmp byte [v2_operand32], 0
    je .store_selector
    ; For a dword register destination choose zero for the high half that
    ; Intel leaves undefined on early IA-32. Windows uses the full value.
    ; The memory form above is always a word store, regardless of prefix.
    mov byte [v2_operand_width], 4
    xor dx, dx
.store_selector:
    call v2_write_register
    jmp v2_retire

; AX=selector, BX=selector byte index. All source checks have completed.
; No allocating or failing helper occurs after this publication begins.
v2_publish_real_segment:
    test word [v2_eflags+2], 2
    jnz .vm
    test word [v2_cr0], 1
    jz .real
    call v2_protected_prepare
    jc .failed
    jmp v2_protected_commit
.failed:
    ret
.vm:
    push si
    push bx
    shr bx, 1
    call v2_vm_segment
    pop bx
    pop si
    jnc .vm_proof_kept           ; exact canonical cache comparison,not selector alone
    call v2_scalar_forget_segment
    mov word [v2_segment_frames+bx], 0
    mov word [v2_segment_page_keys+bx], 0ffffh
    mov word [v2_segment_references+bx], 0
.vm_proof_kept:
    cmp bx, 4
    jne .vm_cs
    V2_COLD_WORK_SET             ; fastSS callers also take mandatorycoldretire
    mov byte [v2_interrupt_shadow], 3
.vm_cs:
    cmp bx, 2
    jne .vm_done
    cmp byte [v2_clock_credit], 0
    je .vm_cs_window
    V2_COLD_WORK_SET
.vm_cs_window:
    mov byte [v2_code32], 0
    mov word [v2_window_end], v2_fetch_window
    mov word [v2_buffer_safe_end], v2_fetch_window-1
    V2_CODE_INVALID
.vm_done:
    clc
    ret
.real:
    cmp bx, 4
    jne .selector
    V2_COLD_WORK_SET             ; MOV/POPSS fast callers do not resumehotdecode
    mov byte [v2_interrupt_shadow], 3 ; becomes SS inhibition at retirement
.selector:
    cmp bx, 2
    jne .keep_cache
    cmp byte [v2_clock_credit], 0
    je .normal_CS
    V2_COLD_WORK_SET
.normal_CS:
    mov byte [v2_code32], 0
    mov word [v2_segment_limits+4], 0ffffh
    mov word [v2_segment_limits+6], 0
    mov byte [v2_segment_access+1], 9bh
    mov byte [v2_segment_attributes+1], 1
    V2_CODE_INVALID              ; same linear page is not the same CS span
.keep_cache:
    mov [v2_segments+bx], ax
    mov dx, ax
    mov dl, dh
    xor dh, dh
%rep 4
    shr dl, 1
%endrep
    shl ax, 1
    shl ax, 1
    shl ax, 1
    shl ax, 1
    shl bx, 1
    cmp [v2_segment_bases+bx], ax
    jne .base_changed
    cmp [v2_segment_bases+bx+2], dx
    jne .base_changed
    shr bx, 1
    cmp bx, 2
    je .expire                  ; CS also normalizes limit/rights above
    clc
    ret                         ; data limits/rights are retained by this profile
.base_changed:
    mov [v2_segment_bases+bx], ax
    mov [v2_segment_bases+bx+2], dx
    ; Selected v1 real reload preserves hidden data limits/rights/attributes.
    shr bx, 1
.expire:
    call v2_scalar_forget_segment
    mov word [v2_segment_frames+bx], 0
    mov word [v2_segment_page_keys+bx], 0ffffh
    mov word [v2_segment_references+bx], 0
    clc
    ret

v2_moffs:
    V2_FETCH8 v2_step_return
    mov [v2_immediate], al
    V2_FETCH8 v2_step_return
    mov [v2_immediate+1], al
    mov word [v2_immediate+2], 0
    cmp byte [v2_address32], 0
    je .decoded
    V2_FETCH8 v2_step_return
    mov [v2_immediate+2], al
    V2_FETCH8 v2_step_return
    mov [v2_immediate+3], al
.decoded:
    mov byte [v2_operand_width], 1
    test byte [v2_opcode], 1
    jz .width
    mov byte [v2_operand_width], 2
    cmp byte [v2_operand32], 0
    je .width
    mov byte [v2_operand_width], 4
.width:
    mov al, [v2_opcode]
    and al, 2
    mov [v2_operand_write], al
    call v2_scalar_prepare
    jc v2_step_return
    cmp byte [v2_operand_write], 0
    jne .store
    call v2_scalar_read
    cmp byte [v2_operand_width], 1
    jne .wide
    mov [v2_regs], al
    jmp v2_retire
.wide:
    mov [v2_regs], ax
    cmp byte [v2_operand_width], 4
    jne v2_retire
    mov [v2_regs+2], dx
    jmp v2_retire
.store:
    mov ax, [v2_regs]
    mov dx, [v2_regs+2]
    call v2_scalar_write
    jmp v2_retire

%ifdef V2_CHECKED_COPY
; Returning helpers do not fetch or retire. Both decoder namespaces use the
; same shared operand state and provider/permission ordering,so emit once.
v2_operand_ready equ v2_complex_operand_ready
v2_operand_ready.first equ v2_complex_operand_ready.first
v2_operand_ready.limit_valid equ v2_complex_operand_ready.limit_valid
v2_operand_ready.linear_ready equ v2_complex_operand_ready.linear_ready
v2_operand_resolve equ v2_complex_operand_resolve
v2_operand_resolve.ignored equ v2_complex_operand_resolve.ignored
v2_operand_lookup equ v2_complex_operand_lookup
v2_operand_ignored equ v2_complex_operand_ignored
v2_operand_rom equ v2_complex_operand_rom
v2_operand_read equ v2_complex_operand_read
v2_operand_store equ v2_complex_operand_store
v2_operand_written equ v2_complex_operand_written
%else
v2_operand_ready:
    xor bx, bx
    mov bl, [v2_data_segment]
    test word [v2_cr0], 1
    jz .rights_valid
    call v2_pm_memory_rights
    jc .failed_rights
.rights_valid:
    mov ax, [v2_immediate]
    mov dx, [v2_immediate+2]
    mov cl, [v2_segment_access+bx]
    and cl, 0ch
    cmp cl, 4
    je .expand_down
    shl bx, 1
    shl bx, 1
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    add ax, cx
    adc dx, 0
    jc .limit_fault
    cmp dx, [v2_segment_limits+bx+2]
    ja .limit_fault
    jb .limit_valid
    cmp ax, [v2_segment_limits+bx]
    ja .limit_fault
.limit_valid:
    ; Compound callers may enter here only after pure checks of BOTH ranges,
    ; with original offset in immediate, BX the segment-DWORD index and CX
    ; the checked width minus one. No
    ; intervening guest context/mode/A20 mutation is permitted.
    mov ax, [v2_immediate]
    mov dx, [v2_immediate+2]
    add ax, [v2_segment_bases+bx]
    adc dx, [v2_segment_bases+bx+2]
    jc .linear_base_carry
.linear_start:
    ; A scalar wholly inside one linear page needs only its first mapping.
    ; Segment rights and the complete logical endpoint are already checked.
    ; Paging preserves the offset and the ordinary walk still checks rights
    ; and updates A/D before residency. Crossings keep the ordered path.
    cmp cx, 3
    ja .linear_ready
    mov bx, ax
    and bx, 0fffh
    add bx, cx
    cmp bx, 0fffh
    ja .linear_ready
    test word [v2_cr0+2], 8000h
    jnz .single_paged
    call v2_map_physical
.single_mapped:
    jc .native_error
    mov [v2_operand_first], ax
    mov [v2_operand_first+2], dx
    inc cx
    mov [v2_operand_first_count], cx
    mov word [v2_operand_second_count], 0
    jmp .one_mapped
.single_paged:
    mov bl, [v2_operand_write]
    call v2_translate_linear
    jmp .single_mapped
.linear_ready:
    mov [v2_operand_linear], ax
    mov [v2_operand_linear+2], dx
    ; Complete linear interval before the first walk/A-D/provider effect.
    add ax, cx
    adc dx, 0
    jc .frontier
    mov [v2_operand_last], ax      ;temporary linear endpoint, before translation
    mov [v2_operand_last+2], dx
    mov ax, [v2_operand_linear]
    mov dx, [v2_operand_linear+2]
    mov bl, [v2_operand_write]
    call v2_translate_linear
    jc .native_error
    mov [v2_operand_first], ax
    mov [v2_operand_first+2], dx
    mov bx, [v2_operand_linear]
    and bx, 0fffh
    add bx, cx
    cmp bx, 0fffh
    ja .last_page
    add ax, cx
    adc dx, 0
    jmp .last_mapped
.last_page:
    mov ax, [v2_operand_last]
    mov dx, [v2_operand_last+2]
    and ax, 0f000h                ; #PF identifies the first byte on page two
    mov bl, [v2_operand_write]
    call v2_translate_linear
    jc .native_error
    mov bx, [v2_operand_last]     ; consumers need the physical endpoint
    and bx, 0fffh
    or ax, bx
.last_mapped:
    mov [v2_operand_last], ax
    mov [v2_operand_last+2], dx
    mov bx, [v2_operand_first]
    and bx, 0fffh
    neg bx
    add bx, 4096
    inc cx
    mov word [v2_operand_second_count], 0
    cmp cx, bx
    jbe .one_page
    sub cx, bx
    mov [v2_operand_second_count], cx
    mov [v2_operand_first_count], bx
    cmp word [v2_frame_count], 2
    jb .ownership
    jmp .first
.one_page:
    mov [v2_operand_first_count], cx
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
.one_mapped:
    call v2_operand_ignored
    jz .one_ignored
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
    shr bx, 1
    shr bx, 1
    shr bx, 1
    mov di, bx
    xor bx, bx
    mov bl, [v2_data_segment]
    shl bx, 1
    call v2_segment_resolve
    jc .native_error
    ; This instruction has no second page or later allocating helper. Use
    ; the returned pointer in place; a duplicate pure lookup adds no safety.
    mov [v2_operand_first_frame], es
    clc
    ret
.one_ignored:
    mov word [v2_operand_first_frame], 0
    clc
    ret
.first:
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    call v2_operand_resolve
    jc .native_error
    cmp word [v2_operand_second_count], 0
    je .reacquire
    mov ax, [v2_operand_last]
    mov dx, [v2_operand_last+2]
    call v2_operand_resolve
    jc .native_error
    ; A second-chance fill can evict the first requested page when all frames
    ; began referenced. Reload once, then check both without allocating again.
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    call v2_operand_resolve
    jc .native_error
.reacquire:
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    call v2_operand_lookup
    jc .ownership
    mov [v2_operand_first_frame], es
    cmp word [v2_operand_second_count], 0
    je .ready
    mov ax, [v2_operand_last]
    mov dx, [v2_operand_last+2]
    call v2_operand_lookup
    jc .ownership
    mov [v2_operand_last_frame], es
.ready:
    clc
    ret
.ownership:
    mov ax, 0fe02h
.native_error:
    cmp word [v2_stop], V2_RUN
    jne .failed_rights
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    stc
    ret
.expand_down:
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    call V2_EXPAND_DOWN_RANGE
    jnc .limit_valid
.limit_fault:
    mov al, 13
    cmp bx, 8
    jne .protected_limit
    mov al, 12
.protected_limit:
    test word [v2_cr0], 1
    jz .real_limit
    xor dx, dx
    jmp v2_pm_fault
.real_limit:
    ; Deliver the fault after the operand helpers return to the decoder.
    mov [v2_segment_limit_fault], al
    stc
    ret
.failed_rights:
    stc
    ret
.linear_base_carry:
    ; Protected translation produces a 32-bit linear start from the already
    ; validated offset. The carry out of bit 31 is not a segment-limit fault.
    ; The end-of-linear-space span and real/V86 scopes remain separate.
    test word [v2_cr0], 1
    jz .frontier
    test word [v2_eflags+2], 2
    jz .linear_start
.frontier:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret

; Adapter and system ROM, including the unpopulated space, ignore writes.
; ES=0 on an ignored write, otherwise actual resident pointer. Pure lookup
; never performs I/O. Native failure is not a fabricated guest PF/GP.
v2_operand_resolve:
    call v2_operand_ignored
    jz .ignored
    jmp v2_resolve_ram
.ignored:
    xor bx, bx
    mov es, bx
    clc
    ret
v2_operand_lookup:
    call v2_operand_ignored
    jz v2_operand_resolve.ignored
    jmp v2_physical_lookup
v2_operand_ignored:
    cmp byte [v2_operand_write], 2
    jne .not_ignored              ; RMW must read ROM before ignoring its store
    jmp v2_operand_rom
.not_ignored:
    or bx, -1                     ; ZF0, no address/value change
    ret
v2_operand_rom:
%ifdef V2_RUNTIME_CGA
    V2_CGA_OPEN_BUS .ROM
%endif
    cmp dx, 0ch
    jb .done
    cmp dx, 10h
    jb .ROM
    or dx, dx                   ; extended RAM, ZF=0
.done:
    ret
.ROM:
    cmp ax, ax                  ; ZF=1, preserve address and value
    ret

v2_operand_read:
    mov es, [v2_operand_first_frame]
    mov si, [v2_operand_first]
    and si, 0fffh
    xor dx, dx
    cmp word [v2_operand_second_count], 0
    jne .crossing
%ifdef MZ_LAYOUT_ENABLED
    cmp word [v2_operand_first+2], 0ah
    jne .ordinary
    push cx
    xor cx, cx
    mov cl, [v2_operand_width]
    call far [v2_graphics_read_pointer]
    pop cx
.ordinary:
%endif
    cmp byte [v2_operand_width], 1
    jne .wide
    xor ax, ax
    mov al, [es:si]
    ret
.wide:
    mov ax, [es:si]
    cmp byte [v2_operand_width], 4
    jne .done
    mov dx, [es:si+2]
.done:
    ret
.crossing:
    mov di, v2_operand_value
    mov cx, [v2_operand_first_count]
%ifdef MZ_LAYOUT_ENABLED
    cmp word [v2_operand_first+2], 0ah
    jne .first_byte
    call far [v2_graphics_read_pointer]
.first_byte:
%endif
.first:
    mov al, [es:si]
    mov [di], al
    inc si
    inc di
    loop .first
    mov es, [v2_operand_last_frame]
    mov si, [v2_operand_last]
    and si, 0fffh
    mov cx, [v2_operand_second_count]
    sub si, cx
    inc si
%ifdef MZ_LAYOUT_ENABLED
    cmp word [v2_operand_last+2], 0ah
    jne .second_byte
    call far [v2_graphics_read_pointer]
.second_byte:
%endif
.second:
    mov al, [es:si]
    mov [di], al
    inc si
    inc di
    loop .second
    mov ax, [v2_operand_value]
    cmp byte [v2_operand_width], 4
    jne .done
    mov dx, [v2_operand_value+2]
    ret

v2_operand_store:
    mov es, [v2_operand_first_frame]
    mov di, [v2_operand_first]
    and di, 0fffh
    mov si, v2_operand_value
    mov cx, [v2_operand_first_count]
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    call v2_operand_rom
    jz .first_ignored
    mov ax, es
    or ax, ax
    jz .first_ignored
    cmp word [v2_operand_second_count], 0
    jne .first_bytes
    mov ax, [si]
    cmp byte [v2_operand_width], 1
    jne .wide
    mov [es:di], al
    jmp .first_written
.wide:
    mov [es:di], ax
    cmp byte [v2_operand_width], 4
    jne .first_written
    mov ax, [si+2]
    mov [es:di+2], ax
    jmp .first_written
.first_bytes:
    lodsb
    mov [es:di], al
    inc di
    loop .first_bytes
    jmp .first_written
.first_ignored:
    add si, cx
    jmp .last
.first_written:
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    call v2_operand_written
.last:
    cmp word [v2_operand_second_count], 0
    je .done
    mov es, [v2_operand_last_frame]
    mov ax, [v2_operand_last]
    mov dx, [v2_operand_last+2]
    call v2_operand_rom
    jz .done
    mov ax, es
    or ax, ax
    jz .done
    mov si, v2_operand_value
    add si, [v2_operand_first_count]
    mov di, [v2_operand_last]
    and di, 0fffh
    mov cx, [v2_operand_second_count]
    sub di, cx
    inc di
.last_bytes:
    lodsb
    mov [es:di], al
    inc di
    loop .last_bytes
    mov ax, [v2_operand_last]
    mov dx, [v2_operand_last+2]
    call v2_operand_written
.done:
    ret

; Metadata only AFTER actual bytes are stored. No allocating helper here.
; Every live code-page translation is invalidated by physical page identity.
v2_operand_written:
    mov bx, es
    sub bx, [v2_first_frame]
    mov bl, bh
    xor bh, bh
    cmp bx, [v2_frame_count]
    jae .code                     ; direct video isn't a dirty RAM frame
    mov byte [v2_frame_dirty+bx], 1
.code:
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
    shr bx, 1
    shr bx, 1
    shr bx, 1
    shr bx, 1
%ifdef V2_TEMPLATE_TRANSLATION
    test byte [v2_has_code+bx], 2
    jz .no_translated_chunk
    call v2_tx_written          ; only compiler-tracked chunks,never mere seen keys
.no_translated_chunk:
%endif
    test byte [v2_has_code+bx], 1
    je .done
    call v2_diagnostic_note_write ; cold modification epoch, no byte provenance
%ifdef V2_DECODED_CACHE
    push ax
    mov ax, bx
    call v2_dc_invalidate
    pop ax
%endif
    and byte [v2_has_code+bx], 0feh ; validity expires,bank remains write-tracked
    cmp bx, [v2_direct_page]
    jne .direct_kept
    V2_CODE_INVALID              ; physical aliases invalidate direct fetch
.direct_kept:
    mov word [v2_window_frame], 0
    mov word [v2_window_length], 0
    mov word [v2_window_end], v2_fetch_window
    mov word [v2_buffer_safe_end], v2_fetch_window-1
    ; Current page's decoded banks expired before a later fetch can reuse it.
.done:
    ret

%endif ; one returning operand-helper body
%ifndef V2_CHECKED_COPY
section .bss
v2_operand_width resb 1
v2_operand_write resb 1
v2_operand_linear resd 1
v2_operand_first resd 1
v2_operand_last resd 1
v2_operand_first_frame resw 1
v2_operand_last_frame resw 1
v2_operand_first_count resw 1
v2_operand_second_count resw 1
v2_operand_value resd 1            ; only the specified crossing2/4byte bounce
%endif ; shared native data
