; Resident REP chunks use live explicit read/write scalar memo proofs,
; including segment rights, paging/A-D and residency. Decline has no provider,
; walk, reference or guest effects. Scalar progress warms missing proofs.
; BP survives. DS=SS and native DF=0 on every return. No pins/RAM shadow.
%ifndef V2_TEMPLATE_TRANSLATION
%ifndef V2_CGA_PRESENTATION
%define V2_BULK_VIDEO_PROOF 1
%ifdef MZ_LAYOUT_ENABLED
%if V2_SCALAR_PAGES > 1
%define V2_FAST_VGA_STORES 1
%endif
%endif
%ifdef V2_CHECKED_COPY
%define v2_video_write_interval v2_checked_video_write_interval
%endif
%endif
%endif
section .text
v2_repeat_bulk:
%ifdef V2_TEMPLATE_TRANSLATION
    ; Closed legacy experiment retains its old forward-only bulk ABI.
    ; Its chunk-write callback describes forward ranges. Reverse execution
    ; stays checked there;the measured interpreter emits no such gate.
    test word [v2_eflags], 0400h
    jnz .decline
%endif
    test word [v2_eflags], 0200h
    jz .paced
    cmp byte [v2_irq_inservice], 0
    jne .paced
    cmp byte [v2_interrupt_shadow], 0
    jne .paced
    cmp word [v2_clock_pace], 0
    jne .paced
    ; The caller has already consulted the PIC for any pending unpaced
    ; tick. Keep the scalar policy for the idle, unpaced clock case.
    cmp byte [v2_clock_pending], 0
.pacing_exit:
    je .decline
.paced:
    mov al, [v2_provider_active]
    or al, [v2_page_system]
.provider_exit:
    jnz .decline
    mov al, [v2_opcode]
    and al, 0feh
    mov [v2_bulk_kind], al
    mov [v2_string_kind], al
    mov al, [v2_opcode]
    and al, 1
    mov [v2_bulk_word], al
    jz .width
    cmp byte [v2_operand32], 0
    je .width
    mov byte [v2_bulk_word], 2
.width:
    mov ax, 1
    cmp byte [v2_bulk_word], 0
    je .delta
    mov ax, 2
    cmp byte [v2_bulk_word], 1
    je .delta
    mov ax, 4
.delta:
    mov [v2_operand_width], al
    test word [v2_eflags], 0400h
    jz .forward
    neg ax
.forward:
    mov [v2_bulk_delta], ax
    mov cx, 4096
    cmp byte [v2_address32], 0
    je .count16
    cmp word [v2_regs+6], 0
    jne .bounded
.count16:
    cmp cx, [v2_regs+4]
    jbe .bounded
    mov cx, [v2_regs+4]
.bounded:
    cmp cx, 2
.short_count_exit:
    jb .decline
    mov [v2_bulk_count], cx
    cmp byte [v2_bulk_kind], 0aah
    je .destination
    cmp byte [v2_bulk_kind], 0aeh
    je .destination
    call v2_string_source
    mov byte [v2_bulk_access], 0
    call v2_bulk_probe
.source_exit:
    jnc .decline
    mov [v2_bulk_source_frame], es
    mov [v2_bulk_source_offset], si
    mov [v2_bulk_source_physical], ax
    mov [v2_bulk_source_physical+2], dx
    mov [v2_bulk_source_reference], bx
    cmp byte [v2_bulk_kind], 0ach
    je .ready
.destination:
    call v2_string_destination_offset
    xor bx, bx
    mov byte [v2_bulk_access], 0
    cmp byte [v2_bulk_kind], 0a4h
    je .write
    cmp byte [v2_bulk_kind], 0aah
    jne .probe_destination
.write:
    mov byte [v2_bulk_access], 1
.probe_destination:
    call v2_bulk_probe
.destination_exit:
    jnc .decline
    mov [v2_bulk_destination_frame], es
    mov [v2_bulk_destination_offset], si
    mov [v2_bulk_destination_physical], ax
    mov [v2_bulk_destination_physical+2], dx
    mov [v2_bulk_destination_reference], bx
    cmp byte [v2_bulk_kind], 0a4h
    jne .ready
    cmp byte [v2_bulk_word], 2
    jne .ready
    ; Word-pair MOVS must not replace a guest dword snapshot at overlap1..3.
    sub ax, [v2_bulk_source_physical]
    sbb dx, [v2_bulk_source_physical+2]
    jnc .distance
    neg ax
    adc dx, 0
    neg dx
.distance:
    or dx, dx
    jnz .ready
    or ax, ax
    jz .ready
    cmp ax, 4
.overlap_exit:
    jb .decline
.ready:
    cmp word [v2_bulk_count], 2
.span_exit:
    jb .decline
    cmp byte [v2_bulk_kind], 0aah
    je .destination_reference
    cmp byte [v2_bulk_kind], 0aeh
    je .destination_reference
    mov bx, [v2_bulk_source_reference]
    mov byte [bx], V2_FRAME_TOUCHED
    cmp byte [v2_bulk_kind], 0ach
    je .references_done
.destination_reference:
    mov bx, [v2_bulk_destination_reference]
%ifdef V2_BULK_VIDEO_PROOF
    test bx, bx
    jz .references_done         ; direct video has no replacement reference
%endif
    mov byte [bx], V2_FRAME_TOUCHED
.references_done:
    mov cx, [v2_bulk_count]
    mov di, [v2_bulk_destination_offset]
    mov si, [v2_bulk_source_offset]
    test word [v2_eflags], 0400h
    jz .direction
    std
.direction:
    cmp byte [v2_bulk_kind], 0aah
    je .store
    cmp byte [v2_bulk_kind], 0aeh
    je .scan
    push ds
    mov ds, [v2_bulk_source_frame]
    cmp byte [ss:v2_bulk_kind], 0ach
    je .load
    cmp byte [ss:v2_bulk_kind], 0a6h
    je .compare
    cmp byte [ss:v2_bulk_word], 0
    jne .move_wide
    rep movsb
    jmp .moved
.move_wide:
    cmp byte [ss:v2_bulk_word], 2
    jne .move_words
    shl cx, 1
    cmp word [ss:v2_bulk_delta], 0
    jg .move_words
%ifdef V2_BULK_VIDEO_PROOF
    cmp word [ss:v2_bulk_destination_reference], 0
    je .move_video_reverse      ; preserve low word before high on the bus
%endif
    add si, 2                    ; reverse high-word then low-word pair
    add di, 2
.move_words:
    rep movsw
%ifdef V2_BULK_VIDEO_PROOF
    jmp .moved
.move_video_reverse:
    shr cx, 1
.move_video_element:
    mov ax, [si]
    mov dx, [si+2]
    mov [es:di], ax
    mov [es:di+2], dx
    sub si, 4
    sub di, 4
    loop .move_video_element
%endif
.moved:
    pop ds
    cld
    jmp .written
.store:
    mov ax, [v2_regs]
    cmp byte [v2_bulk_word], 0
    jne .store_wide
    rep stosb
    jmp .stored
.store_wide:
    cmp byte [v2_bulk_word], 2
    jne .store_words
    mov dx, [v2_regs+2]
.store_dwords:
    mov [es:di], ax
    mov [es:di+2], dx
    add di, [v2_bulk_delta]
    loop .store_dwords
    jmp .stored
.store_words:
    rep stosw
.stored:
    cld
.written:
    mov ax, [v2_bulk_destination_physical]
    mov dx, [v2_bulk_destination_physical+2]
%ifdef V2_TEMPLATE_TRANSLATION
    call v2_tx_bulk_written
%endif
    call v2_operand_written       ; dirty/SMC AFTER actual writes
    jmp .count_done
.load:
    cmp byte [ss:v2_bulk_word], 0
    jne .load_wide
    rep lodsb
    pop ds
    cld
    mov [v2_regs], al
    jmp .count_done
.load_wide:
    cmp byte [ss:v2_bulk_word], 2
    jne .load_words
.load_dwords:
    mov ax, [si]
    mov dx, [si+2]
    add si, [ss:v2_bulk_delta]
    loop .load_dwords
    pop ds
    cld
    mov [v2_regs+2], dx
    mov [v2_regs], ax
    jmp .count_done
.load_words:
    rep lodsw
    pop ds
    cld
    mov [v2_regs], ax
    jmp .count_done
.compare:
    cmp byte [ss:v2_bulk_word], 2
    je .compare_dwords
    cmp byte [ss:v2_bulk_word], 0
    jne .compare_words
    cmp byte [ss:v2_repeat_kind], 0f3h
    jne .compare_bytes_ne
    repe cmpsb
    jmp .compare_flags
.compare_bytes_ne:
    repne cmpsb
    jmp .compare_flags
.compare_words:
    cmp byte [ss:v2_repeat_kind], 0f3h
    jne .compare_words_ne
    repe cmpsw
    jmp .compare_flags
.compare_words_ne:
    repne cmpsw
.compare_flags:
    pushf
    pop bx
    pop ds
    cld
    jmp .publish_flags
.scan:
    mov ax, [v2_regs]
    cmp byte [v2_bulk_word], 2
    je .scan_dwords
    cmp byte [v2_bulk_word], 0
    jne .scan_words
    cmp byte [v2_repeat_kind], 0f3h
    jne .scan_bytes_ne
    repe scasb
    jmp .scan_flags
.scan_bytes_ne:
    repne scasb
    jmp .scan_flags
.scan_words:
    cmp byte [v2_repeat_kind], 0f3h
    jne .scan_words_ne
    repe scasw
    jmp .scan_flags
.scan_words_ne:
    repne scasw
.scan_flags:
    pushf
    pop bx
    cld
.publish_flags:
    and bx, 08d5h
    mov ax, [v2_eflags]
    and ax, 0f72ah
    or ax, bx
    mov [v2_eflags], ax
    sub [v2_bulk_count], cx       ; early compare stop counts actual elements
    jmp .count_done
.scan_dwords:
    push ds                       ; same balanced DS owner as CMPSD
.compare_dwords:
    cmp byte [ss:v2_bulk_kind], 0aeh
    je .scan_value
    mov ax, [si]
    mov dx, [si+2]
    add si, [ss:v2_bulk_delta]
    jmp .left_value
.scan_value:
    mov ax, [ss:v2_regs]
    mov dx, [ss:v2_regs+2]
.left_value:
    mov [ss:v2_string_left], ax
    mov [ss:v2_string_left+2], dx
    mov bx, [es:di]
    mov [ss:v2_immediate], bx
    sub ax, bx
    mov bx, [es:di+2]
    mov [ss:v2_immediate+2], bx
    sub dx, bx
    or ax, dx
    mov byte [ss:v2_bulk_equal], 0
    jnz .dword_indices
    mov byte [ss:v2_bulk_equal], 1
.dword_indices:
    add di, [ss:v2_bulk_delta]
    dec cx
    jz .dword_flags
    cmp byte [ss:v2_repeat_kind], 0f3h
    je .dword_equal
    cmp byte [ss:v2_bulk_equal], 0
    je .compare_dwords
    jmp .dword_flags
.dword_equal:
    cmp byte [ss:v2_bulk_equal], 0
    jne .compare_dwords
.dword_flags:
    pop ds
    cld
    sub [v2_bulk_count], cx
    mov byte [v2_alu_width], 4
    mov byte [v2_alu_operation], 38h
    mov ax, [v2_string_left]
    mov dx, [v2_string_left+2]
    call v2_alu_sub               ; exact final full-width comparison flags
    mov ax, [v2_eflags]
    and ax, 0f72ah
    or ax, bx
    mov [v2_eflags], ax
.count_done:
    mov ax, [v2_bulk_count]
    xor dx, dx
    sub [v2_regs+4], ax
    sbb dx, 0
    cmp byte [v2_address32], 0
    je .bytes
    add [v2_regs+6], dx
.bytes:
    cmp byte [v2_bulk_word], 0
    je .direction_delta
    shl ax, 1
    cmp byte [v2_bulk_word], 2
    jne .direction_delta
    shl ax, 1
.direction_delta:
    cmp word [v2_bulk_delta], 0
    jg .indices
    neg ax
.indices:
    cwd
    cmp byte [v2_bulk_kind], 0aah
    je .destination_index
    cmp byte [v2_bulk_kind], 0aeh
    je .destination_index
    add [v2_regs+24], ax
    mov cx, dx
    adc cx, 0
    cmp byte [v2_address32], 0
    je .source_done
    add [v2_regs+26], cx
.source_done:
    cmp byte [v2_bulk_kind], 0ach
    je .done
.destination_index:
    add [v2_regs+28], ax
    mov cx, dx
    adc cx, 0
    cmp byte [v2_address32], 0
    je .done
    add [v2_regs+30], cx
.done:
    stc
    ret
.decline:
    clc
    ret

; Pure memo lookup. DX:AX offset,BX segmentDWORD;CF1 ES:SI resident pointer,
; DX:AX physical,BX reference-byte pointer. Full first element must fit; clip
; the remaining forward/reverse run at proved page/segment/address16 limits.
v2_bulk_probe:
    push ax
    shr bx, 1
    mov di, [v2_scalar_slots+bx]
    cmp byte [v2_bulk_access], 0
    je .selected
    add di, V2_SCALAR_ENTRY_BYTES
.selected:
    cmp word [di+SC_FRAME], 0
%ifdef V2_BULK_VIDEO_PROOF
    jne .interval
    cmp byte [v2_bulk_access], 1
    jne .decline
    xor bx, bx                   ; string destinations use ES
    call v2_video_write_interval
    jc .decline
.interval:
%else
    je .decline
%endif
    sub ax, [di+SC_FIRST]
    sbb dx, [di+SC_FIRST+2]
    or dx, dx
    jnz .decline
    mov si, ax
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    add ax, cx
    jc .decline
    cmp ax, [di+SC_SPAN]
    ja .decline
    cmp word [v2_bulk_delta], 0
    jl .reverse
    mov cx, [di+SC_SPAN]
    sub cx, si
    inc cx
    jmp .elements
.reverse:
    mov cx, si
    cmp byte [v2_bulk_word], 0
    je .reverse_one
    shr cx, 1
    cmp byte [v2_bulk_word], 2
    jne .reverse_one
    shr cx, 1
.reverse_one:
    inc cx
    jmp .clip
.elements:
    cmp byte [v2_bulk_word], 0
    je .clip
    shr cx, 1
    cmp byte [v2_bulk_word], 2
    jne .clip
    shr cx, 1
.clip:
    cmp byte [v2_address32], 0
    jne .bounded
    pop ax
    push ax
    cmp word [v2_bulk_delta], 0
    jl .offset_reverse
    neg ax
    jz .bounded
    jmp .offset_elements
.offset_reverse:
    cmp byte [v2_bulk_word], 0
    je .offset_reverse_one
    shr ax, 1
    cmp byte [v2_bulk_word], 2
    jne .offset_reverse_one
    shr ax, 1
.offset_reverse_one:
    inc ax
    jz .bounded                  ;65536 bytes exceeds the4096chunk cap
    jmp .offset_clip
.offset_elements:
    cmp byte [v2_bulk_word], 0
    je .offset_clip
    shr ax, 1
    cmp byte [v2_bulk_word], 2
    jne .offset_clip
    shr ax, 1
.offset_clip:
    cmp cx, ax
    jbe .bounded
    mov cx, ax
.bounded:
    cmp cx, [v2_bulk_count]
    jae .pointer
    mov [v2_bulk_count], cx
.pointer:
    add si, [di+SC_OFFSET]
    mov ax, [di+SC_PHYSICAL]
    mov dx, [di+SC_PHYSICAL+2]
    add ax, si
    mov es, [di+SC_FRAME]
    mov bx, [di+SC_REFERENCE]
    pop cx                       ; discard saved offset without changing FLAGS
    stc
    ret
.decline:
    pop ax
    clc
    ret

%ifdef V2_BULK_VIDEO_PROOF
; Build a temporary write-only interval, never a scalar or TLB publication.
; The regular element path handles a cold/denied translation, A/D writes,
; all device reads and disputed permission/fault order. For MOVS the source
; already has a resident RAM proof, and this probe cannot evict it.
; DX:AX=segment offset, BX=segment ordinal. Keep the offset and BP. Return
; DI=temporary interval on success, with no frame/provider/overlay effects.
v2_video_write_interval:
    cmp bx, 6
    jae .deny
    mov cl, [v2_provider_active]
    or cl, [v2_page_system]
    jnz .deny
%ifdef V2_HOST_HEARTBEAT
    cmp byte [v2_heartbeat_drawn], 0
    jne .deny                   ; checked access restores the host overlay
%endif
    test byte [v2_segment_attributes+bx], 1
    jz .deny
    mov cl, [v2_segment_access+bx]
    and cl, 1eh
    cmp cl, 12h                  ; writable upward data segment
    jne .deny
    push bp
    mov bp, bx
    shl bp, 1
    shl bp, 1
    push ax
    push dx
    mov si, ax
    mov cx, dx
    add ax, [v2_segment_bases+bp]
    adc dx, [v2_segment_bases+bp+2]
    jc .unwind
    test word [v2_cr0+2], 8000h
    jnz .paged
    ; Without paging the only possible high-word alias into VGA is A20.
    cmp byte [v2_a20], 0
    jne .bus_high
    and dx, 0ffefh
.bus_high:
    sub dx, 0ah
    cmp dx, 2
    jae .unwind
    mov bl, ah
    mov bh, dl
    and bx, 01f0h
%rep 4
    shr bx, 1
%endrep
    mov di, bx
    jmp .aperture
.paged:
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
    and bh, 7fh
%rep 3
    shr bx, 1
%endrep
    cmp dx, [v2_tlb_tags+bx]
    jne .unwind
    mov di, [v2_tlb_page_rights+bx]
    cmp byte [v2_cpl], 0
    je .paged_rights
    cmp byte [v2_cpl], 3
    jne .unwind
    mov bx, di
    and bh, 18h
    cmp bh, 18h                   ; user and writable, for PM16 and V86
    jne .unwind
.paged_rights:
    and di, 67ffh
    sub di, 60a0h                ; valid and already dirty, aperture page0..31
.aperture:
    cmp di, 32
    jae .unwind
    mov dx, di
    add di, 0a0h
    mov [v2_bulk_video_interval+SC_CODE_PAGE], di
    shl di, 1
    mov bx, [v2_physical_frames+di]
    mov dh, dl
    xor dl, dl
    add dx, 0a000h
    cmp bx, dx
    jne .unwind
    mov di, v2_bulk_video_interval
    mov [di+SC_FRAME], bx
    mov dx, bx
%rep 4
    shl dx, 1
%endrep
    mov [di+SC_PHYSICAL], dx
    mov dl, bh
    xor dh, dh
%rep 4
    shr dx, 1
%endrep
    mov [di+SC_PHYSICAL+2], dx
    mov word [di+SC_REFERENCE], 0
    and ax, 0fffh
    sub si, ax
    sbb cx, 0
    jnc .start
    ; A segment starting in this page clips the interval at offset zero.
    add si, ax                  ; restore original low16, no underflow now
    sub ax, si
    xor si, si
    xor cx, cx
    jmp .base
.start:
    xor ax, ax
.base:
    mov [di+SC_FIRST], si
    mov [di+SC_FIRST+2], cx
    mov [di+SC_OFFSET], ax
    mov bx, 0fffh
    sub bx, ax
    mov ax, [v2_segment_limits+bp]
    mov dx, [v2_segment_limits+bp+2]
    sub ax, si
    sbb dx, cx
    jc .unwind
    jnz .span
    cmp bx, ax
    jbe .span
    mov bx, ax
.span:
    mov [di+SC_SPAN], bx
    pop dx
    pop ax
    pop bp
    clc
    ret
.unwind:
    pop dx
    pop ax
    pop bp
.deny:
    stc
    ret
%endif

%ifdef V2_CHECKED_COPY
%undef v2_video_write_interval
%elifdef V2_FAST_VGA_STORES
; Same admission for a single pure store. The caller has already decoded
; the instruction and has made no guest change. ES remains the code frame.
; CX is operand width. Return DI=frame offset on success.
v2_video_store_pointer:
    push cx
    call v2_video_write_interval
    pop cx
    jc .deny
    sub ax, [di+SC_FIRST]
    sbb dx, [di+SC_FIRST+2]
    jnz .deny
    dec cx
    add cx, ax
    jc .deny
    cmp cx, [di+SC_SPAN]
    ja .deny
    add ax, [di+SC_OFFSET]
    mov di, ax
.admitted:
    clc
    ret
.deny:
    stc
    ret
%endif

%ifndef V2_CHECKED_COPY
section .bss
v2_bulk_kind resb 1
v2_bulk_word resb 1
v2_bulk_access resb 1
v2_bulk_equal resb 1
v2_bulk_delta resw 1
v2_bulk_count resw 1
v2_bulk_source_frame resw 1
v2_bulk_source_offset resw 1
v2_bulk_source_physical resd 1
v2_bulk_source_reference resw 1
v2_bulk_destination_frame resw 1
v2_bulk_destination_offset resw 1
v2_bulk_destination_physical resd 1
v2_bulk_destination_reference resw 1
%ifdef V2_BULK_VIDEO_PROOF
v2_bulk_video_interval resb V2_SCALAR_ENTRY_BYTES
%endif
%ifdef V2_FAST_VGA_STORES
v2_video_store_seen resb 1       ; hint only, never a mapping or access proof
%endif
%endif
