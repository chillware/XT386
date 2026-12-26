; v2 physical-map and replacement primitives. Native8086, no v1 routes/gates.
; File I/O, a page walker and a guest CPU are separate integrations, not proof
; supplied by this component. Page providers below are synchronous native APIs.
%define V2_PHYSICAL_PAGES 2048
%define V2_TLB_SLOTS 2048
; Checked implicit operands publish no scalar proof. Real translation,
; eviction, segment and context changes still expire affected proofs.
%macro V2_IMPLICIT_PROOF_BARRIER 0
%ifdef V2_TEMPLATE_TRANSLATION
    call v2_scalar_clear
%elifdef V2_DECODED_CACHE
    call v2_scalar_clear
%endif
%endmacro
%define V2_TLB_GROUP_SLOTS 128
%define V2_FRAME_LIMIT 128
; BX=TLB byte offset, DI=native frame or zero. AX/BX/DX survive. Expands
; in the paging code segment. A set bit means that group may refer to the
; owned frame; rebinding can leave an extra bit but cannot hide an alias.
%macro V2_TLB_SET_FRAME 0
    mov [v2_tlb_frames+bx], di
    or di, di
    jz %%done
    push ax
    mov ax, di
    sub ax, [v2_first_frame]
    mov al, ah
    xor ah, ah
    cmp ax, [v2_frame_count]
    jae %%restore                ; direct video is not an owned RAM frame
    mov si, ax
    shl si, 1
    mov al, bh                   ; 256 bytes per group of 128 pointers
    shl ax, 1
    mov di, ax
    mov ax, [v2_tlb_group_bits+di]
    or [v2_tlb_frame_groups+si], ax
%%restore:
    pop ax
%%done:
%endmacro
%ifdef V2_TEMPLATE_TRANSLATION
%define V2_SCALAR_PAGES 1       ; closed experiment keeps its old proof ABI
%elifdef V2_DECODED_CACHE
%define V2_SCALAR_PAGES 1
%else
%define V2_SCALAR_PAGES 16
%endif
%if V2_SCALAR_PAGES > 1
%define V2_SCALAR_ENTRY_BYTES 32
%define V2_SEG_PROOF_BYTES 26
%define V2_SEG_KEY_BYTES 14
%define V2_SEG_WAY_BYTES (V2_SEG_PROOF_BYTES+V2_SEG_KEY_BYTES)
%define V2_SEG_SET_BYTES (2*V2_SEG_WAY_BYTES+2)
%define V2_SCALAR_META_BYTES 64 ; base,16 proofs,mask/current/opposite pointers
%else
%define V2_SCALAR_ENTRY_BYTES 26
%define V2_SCALAR_META_BYTES V2_SCALAR_ENTRY_BYTES
%define v2_scalar_banks v2_scalar_memos
%endif
; Bank metadata -> complete read/write proof. Fold every LINEAR page nibble;
; FIRST/high-word/span and existing context expiry retain the full key.
; Cold selection only. A bank mask invalidates old proofs without clearing
;192 records. Publication sets its bit only AFTER the complete checked proof.
; %1=BP/SI/DI bank,%2=low offset,%3=high offset. The high half is explicit:
; fast address16 callers supply0,flat32 callers AX,displacement saves FIRST.
; Only BX/FLAGS and bank pointer change;AX/DX survive the cold lookup.
%macro V2_SCALAR_SELECT 3
%if V2_SCALAR_PAGES > 1
    push ax
    push dx
    mov dx, %3
    push %1
    mov bx, [%1]               ; actual hidden segment-base address
    add dx, [bx+2]
    mov bx, [bx]
    add bx, %2
    adc dx, 0                  ; complete32-bit LINEAR sum,including wrap
    mov bl, bh
    xor bh, bh
    and bl, 0f0h
    shr bx, 1
    shr bx, 1
    shr bx, 1
    ; BX=2*linear[15:12]. Mix16-bit high-half nibbles without CL shifts;
    ;64KiB-spaced Windows kernel data must not all select one bank slot.
    xor dl, dh
    mov dh, dl
%rep 4
    shr dh, 1
%endrep
    xor dl, dh
    and dl, 0fh
    shl dl, 1
    xor bl, dl
    mov ax, [v2_scalar_slot_bits+bx]
    add %1, bx
    mov %1, [%1+2]
    pop bx
    mov [%1+26], bx             ; owner metadata,not a guest address
    mov [%1+28], ax
    mov ax, [bx+38]
    mov [%1+30], ax             ; opposite bank's current-slot address
    mov bx, [bx+34]
    mov ax, [%1+28]
    test [bx], ax
    jnz %%valid
    mov word [%1], 0
    mov word [%1+20], 0
    mov word [%1+22], 0
    mov word [%1+24], 0
%%valid:
    pop dx
    pop ax
%endif
%endmacro
; L1 proof selection is one load. Context expiry resets this pointer to an
; invalid record;frame eviction clears every matching proof,including L1.
%macro V2_SCALAR_LAST 2
%if V2_SCALAR_PAGES > 1
    mov %1, v2_scalar_memos+%2*V2_SCALAR_ENTRY_BYTES
%else
    mov %1, v2_scalar_banks+%2*V2_SCALAR_META_BYTES
%endif
%endmacro
%macro V2_SCALAR_FROM_BANK 1
%if V2_SCALAR_PAGES > 1
    mov %1, [%1+40]
%endif
%endmacro
%macro V2_SCALAR_WRITE_CURRENT 1
%if V2_SCALAR_PAGES > 1
    add %1, V2_SCALAR_ENTRY_BYTES
%else
    add %1, V2_SCALAR_META_BYTES
%endif
%endmacro
; Stop-count instrumentation is a measurement-build option,not an opcode or
; guest-state seam. It runs only with published EIP/count,never per fast byte.
%macro V2_MEASURE_BOUNDARY 0
%ifdef V2_STOP_AT_RETIRED
    mov ax, [v2_retired+2]
    cmp ax, [v2_measure_next+2]
    jb %%ready
    ja %%due
    mov ax, [v2_retired]
    cmp ax, [v2_measure_next]
    jb %%ready
%%due:
    call v2_measure_boundary
%%ready:
%endif
%endmacro
%define V2_FRAME_TOUCHED 3       ; bit0 second chance,bit1 current audit window
%define V2_DESCRIPTOR_SLOTS 16
%define V2_DESCRIPTOR_BYTES 64
%macro V2_WORK_SET 0
    mov byte [v2_work_pending], 1
%ifdef V2_TEMPLATE_TRANSLATION
    mov byte [v2_tx_ok], 0
%else
    mov word [v2_direct_safe_end], 0 ; existing instruction-start guard owns exit
%endif
%endmacro
; Only a checked/cold caller,or a fast SS publisher with mandatory cold
; retirement,may use this. Reentry tests work before another fast instruction.
; Actual CS/map/code expiry is separate.
%macro V2_COLD_WORK_SET 0
%ifdef V2_TEMPLATE_TRANSLATION
    V2_WORK_SET                 ; preserve the closed experiment's entry ABI
%else
    mov byte [v2_work_pending], 1
%endif
%endmacro
; Native VGA read side effect for checked implicit/pointer/device reads.
; No guest translation/provider work here. Ordinary RAM/ROM only pay the
; frame-class check; all caller registers and native FLAGS survive. Offsets
; and byte counts describe actual,already admitted reads,never speculation.
%macro V2_NOTE_VGA_READ 2
%ifdef MZ_LAYOUT_ENABLED
    pushf
    push ax
    mov ax, es
    cmp ax, 0a000h
    jb %%done
    cmp ax, 0c000h
    jae %%done
    push si
    push cx
    lea si, [%1]
    mov cx, %2
    call far [v2_graphics_read_pointer]
    pop cx
    pop si
%%done:
    pop ax
    popf
%endif
%endmacro
%macro V2_CODE_INVALID 0
    mov word [v2_direct_safe_end], 0
%ifdef V2_TEMPLATE_TRANSLATION
    mov byte [v2_tx_ok], 0
%endif
%endmacro
; Full MZ lane context only;standalone component/legacy COM shims keep their
; existing classification. A page write/eviction does NOT change eligibility.
%macro V2_FLAT_CONTEXT_CHANGED 0
%ifdef MZ_LAYOUT_ENABLED
    mov byte [v2_flat32_eligible], 0
%endif
%endmacro

section .text
; Shared physical-page bitmap primitive,also used by the lazy provider.
; AX page -> BX byte index,DL mask. AX,ES,BP/DS/SS survive;DI/FLAGS volatile.
v2_valid_bit:
    mov bx, ax
    shr bx, 1
    shr bx, 1
    shr bx, 1
    mov di, ax
    and di, 7
    mov dl, [v2_bit_masks+di]
    ret

; Cold discard for a NEW guest/reset. Frame allocation survives. Caller owns
; backing validity/platform reset. This is NOT a mode/TLB flush or shutdown.
v2_memory_discard:
    push ax
    push bx
    push cx
    push di
    push es
    push ds
    pop es
    cld
    xor ax, ax
    mov di, v2_maps_begin
    mov cx, (v2_maps_end-v2_maps_begin)/2
    rep stosw
%if V2_SCALAR_PAGES > 1
    push si
    mov di, v2_scalar_memos
    mov si, v2_scalar_current
    mov cx, 12
    mov byte [v2_segment_proof_live],0
    call v2_scalar_initialize_banks
    pop si
%endif
%ifdef MZ_LAYOUT_ENABLED
    call v2_memory_window_reset_cs_in
%else
    call v2_memory_window_reset
%endif
    mov byte [v2_code_device_reference], 0
    mov di, v2_frame_pages
    mov ax, 0ffffh
    mov cx, V2_FRAME_LIMIT
    rep stosw
    mov di, v2_segment_page_keys
    mov cx, 6
    rep stosw                     ; FFFF cannot name an8MiB physical-map entry
    mov word [v2_clock_hand], 0
    ; Direct host VGA aperture, never a resident RAM frame or backing copy.
    mov di, v2_physical_frames+0a0h*2
    mov ax, 0a000h
    mov cx, 32
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .video
    mov di, v2_physical_frames+0b8h*2
    mov ax, 0b800h
    mov cx, 8                    ; forward the card's address window, including any mirror
%endif
.video:
    stosw
    add ax, 100h
    loop .video
%ifndef V2_CGA_PRESENTATION
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    jne .video_mapped
%endif
    call v2_vga_map_rom
%ifdef V2_RUNTIME_CGA
.video_mapped:
%endif
%endif
    pop es
    pop di
    pop cx
    pop bx
    pop ax
%ifdef V2_DECODED_CACHE
    call v2_dc_flush
%endif
%ifdef V2_TEMPLATE_TRANSLATION
    call v2_tx_reset
%endif
    ret

; Selected host VGA backend: expose ONLY a present,checksummed<=32KiB adapter
; ROM atC0000 and its actual native INT10 target. No copy,cache or host CALL.
; The virtual CPU executes this original ROM through its ordinary checks.
v2_vga_map_rom:
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push es
    mov word [v2_vga_rom_end], 0
    mov ax, 0c000h
    mov es, ax
    cmp word [es:0], 0aa55h
    jne .done
    xor ax, ax
    mov al, [es:2]
    or al, al
    jz .done
    cmp al, 64
    ja .done
%rep 9
    shl ax, 1
%endrep
    mov dx, ax
    mov cx, ax
    xor si, si
    xor al, al
.checksum:
    add al, [es:si]
    inc si
    loop .checksum
    or al, al
    jnz .done
    xor ax, ax
    mov es, ax
    mov bx, [es:42h]
%ifdef MZ_LAYOUT_ENABLED
    ; A saved ROM vector is usable only under this exact live mouse/video
    ; binding. Acquisition used documented driver APIs before guest startup.
    ; The original signature/checksum/physical-offset checks below still apply.
    cmp byte [v2_mouse_video_valid], 1
    jne .vector_ready
    cmp byte [v2_mouse_host_active], 1
    jne .vector_ready
    mov ax, [es:40h]
    cmp ax, [v2_mouse_video_hook]
    jne .vector_ready
    cmp bx, [v2_mouse_video_hook+2]
    jne .vector_ready
    mov ax, [es:0cch]
    cmp ax, [v2_mouse_video_owner]
    jne .vector_ready
    mov ax, [es:0ceh]
    cmp ax, [v2_mouse_video_owner+2]
    jne .vector_ready
    mov bx, [v2_mouse_video_rom+2]
    mov ax, [v2_mouse_video_rom]
    jmp .vector_offset
.vector_ready:
%endif
    mov ax, [es:40h]
.vector_offset:
    mov [v2_vga_candidate_offset], ax
    cmp bx, 0c000h
    jb .done
    cmp bx, 0c800h
    jae .done
    mov ax, bx
    sub ax, 0c000h
%rep 4
    shl ax, 1
%endrep
    add ax, [v2_vga_candidate_offset]
    jc .done
    cmp ax, dx
    jae .done
    mov ax, [v2_vga_candidate_offset]
    mov [v2_vga_bios_vector], ax
    mov [v2_vga_bios_vector+2], bx
    add dx, 4095
    and dx, 0f000h
    mov [v2_vga_rom_end], dx
    mov cx, dx
%rep 12
    shr cx, 1
%endrep
    push ds
    pop es
    mov di, v2_physical_frames+0c0h*2
    mov ax, 0c000h
.map:
    stosw
    add ax, 100h
    loop .map
.done:
    pop es
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret

; DX:AX is an already A20-mapped physical bus address. Caller must first do
; segment/paging/device checks. Return ES:SI/CF0 resident; CF1 nonresident or
; outside8MiB. BP,CX,DX,AX survive; BX,SI,ES and native FLAGS are volatile.
; Ordinary frame hits set their reference byte; direct video never does.
v2_physical_lookup:
    cmp dx, 80h
    jae .missing
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
    shr bx, 1
    shr bx, 1
    shr bx, 1
    mov es, [v2_physical_frames+bx]
    mov si, ax
    and si, 0fffh
    mov bx, es
    or bx, bx
    jz .missing
    sub bx, [v2_first_frame]
    mov bl, bh
    xor bh, bh
    cmp bx, [v2_frame_count]
    jae .direct_device
    mov byte [v2_frame_reference+bx], V2_FRAME_TOUCHED
    clc
    ret                         ; ordinary RAM must not restore host video
.direct_device:
%ifdef V2_HOST_HEARTBEAT
    call v2_heartbeat_restore
%endif
    clc
    ret
.missing:
    stc
    ret

; Resolve a classified ordinary RAM address, after logical/A20 checks. Cold
; miss providers receive AX=physical page and ES=the actual4KiB frame. CF1/AX
; is a native provider failure, NEVER a guest fault. They preserve BP/DS/SS.
; A provider may clobber other volatile registers; no pointer is retained over
; its call. Caller publishes no guest context/PIC/retirement until success.
; Bounds FE01 and invalid native cache ownership FE02 are monitor errors.
; They are distinct from provider short-transfer FF01/seek-mismatch FF02.
v2_resolve_ram:
    cmp byte [v2_provider_active], 0
    jne .ownership_error
    cmp dx, 80h
    jae .bounds
    call v2_physical_lookup
    jc .miss
    ret
.miss:
    mov [v2_request_offset], si
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
    shr bx, 1
    shr bx, 1
    shr bx, 1
    shr bx, 1
    mov [v2_request_page], bx
    call v2_count_touched_page
    call v2_clock_victim
    jc .ownership_error
    mov [v2_victim_slot], bx
    mov si, bx
    shl si, 1
    cmp byte [v2_frame_dirty+bx], 0
    je .unmap
    call v2_slot_segment
    mov ax, [v2_frame_pages+si]
    cmp ax, V2_PHYSICAL_PAGES
    jae .ownership_error
%ifdef V2_TEMPLATE_TRANSLATION
    call v2_scalar_clear         ; retained experiment's pending-store barrier
%endif
    mov byte [v2_provider_active], 1
    call v2_write_page
    mov byte [v2_provider_active], 0
    jc .provider_error
.unmap:
    mov bx, [v2_victim_slot]
    mov si, bx
    shl si, 1
    mov di, [v2_frame_pages+si]
    cmp di, 0ffffh
    je .empty
    cmp di, V2_PHYSICAL_PAGES
    jae .ownership_error
    call v2_memory_window_evict ; only after a successful spill,old tag intact
%ifdef V2_DECODED_CACHE
    push ax
    mov ax, di
    call v2_dc_invalidate
    pop ax
%endif
%ifdef V2_TEMPLATE_TRANSLATION
    push ax
    mov ax, di
    call v2_tx_evict
    pop ax
%endif
    cmp byte [v2_frame_descriptors+bx], 0
    jz .descriptor_gone
    push bx
    mov bx, di
    call v2_descriptor_forget_page
    pop bx
.descriptor_gone:
    mov byte [v2_has_code+di], 0 ; callback consumed the old bank before erasure
    shl di, 1
    mov word [v2_physical_frames+di], 0
    mov word [v2_frame_pages+si], 0ffffh
    mov byte [v2_frame_dirty+bx], 0
    call v2_slot_segment
    mov ax, es
    call v2_forget_frame
.empty:
    ; FFFF is either a reset-unused frame (all aliases discarded) or a
    ; failed-fill frame (old aliases already forgotten before that read).
    ; It cannot have a published pointer. Do not scan2048 TLB slots merely
    ; to populate an unused frame; actual eviction still invalidates them.
    mov bx, [v2_victim_slot]
    call v2_slot_segment
    mov ax, [v2_request_page]
    ; A synchronous provider does not change proofs for other resident
    ; frames. The old frame's aliases were invalidated before reuse above;
    ; local volatile pointers are still reacquired after the actual call.
%ifdef V2_TEMPLATE_TRANSLATION
    call v2_scalar_clear         ; keep the closed experiment's old barrier
%endif
    mov byte [v2_provider_active], 1
    call v2_read_page
    mov byte [v2_provider_active], 0
    jc .provider_error
    ; Publish only after the complete fill. Late failure keeps its actual
    ; partial frame bytes but exposes no mapping to them.
    mov bx, [v2_victim_slot]
    mov si, bx
    shl si, 1
    mov ax, [v2_request_page]
    mov [v2_frame_pages+si], ax
    mov byte [v2_frame_reference+bx], V2_FRAME_TOUCHED
    call v2_slot_segment
    mov di, [v2_request_page]
    shl di, 1
    mov [v2_physical_frames+di], es
    mov si, [v2_request_offset]
    xor ax, ax
    mov [v2_memory_error], ax
    clc
    ret
.bounds:
    mov ax, 0fe01h
    jmp .provider_error
.ownership_error:
    mov ax, 0fe02h
.provider_error:
    mov [v2_memory_error], ax
    stc
    ret

; BX=segment byte index, DI=checked physical-map byte index, DX:AX=the
; already segmented/translated/A20-mapped address. A memo never substitutes
; for those checks. No pointer survives an allocating call without direct
; eviction invalidation. SI,ES return the current frame; BP/DS/SS survive.
v2_segment_resolve:
    cmp byte [v2_provider_active], 0
    jne v2_resolve_ram.ownership_error
    cmp dx, 80h
    jae v2_resolve_ram.bounds
    cmp [v2_segment_page_keys+bx], di
    jne .miss
    mov es, [v2_segment_frames+bx]
    mov si, ax
    and si, 0fffh
    mov di, [v2_segment_references+bx]
    or di, di                     ; direct video has no RAM replacement byte
    jnz .RAM_reference
%ifdef V2_HOST_HEARTBEAT
    call v2_heartbeat_restore
%endif
    jmp .done
.RAM_reference:
    mov byte [di], V2_FRAME_TOUCHED              ; memo hits still take their second chance
.done:
    clc
    ret
.miss:
    mov [v2_memo_slot], bx
    mov [v2_memo_key], di
    call v2_resolve_ram
    jc .failed
    mov bx, [v2_memo_slot]
    mov di, [v2_memo_key]
    mov [v2_segment_page_keys+bx], di
    mov [v2_segment_frames+bx], es
    mov ax, es
    sub ax, [v2_first_frame]
    mov al, ah
    xor ah, ah
    xor di, di
    cmp ax, [v2_frame_count]
    jae .reference
    add ax, v2_frame_reference
    mov di, ax
.reference:
    mov [v2_segment_references+bx], di
    clc
.failed:
    ret

; BX=owned slot -> ES frame; AX volatile. No page data is copied.
v2_slot_segment:
    mov ax, bx
    mov ah, al
    xor al, al
    add ax, [v2_first_frame]
    mov es, ax
    ret

; Select only; no data write, provider I/O, dirty clearing or unmapping here.
; Each visit gives a referenced frame one second chance. With a valid hand,
; at most count+1 visits are needed, including the all-referenced case.
; BX=victim/CF0; CF1 when no frame allocation exists. AX/FLAGS volatile.
; No pins/generations.
v2_clock_victim:
    cmp word [v2_frame_count], 0
    je .empty
    mov bx, [v2_clock_hand]
.visit:
    test byte [v2_frame_reference+bx], 1
    je .selected
    and byte [v2_frame_reference+bx], 0feh ; audit bit must survive replacement
    inc bx
    cmp bx, [v2_frame_count]
    jb .visit
    xor bx, bx
    jmp .visit
.selected:
    mov ax, bx
    inc ax
    cmp ax, [v2_frame_count]
    jb .advanced
    xor ax, ax
.advanced:
    mov [v2_clock_hand], ax
    clc
    ret
.empty:
    stc
    ret

; AX=old owned native frame segment. Cold invalidation of aliases. A stale
; translation's tag/PA/rights/original-PTE remain; only its host pointer dies.
; All segment memo pointers and the fetch window obey the same lifetime.
v2_forget_frame:
    push bx
    mov bx, ax
    sub bx, [v2_first_frame]
    mov bl, bh
    xor bh, bh
    shl bx, 1
    mov cx, [v2_tlb_frame_groups+bx]
    jcxz .tlb_done
    mov word [v2_tlb_frame_groups+bx], 0
    mov bx, cx
    push dx
    push es
    push ds
    pop es                      ; SCASW must scan DS's pointer table
    pushf
    cld                         ; caller's native DF survives,as before
    mov dx, v2_tlb_frames
.group:
    shr bx, 1
    jnc .next_group
    mov di, dx
    mov cx, V2_TLB_GROUP_SLOTS
.search:
    repne scasw                 ; stop on each alias,including the last slot
    jne .next_group
    mov word [di-2], 0
    jcxz .next_group
    jmp .search
.next_group:
    or bx, bx
    jz .scanned
    inc dh                      ; next group, exactly 256 bytes
    jmp .group
.scanned:
    popf
    pop es
    pop dx
.tlb_done:
    pop bx
    mov di, v2_segment_frames
    mov cx, 6
.segment:
    cmp [di], ax
    jne .next_segment
    mov word [di], 0
    mov word [di+v2_segment_page_keys-v2_segment_frames], 0ffffh
    mov word [di+v2_segment_references-v2_segment_frames], 0
.next_segment:
    add di, 2
    loop .segment
    cmp [v2_direct_frame], ax
    jne .near_window
    mov word [v2_direct_frame], 0
    V2_CODE_INVALID
.near_window:
    cmp [v2_window_frame], ax
    jne .done
    mov word [v2_window_frame], 0
    mov word [v2_window_length], 0
    mov word [v2_buffer_safe_end], v2_fetch_window-1
.done:
    call v2_scalar_forget_frame
    ret

; AX=evicted native frame. Kept in the memory component so standalone
; physical-map controls exercise the same invalidation, without a CPU import.
v2_scalar_forget_frame:
%ifdef V2_TEMPLATE_TRANSLATION
    call far [v2_tx_mem_clear_pointer]
%endif
    mov di, v2_scalar_memos
    mov cx, 12
.next:
    cmp [di], ax
    jne .keep
    mov word [di], 0
    mov word [di+20], 0
    mov word [di+22], 0
    mov word [di+24], 0
.keep:
    add di, V2_SCALAR_ENTRY_BYTES
    loop .next
%if V2_SCALAR_PAGES > 1
    cmp byte [v2_segment_proof_live],0
    je .alternate_done
    push di
    mov di,v2_segment_proof_sets
    mov cx,4
.alternate:
    cmp [di],ax
    jne .next_way
    mov word [di],0
.next_way:
    cmp [di+V2_SEG_WAY_BYTES],ax
    jne .next_set
    mov word [di+V2_SEG_WAY_BYTES],0
.next_set:
    add di,V2_SEG_SET_BYTES
    loop .alternate
    pop di
.alternate_done:
    ; Only live banks can contain reusable proofs. Ordinary real-mode DOS
    ; never populates them;no192-record scan is paid there on eviction.
    cmp byte [v2_scalar_saved_active], 0
    je .saved_done
    push bx
    push si
    mov si, v2_scalar_masks
    mov cx, 12
.bank:
    cmp word [si], 0
    je .empty_bank
    push cx
    mov cx, V2_SCALAR_PAGES
.saved:
    cmp [di], ax
    jne .saved_keep
    mov word [di], 0
    mov word [di+20], 0
    mov word [di+22], 0
    mov word [di+24], 0
.saved_keep:
    add di, V2_SCALAR_ENTRY_BYTES
    loop .saved
    pop cx
    jmp .next_bank
.empty_bank:
    add di, V2_SCALAR_PAGES*V2_SCALAR_ENTRY_BYTES
.next_bank:
    add si, 2
    loop .bank
    pop si
    pop bx
.saved_done:
%endif
    ret

; Invalidate complete scalar proofs before provider/system reentry. Kept
; in the memory component so physical-only controls use the same lifetime.
; Preserve FLAGS as well as registers: callers may still own a carry result.
v2_scalar_clear:
    pushf
%if V2_SCALAR_PAGES > 1
    mov byte [v2_segment_proof_live],0
%endif
%ifdef V2_TEMPLATE_TRANSLATION
    call far [v2_tx_mem_clear_pointer]
%endif
    push si
%if V2_SCALAR_PAGES > 1
    mov si, v2_scalar_memos
%assign R 0
%rep 12
    mov word [si+R*V2_SCALAR_ENTRY_BYTES], 0
    mov word [si+R*V2_SCALAR_ENTRY_BYTES+20], 0
    mov word [si+R*V2_SCALAR_ENTRY_BYTES+22], 0
    mov word [si+R*V2_SCALAR_ENTRY_BYTES+24], 0
%assign R R+1
%endrep
    cmp byte [v2_scalar_saved_active], 0
    je .done
    mov word [v2_scalar_saved_active], 0
    cmp byte [v2_scalar_live_active], 0
    je .clear_masks
    mov byte [v2_scalar_live_active], 0
%assign R 0
%rep 12
    mov word [v2_scalar_current+R*2], v2_scalar_memos+R*V2_SCALAR_ENTRY_BYTES
%assign R R+1
%endrep
.clear_masks:
%assign R 0
%rep 12
    mov word [v2_scalar_masks+R*2], 0
%assign R R+1
%endrep
.done:
%else
    push cx
    mov si, v2_scalar_memos
    mov cx, 12*V2_SCALAR_PAGES
.next:
    mov word [si], 0
    mov word [si+20], 0
    mov word [si+22], 0
    mov word [si+24], 0
    add si, V2_SCALAR_ENTRY_BYTES
    loop .next
    pop cx
%endif
    pop si
    popf
    ret

%if V2_SCALAR_PAGES > 1
; New-guest initialization only. Ordinary context expiry keeps the current
; slot but invalidates it and its bank mask;no owner/pair republishing loop.
v2_scalar_initialize_banks:
    mov word [si+v2_scalar_masks-v2_scalar_current], 0
    mov [si], di
    mov word [di], 0
    mov word [di+20], 0
    mov word [di+22], 0
    mov word [di+24], 0
    mov word [di+26], 0          ; no L2 owner until a cold selection
    push si
    test cl, 1
    jnz .write
    add si, 2
    jmp .pair
.write:
    sub si, 2
.pair:
    mov [di+30], si
    pop si
    add di, V2_SCALAR_ENTRY_BYTES
    add si, 2
    loop v2_scalar_initialize_banks
    ret
%endif

section .data
; Set only from actual DOS allocation, never from an assumed free-memory size.
v2_first_frame dw 0
v2_tlb_group_bits:
%assign G 0
%rep V2_TLB_SLOTS/V2_TLB_GROUP_SLOTS
    dw 1<<G
%assign G G+1
%endrep
v2_frame_count dw 0
v2_clock_hand dw 0
v2_request_page dw 0
v2_request_offset dw 0
v2_victim_slot dw 0
v2_memory_error dw 0
v2_provider_active db 0
v2_code_device_reference db 0   ; direct backend code is not a RAM cache slot
v2_bit_masks db 1,2,4,8,16,32,64,128
v2_memo_slot dw 0
v2_memo_key dw 0
; Selected guest RAM chip-select,after A20 mapping;tables retain8MiB capacity.
v2_ram_limit_hi dw 80h
v2_extended_kib dw 7168
v2_vga_rom_end dw 0
v2_vga_bios_vector dw 0,0
v2_vga_candidate_offset dw 0
; Completed native transfers and distinct ordinary physical RAM pages requested.
; Direct VGA/adapter-ROM apertures are not RAM backing pages. Totals reset with
; the new-guest memory maps;per100000 is the run-normalized rate,not a window.
v2_memory_counter_metadata db 'V2MC0001'
dw v2_backing_fills,v2_dirty_spills,v2_zero_fills,v2_touched_pages
v2_memory_window_metadata db 'V2MW0001'
dw v2_memory_window_completed,v2_memory_window_last_end
dw v2_memory_window_last_length,v2_memory_window_last_distinct
dw v2_memory_window_total_distinct,v2_memory_window_maximum
dw v2_memory_window_partial_instructions,v2_memory_window_partial_distinct
dw v2_memory_window_bitmap,v2_frame_reference,v2_frame_pages

section .text
v2_count_touched_page:
    pushf
    push ax
    push bx
    push dx
    push di
    mov ax, [v2_request_page]
    call v2_valid_bit
    test [v2_touched_bitmap+bx], dl
    jnz .done
    or [v2_touched_bitmap+bx], dl
    add word [v2_touched_pages], 1
    adc word [v2_touched_pages+2], 0
.done:
    pop di
    pop dx
    pop bx
    pop ax
    popf
    ret

; Descriptor proofs watch physical pages,including aliases. These helpers
; never allocate/read guest RAM or change architecture/native register ABI.
v2_descriptor_forget_page:
    pushf
    push ax
    push cx
    push si
    mov si, v2_descriptor_memos
    mov cx, V2_DESCRIPTOR_SLOTS
.next:
    cmp [si+6], bx
    jne .kept
    mov word [si+4], 0
    mov ax, [si+14]
    not ax
    and [v2_descriptor_live], ax
.kept:
    add si, V2_DESCRIPTOR_BYTES
    loop .next
    mov si, bx
    shl si, 1
    mov ax, [v2_physical_frames+si]
    sub ax, [v2_first_frame]
    mov al, ah
    xor ah, ah
    cmp ax, [v2_frame_count]
    jae .frame_gone
    mov si, ax
    mov byte [v2_frame_descriptors+si], 0
.frame_gone:
    pop si
    pop cx
    pop ax
    popf
    ret

v2_descriptor_clear:
    pushf
    cmp word [v2_descriptor_live], 0
    je .done
    push cx
    push si
    mov si, v2_descriptor_memos
    mov cx, V2_DESCRIPTOR_SLOTS
.next:
    mov word [si+4], 0
    add si, V2_DESCRIPTOR_BYTES
    loop .next
    mov word [v2_descriptor_live], 0
    pop si
    pop cx
.done:
    popf
    ret

section .bss
resb ($-$$)&1
v2_maps_begin:
%ifndef V2_STARTUP_OVERLAP
v2_tlb_nonempty resw 1           ; reset with maps; only a completed walk sets it
%endif
v2_physical_frames resw V2_PHYSICAL_PAGES
%ifdef V2_STARTUP_OVERLAP
v2_tlb_nonempty resw 1
%endif
;8-byte/slot translation structure: index carries low4 page bits; tags stores
;the full high16 linear bits. Packed PA/RW/US/D/valid and physical PTE-table
;page semantics are in paging.inc. Eviction clears frames, never valid tags.
v2_tlb_frames resw V2_TLB_SLOTS
v2_tlb_tags resw V2_TLB_SLOTS
v2_tlb_page_rights resw V2_TLB_SLOTS
v2_tlb_pte_tables resw V2_TLB_SLOTS
v2_tlb_frame_groups resw V2_FRAME_LIMIT
v2_segment_frames resw 6
v2_segment_page_keys resw 6
v2_segment_references resw 6
v2_window_frame resw 1
v2_window_length resw 1
v2_frame_reference resb V2_FRAME_LIMIT
v2_frame_dirty resb V2_FRAME_LIMIT
v2_frame_pages resw V2_FRAME_LIMIT
v2_has_code resb V2_PHYSICAL_PAGES ; bit0fetch;bit1compiler-tracked chunks
v2_descriptor_live resw 1        ;16 validity bits,not an epoch/generation
v2_descriptor_memos resb V2_DESCRIPTOR_SLOTS*V2_DESCRIPTOR_BYTES
v2_frame_descriptors resb V2_FRAME_LIMIT ; eviction-only marker,off store hot path
v2_scalar_memos resb 12*V2_SCALAR_ENTRY_BYTES
%if V2_SCALAR_PAGES > 1
v2_scalar_saved_memos resb 12*V2_SCALAR_PAGES*V2_SCALAR_ENTRY_BYTES
v2_segment_proof_sets resb 4*V2_SEG_SET_BYTES
v2_segment_proof_scratch resb V2_SEG_KEY_BYTES
v2_segment_proof_live resw 1
v2_scalar_current resw 12
v2_scalar_masks resw 12
v2_scalar_saved_active resw 1
v2_scalar_live_active resb 1
%endif
v2_backing_fills resd 1
v2_dirty_spills resd 1
v2_zero_fills resd 1
v2_touched_pages resd 1
v2_touched_bitmap resb 256
v2_maps_end:
%include "src/v2/memory_windows.inc"
