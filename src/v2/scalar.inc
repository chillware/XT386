; Scalar MOV/binary-ALU replacement. A memo is a proved segment-offset
; interval in one translated page, with distinct read/write lifetimes. The
; checked route fills it only after all rights/limit/walk/residency checks.
; No scalar hit writes address scratch or materializes a value. ES:DI is the
; operand; SI owns its memo until the operation completes. BP/DS/SS survive.
; Cross-page or explicit system fallback uses SI=0 and the checked route
; (only a crossed2/4-byte operand uses the existing tiny bounce buffer).
; These entries are for explicit guest operands, never implicit system reads.
SC_FRAME equ 0
SC_FIRST equ 2                  ; complete32-bit segment offset
SC_SPAN equ 6                   ; greatest allowed delta, inclusive
SC_OFFSET equ 8                 ; frame offset of FIRST
SC_PHYSICAL equ 10              ; physical page base, complete32-bit
SC_REFERENCE equ 14
SC_READONLY equ 16
SC_CODE_PAGE equ 18             ; physical alias identity, published cold
SC_BYTE_END equ 20              ; exclusive address16 delta bound,0 invalid
SC_WORD_END equ 22              ; exclusive width2 delta bound,0 invalid
SC_STACK_END equ 24             ; WORD_END only when hidden SS.B=0
SC_OWNER equ 26                 ; multi-page bank metadata,never guest state
SC_BIT equ 28
SC_PAIR equ 30
section .text
; BX=selector byte index, all source validation already succeeded.
v2_scalar_forget_segment:
%ifdef V2_TEMPLATE_TRANSLATION
    call far [v2_tx_mem_segment_pointer]
%endif
    pushf
    push si
    mov si, [v2_scalar_segment_storage+bx]
%if V2_SCALAR_PAGES > 1
%assign R 0
%rep 2
    mov word [si+R*V2_SCALAR_ENTRY_BYTES+SC_FRAME], 0
    mov word [si+R*V2_SCALAR_ENTRY_BYTES+SC_BYTE_END], 0
    mov word [si+R*V2_SCALAR_ENTRY_BYTES+SC_WORD_END], 0
    mov word [si+R*V2_SCALAR_ENTRY_BYTES+SC_STACK_END], 0
%assign R R+1
%endrep
    cmp byte [v2_scalar_saved_active], 0
    je .done
    push bx
    shl bx, 1
    mov word [v2_scalar_masks+bx], 0
    mov word [v2_scalar_masks+bx+2], 0
    cmp byte [v2_scalar_live_active], 0
    je .restore_index
    mov [v2_scalar_current+bx], si
    add si, V2_SCALAR_ENTRY_BYTES
    mov [v2_scalar_current+bx+2], si
.restore_index:
    pop bx
.done:
%else
    push cx
    mov cx, 2
.clear:
    mov word [si+SC_FRAME], 0
    mov word [si+SC_BYTE_END], 0
    mov word [si+SC_WORD_END], 0
    mov word [si+SC_STACK_END], 0
    add si, V2_SCALAR_ENTRY_BYTES
    loop .clear
    pop cx
%endif
    pop si
    popf
    ret

v2_scalar_prepare:
    xor bx, bx
    mov bl, [v2_data_segment]
    shl bx, 1
    mov si, [v2_scalar_slots+bx]
    cmp byte [v2_operand_write], 0
    je .entry
    add si, V2_SCALAR_ENTRY_BYTES
.entry:
    mov al, [v2_provider_active]
    or al, [v2_page_system]
%if V2_SCALAR_PAGES > 1
    jnz .checked_miss
%else
    jnz .miss                    ; preserve full first-cause order outside ABI
%endif
    cmp word [si+SC_FRAME], 0
%if V2_SCALAR_PAGES > 1
    je .checked_miss
%else
    je .miss
%endif
    mov ax, [v2_immediate]
    mov dx, [v2_immediate+2]
    sub ax, [si+SC_FIRST]
    sbb dx, [si+SC_FIRST+2]
    ; Reject an out-of-page delta BEFORE adding width: a low-page borrow
    ; must not be cancelled by a word/dword ending inside the cached page.
    ; Published FIRST..FIRST+SPAN never wraps32bits and SPAN<=4095.
    or dx, dx
    jnz .miss
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    add ax, cx
    jc .miss                    ; no wrapped16-bit end inside a4KiB interval
    cmp ax, [si+SC_SPAN]
    ja .miss
    sub ax, cx
    add ax, [si+SC_OFFSET]
    mov di, ax
.hit:
    mov es, [si+SC_FRAME]
    mov bx, [si+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED             ; actual RAM hit takes its second chance
    clc
    ret
.miss:
%if V2_SCALAR_PAGES > 1
    push bp
    push di
    mov bp, si
    mov di, [v2_immediate]
    mov ax, [v2_immediate+2]    ; explicit high half for the cold bank hash
    call v2_scalar_recent
    pop di
    pop bp
    jc .checked_miss
    ; A copied L2 proof still has to prove the COMPLETE address and width.
    cmp word [si+SC_FRAME], 0
    je .checked_miss
    mov ax, [v2_immediate]
    mov dx, [v2_immediate+2]
    sub ax, [si+SC_FIRST]
    sbb dx, [si+SC_FIRST+2]
    or dx, dx
    jnz .checked_miss
    xor cx, cx
    mov cl, [v2_operand_width]
    dec cx
    add ax, cx
    jc .checked_miss
    cmp ax, [si+SC_SPAN]
    ja .checked_miss
    sub ax, cx
    add ax, [si+SC_OFFSET]
    mov di, ax
    jmp .hit
.checked_miss:
%endif
    push si
    call v2_operand_ready
    pop si
    jc .failed
.publish:
%ifdef V2_TEMPLATE_TRANSLATION
    call far [v2_tx_mem_forget_pointer]
%endif
    cmp byte [v2_page_system], 0
    jne .crossing                ; never publish a system override as guest memo
    cmp word [v2_operand_second_count], 0
    jne .crossing
    xor bx, bx
    mov bl, [v2_data_segment]
    mov al, [v2_segment_access+bx]
    and al, 0ch
    cmp al, 4
    je .expand_down
    shl bx, 1
    shl bx, 1
    push word [v2_segment_limits+bx+2]
    push word [v2_segment_limits+bx]
.publish_page:
    mov word [si+SC_FRAME], 0     ; publication after complete interval proof
    mov word [si+SC_BYTE_END], 0
    mov word [si+SC_WORD_END], 0
    mov word [si+SC_STACK_END], 0
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    mov di, ax
    and di, 0fffh
    and ax, 0f000h
    mov [si+SC_PHYSICAL], ax
    mov [si+SC_PHYSICAL+2], dx
    mov bx, ax
    mov bl, bh
    mov bh, dl
%rep 4
    shr bx, 1
%endrep
    mov [si+SC_CODE_PAGE], bx
    mov byte [si+SC_READONLY], 0
%ifdef V2_RUNTIME_CGA
    V2_CGA_OPEN_BUS .readonly
%endif
    cmp dx, 0ch
    jb .interval
    cmp dx, 10h
    jae .interval
.readonly:
    mov byte [si+SC_READONLY], 1
.interval:
    ; Page offsets are identical before/after4KiB translation/A20 mapping.
    ; Clip against zero and the inclusive upper bound selected above.
    ; This also handles the last offset page of an unaligned segment.
    mov ax, [v2_immediate]
    mov dx, [v2_immediate+2]
    sub ax, di
    sbb dx, 0
    jnc .page_begin
    xor ax, ax
    xor dx, dx
    xor bx, bx
    mov bl, [v2_data_segment]
    shl bx, 1
    shl bx, 1
    mov di, [v2_segment_bases+bx]
    and di, 0fffh
    jmp .begin
.page_begin:
    xor di, di
.begin:
    mov [si+SC_FIRST], ax
    mov [si+SC_FIRST+2], dx
    mov [si+SC_OFFSET], di
    mov cx, 4095
    sub cx, di
    pop ax
    pop dx
    sub ax, [si+SC_FIRST]
    sbb dx, [si+SC_FIRST+2]
    or dx, dx
    jnz .span
    cmp ax, cx
    jae .span
    mov cx, ax
.span:
    mov [si+SC_SPAN], cx
    mov es, [v2_operand_first_frame]
    mov di, [v2_operand_first]
    and di, 0fffh
    mov bx, es
    sub bx, [v2_first_frame]
    mov bl, bh
    xor bh, bh
    cmp bx, [v2_frame_count]
%ifdef V2_FAST_VGA_STORES
    jae .device
%else
    jae .crossing               ; direct devices use their checked read effects
%endif
    add bx, v2_frame_reference
    mov [si+SC_REFERENCE], bx
    cmp byte [si+SC_READONLY], 0
    jne .ready
    mov [si+SC_FRAME], es
    ; A separate address16 interval can omit high/borrow/context checks on
    ; hits. Clip atFFFF even when the hidden segment limit is larger: a
    ; wrapped below-FIRST subtraction must never match the next64KiB.
    cmp word [si+SC_FIRST+2], 0
    jne .ready
    mov cx, [si+SC_SPAN]
    inc cx
    mov ax, [si+SC_FIRST]
    neg ax                      ; distance to10000;0 means the full65536
    jz .narrow
    cmp cx, ax
    jbe .narrow
    mov cx, ax
.narrow:
    mov [si+SC_BYTE_END], cx
    dec cx                      ; width2 requires its second byte in interval
    mov [si+SC_WORD_END], cx
    test byte [v2_segment_attributes+2], 40h
    jnz .ready                  ; excluded SS32 stack form stays checked
    mov [si+SC_STACK_END], cx
.ready:
%if V2_SCALAR_PAGES > 1
    ; Remember the fixed L1's bank without copying a proof on first use.
    ; A later page miss saves this proof before replacing it.
    mov ax, si
    sub ax, v2_scalar_memos
    shl ax, 1
    add ax, v2_scalar_banks
    mov [si+SC_OWNER], ax
    mov word [si+SC_BIT], 0     ; newly checked proof has no saved copy yet
    cmp byte [v2_scalar_live_active], 0
    je .ready_fixed
    mov bx, ax
    mov bx, [bx+36]
    mov [bx], si               ; checked access supersedes the kernel alias
.ready_fixed:
    cmp byte [v2_code32],0
    jne .segment_proof_done
    call v2_segment_proof_remember
.segment_proof_done:
%endif
%ifdef V2_TEMPLATE_TRANSLATION
    call far [v2_tx_mem_publish_pointer]
%endif
    clc
.failed:
    ret
.expand_down:
    test byte [v2_segment_attributes+bx], 40h
    jz .crossing                 ; keep the 16-bit upper bound checked
    ; The whole candidate page must start strictly above the hidden limit.
    ; Linear and translated physical addresses share the low twelve bits.
    ; Preserve ES:DI from the checked access even when declining its memo.
    mov ax, [v2_operand_first]
    and ax, 0fffh
    mov cx, [v2_immediate]
    mov dx, [v2_immediate+2]
    sub cx, ax
    sbb dx, 0
    jc .crossing
    shl bx, 1
    shl bx, 1
    cmp dx, [v2_segment_limits+bx+2]
    jb .crossing
    ja .down_page
    cmp cx, [v2_segment_limits+bx]
    jbe .crossing
.down_page:
    mov ax, 0ffffh               ; upper bound of a B=1 expand-down segment
    push ax
    push ax
    jmp .publish_page
%ifdef V2_FAST_VGA_STORES
.device:
    cmp byte [v2_operand_write], 2
    jne .crossing
    cmp word [si+SC_CODE_PAGE], 0a0h
    jb .crossing
    cmp word [si+SC_CODE_PAGE], 0c0h
    jae .crossing
    mov byte [v2_video_store_seen], 1
%endif
.crossing:
    xor si, si
    clc
    ret

; Publish an ALREADY completed checked scalar interval. Group immediates
; retain their destination-before-immediate checks and final residency pass;
; only after that pass may they make the same proof available to later hits.
; No translation/provider read or guest mutation occurs in this publisher.
v2_scalar_publish:
    xor bx, bx
    mov bl, [v2_data_segment]
    shl bx, 1
    mov si, [v2_scalar_slots+bx]
    cmp byte [v2_operand_write], 0
    je .selected
    add si, V2_SCALAR_ENTRY_BYTES
.selected:
    jmp v2_scalar_prepare.publish

%if V2_SCALAR_PAGES > 1
; Public native-helper seam: same cold selection used by checked execution.
v2_scalar_bank_select:
    V2_SCALAR_SELECT bp,di,0
    ret
; Public full32-offset helper seam,AX:DI. Same hash as actual scalar lookup.
v2_scalar_bank_select32:
    V2_SCALAR_SELECT bp,di,ax
    ret

; A failed L1 may consult previously proved pages only in this live bank.
; AX survives (the high half of a flat32 EA). No guest access takes place.
%include "src/v2/segment_proof.inc"
v2_scalar_recent_flat32:
    cmp word [bp+SC_FRAME], 0
    je .lookup
    cmp word [bp+SC_BIT], 0
    jne .lookup
    push si
    mov si, bp
    call v2_scalar_save         ; first displacement keeps an unpublished L1
    pop si
.lookup:
    mov bx, [bp+SC_OWNER]
    or bx, bx
    jz .miss
    mov bx, [bx+34]
    cmp word [bx], 0
    je .miss
    push si
    push bp
    mov bp, [bp+SC_OWNER]
    V2_SCALAR_SELECT bp,di,ax
    cmp word [bp+SC_FRAME], 0
    je .restore
    mov si, ax
    mov bx, di
    sub bx, [bp+SC_FIRST]
    sbb si, [bp+SC_FIRST+2]
    jnz .restore
    cmp bx, [bp+SC_SPAN]
    ja .restore
    mov bx, [bp+SC_OWNER]
    mov bx, [bx+36]
    mov [bx], bp               ; no copy of an already checked bank entry
    mov byte [v2_scalar_live_active], 1
    add sp, 2
    pop si
    clc
    ret
.restore:
    pop bp
    pop si
.miss:
    stc
    ret

v2_scalar_recent:
    ; Save the displaced page,not every initial publication. The caller
    ; still checks the complete tag and requested width after a lookup.
    cmp word [bp+SC_FRAME], 0
    je .lookup
    ; A restored proof already occupies its saved slot. Frame and bank
    ; invalidation clear both copies; a checked replacement clears SC_BIT.
    cmp word [bp+SC_BIT], 0
    jne .lookup
    push si
    mov si, bp
    cmp byte [v2_scalar_saved_active], 0
    jne .save
    call v2_scalar_save
    pop si
    jmp .empty                 ; no older saved page could have matched
.save:
    call v2_scalar_save
    pop si
.lookup:
    cmp byte [v2_scalar_saved_active], 0
    je .empty
    mov bx, [bp+SC_OWNER]
    or bx, bx
    jz .empty
    mov bx, [bx+34]
    cmp word [bx], 0
    je .empty
    push ax
    push cx
    push si
    push di
    push es
    push bp
    mov bp, [bp+SC_OWNER]
    V2_SCALAR_SELECT bp,di,ax
    mov si, bp
    pop bp
    mov di, bp
    push ds
    pop es
    mov cx, V2_SCALAR_ENTRY_BYTES/2
    cld
    rep movsw
    pop es
    pop di
    pop si
    pop cx
    pop ax
    clc
    ret
.empty:
    stc
    ret

; Fixed L1 proofs keep the original hot ABI. Only a page displacement
; populates the recent-page bank,in any admitted execution mode.
; No guest value is copied or staged,only an already complete interval proof.
v2_scalar_save:
    cmp word [si+SC_FRAME], 0
    je .done
    cmp word [si+SC_OWNER], 0
    je .done
    push ax
    push bx
    push cx
    push si
    push di
    push bp
    push es
    mov bp, [si+SC_OWNER]
    mov di, [si+SC_FIRST]       ; OLD proved page,not the new operand EA
    V2_SCALAR_SELECT bp,di,[si+SC_FIRST+2]
    mov ax, [bp+SC_OWNER]
    mov [si+SC_OWNER], ax
    mov ax, [bp+SC_BIT]
    mov [si+SC_BIT], ax
    mov ax, [bp+SC_PAIR]
    mov [si+SC_PAIR], ax
    mov bx, [bp+SC_OWNER]
    mov bx, [bx+34]
    mov ax, [bp+SC_BIT]
    mov di, bp
    push ds
    pop es
    mov cx, V2_SCALAR_ENTRY_BYTES/2
    cld
    rep movsw
    or [bx], ax                 ; publication only after the entire proof copy
    mov byte [v2_scalar_saved_active], 1
    pop es
    pop bp
    pop di
    pop si
    pop cx
    pop bx
    pop ax
.done:
    ret
%endif

v2_scalar_read:
    or si, si
    jz .crossing
    xor dx, dx
    cmp byte [v2_operand_width], 1
    jne .wide
    xor ax, ax
    mov al, [es:di]
    ret
.wide:
    mov ax, [es:di]
    cmp byte [v2_operand_width], 4
    jne .done
    mov dx, [es:di+2]
.done:
    ret
.crossing:
    call v2_operand_read
    xor si, si                  ; preserve checked crossing ownership for RMW
    ret

; AX/DX value, ES:DI and SI from prepare/read. No allocating helper remains.
v2_scalar_write:
    or si, si
    jz .crossing
    cmp byte [si+SC_READONLY], 0
    jne .done
    cmp byte [v2_operand_width], 1
    jne .wide
    mov [es:di], al
    jmp .written
.wide:
    mov [es:di], ax
    cmp byte [v2_operand_width], 4
    jne .written
    mov [es:di+2], dx
.written:
    mov ax, di
    add ax, [si+SC_PHYSICAL]
    mov dx, [si+SC_PHYSICAL+2]
    jmp v2_operand_written      ; actual dirty/SMC effects, never pre-store
.done:
    ret
.crossing:
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    jmp v2_operand_store

section .data
v2_tight_string_source_memo dw 0
v2_scalar_slots:
%assign S 0
%rep 6
    dw v2_scalar_memos+S*2*V2_SCALAR_ENTRY_BYTES
%assign S S+1
%endrep
v2_scalar_segment_storage:
%assign S 0
%rep 6
    dw v2_scalar_memos+S*2*V2_SCALAR_ENTRY_BYTES
%assign S S+1
%endrep
%if V2_SCALAR_PAGES > 1
v2_scalar_bank_slots:
%assign S 0
%rep 6
    dw v2_scalar_banks+S*2*V2_SCALAR_META_BYTES
%assign S S+1
%endrep
v2_scalar_banks:
%assign B 0
%rep 12
    dw v2_segment_bases+(B/2)*4
%assign P 0
%rep V2_SCALAR_PAGES
    dw v2_scalar_saved_memos+(B*V2_SCALAR_PAGES+P)*V2_SCALAR_ENTRY_BYTES
%assign P P+1
%endrep
    dw v2_scalar_masks+B*2,v2_scalar_current+B*2,v2_scalar_current+(B^1)*2
    dw v2_scalar_memos+B*V2_SCALAR_ENTRY_BYTES
    times 22 db 0
%assign B B+1
%endrep
v2_scalar_slot_bits:
%assign B 0
%rep 16
    dw 1<<B
%assign B B+1
%endrep
%endif
%if V2_SCALAR_PAGES > 1
v2_scalar_bank_metadata db 'V2SM0007'
dw V2_SCALAR_PAGES,V2_SCALAR_ENTRY_BYTES,V2_SCALAR_ENTRY_BYTES,v2_scalar_memos,v2_scalar_banks,v2_scalar_current,v2_scalar_masks,v2_scalar_saved_memos,V2_SCALAR_PAGES*V2_SCALAR_ENTRY_BYTES,v2_scalar_saved_active,1,1
%else
v2_scalar_bank_metadata db 'V2SM0002'
dw V2_SCALAR_PAGES,V2_SCALAR_ENTRY_BYTES,V2_SCALAR_PAGES*V2_SCALAR_ENTRY_BYTES,v2_scalar_memos,v2_scalar_banks
%endif
