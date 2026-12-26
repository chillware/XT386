; Original386 CPL0 present-page route. Native8086, no guest callbacks/span journal.
; BX low byte is memory intent:0 read, nonzero write. DX:AX linear -> mapped
; physical; BX/CX/SI/DI/BP/DS/SS survive, ES/FLAGS volatile. CF1 preserves the
; first-prefix CPU/PIC and an explicit monitor/native failure, not fake PF.
%ifndef V2_SHARED_DATA_ONLY
section .text
v2_page_reset:
    mov byte [v2_page_system], 0
    push ax
    push cx
    push di
    push es
    push ds
    pop es
    cld
    xor ax, ax
    mov di, v2_page_state
    mov cx, (v2_page_state_end-v2_page_state)/2
    rep stosw
    pop es
    pop di
    pop cx
    pop ax
    ret

v2_translate_linear:
    test word [v2_cr0+2], 8000h
    jz v2_map_physical            ; same physical bypass for PG0
    push bx
    push si
    mov [v2_page_linear], ax
    mov [v2_page_linear+2], dx
    mov [v2_page_intent], bl
    mov word [v2_page_reason], 0
    mov al, [v2_cpl]
    or al, al
    je .privilege_valid
    cmp al, 3
    jne .privilege_domain
.privilege_valid:
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
    and bh, 7fh
    shr bx, 1
    shr bx, 1
    shr bx, 1                     ;2*((linear>>12)&7FF)
    test word [v2_tlb_page_rights+bx], 4000h
    jz .walk
    cmp [v2_tlb_tags+bx], dx       ;full high16; index supplies remaining4
    jne .walk
    or al, al
    je .hit_allowed
    ; IDT, TSS and destination kernel-stack references use supervisor rights
    ; even when the interrupted instruction ran at CPL3.
    cmp byte [v2_page_system], 0
    jne .hit_allowed
    test word [v2_tlb_page_rights+bx], 0800h
    jz .denied
    cmp byte [v2_page_intent], 0
    je .hit_allowed
    test word [v2_tlb_page_rights+bx], 1000h
    jz .denied
.hit_allowed:
    cmp byte [v2_page_intent], 0
    je .hit_frame
    test word [v2_tlb_page_rights+bx], 2000h
    jz .dirty
.hit_frame:
    ; Resident, fully permitted hits use only BX and SI as scratch.
    mov ax, [v2_tlb_page_rights+bx]
    and ax, 07ffh
    mov si, ax
    shl si, 1
    mov si, [v2_physical_frames+si]
    cmp [v2_tlb_frames+bx], si
    jne .refresh_frame
..@v2_page_quick_address:
    ; Rotate an 11-bit page into the two words of the physical address.
%rep 4
    ror ax, 1
%endrep
    mov dx, ax
    and dx, 007fh
    and ax, 0f000h
    mov si, [v2_page_linear]
    and si, 0fffh
    or ax, si
    pop si
    pop bx
    ret                          ; OR clears CF
.refresh_frame:
    push cx
    push di
    mov di, si
    jmp v2_page_frame_changed
.walk:
    mov [v2_page_slot], bx        ; only the checked walk needs persistent BX
    push cx
    push di
    jmp v2_page_walk
.denied:
    push cx
    push di
    jmp v2_page_denied
.dirty:
    mov [v2_page_slot], bx        ; the A/D store helper can clobber BX
    push cx
    push di
    ; First cached write: reread CURRENT physical leaf byte, preserving
    ; unrelated software edits. Table writes themselves never flush a TLB.
    mov ax, [v2_tlb_pte_tables+bx]
    mov dx, ax
%rep 4
    shr dx, 1
%endrep
%rep 12
    shl ax, 1
%endrep
    mov si, bx
    and si, 07feh
    shl si, 1
    or ax, si
    mov byte [v2_page_or_mask], 40h
    call v2_page_byte_or
    jc v2_page_return
    mov bx, [v2_page_slot]
    or word [v2_tlb_page_rights+bx], 2000h
    jmp v2_page_cached
.privilege_domain:
    push cx
    push di
    mov ax, 5
    jmp v2_page_frontier

v2_page_denied:
    mov dx, 1                    ; hit denial: no new page walk or A/D update
    jmp v2_page_fault
v2_page_walk_denied:
    ; Permission failure is present regardless of either accessed bit.
    ; Keep failed-walk A/D bytes unchanged, with no TLB publication.
    mov dx, 1
    jmp v2_page_fault
v2_page_walk:
    add word [v2_page_walks], 1
    adc word [v2_page_walks+2], 0
    mov byte [v2_page_stage], 0
    mov ax, [v2_page_linear]
    mov dx, [v2_page_linear+2]
    mov [v2_page_walk_linear], ax
    mov [v2_page_walk_linear+2], dx
    mov bx, dx
%rep 6
    shr bx, 1
%endrep
    shl bx, 1
    shl bx, 1                     ;directory index*4
    mov ax, [v2_cr3]
    mov dx, [v2_cr3+2]
    add ax, bx
    adc dx, 0
    call v2_page_entry_read
    jc v2_page_return
    mov [v2_page_pde], ax
    mov [v2_page_pde+2], dx
    mov byte [v2_page_stage], 1
    mov bx, [v2_walk_io]
    mov [v2_page_pde_address], bx
    mov bx, [v2_walk_io+2]
    mov [v2_page_pde_address+2], bx
    test al, 1
    jz .absent_directory
    test ax, 0198h                ;original reserved fields, not later PSE
    jnz .reserved
    and ax, 0f000h
    mov bx, [v2_page_slot]
    and bx, 07feh                 ;leaf index*2, independent of high LA bits
    shl bx, 1
    add ax, bx
    adc dx, 0
    call v2_page_entry_read
    jc v2_page_return
    mov [v2_page_pte], ax
    mov [v2_page_pte+2], dx
    mov byte [v2_page_stage], 3
    mov bx, [v2_walk_io]
    mov [v2_page_pte_address], bx
    mov bx, [v2_walk_io+2]
    mov [v2_page_pte_address+2], bx
    test al, 1
    jz .absent_leaf
    test ax, 0198h
    jnz .reserved
    cmp byte [v2_cpl], 0
    je .rights_allowed
    cmp byte [v2_page_system], 0
    jne .rights_allowed
    mov ax, [v2_page_pde]
    and ax, [v2_page_pte]
    test al, 4
    jz v2_page_walk_denied
    cmp byte [v2_page_intent], 0
    je .rights_allowed
    test al, 2
    jz v2_page_walk_denied
.rights_allowed:
    ; Source-admitted supervisor override: RW/US never deny CPL0. Preserve
    ; combined rights in the entry for later independently admitted CPL/VM.
    test byte [v2_page_pde], 20h
    jnz .leaf
    mov ax, [v2_page_pde_address]
    mov dx, [v2_page_pde_address+2]
    mov byte [v2_page_or_mask], 20h
    call v2_page_byte_or
    jc v2_page_return
.leaf:
    mov byte [v2_page_or_mask], 20h
    cmp byte [v2_page_intent], 0
    je .leaf_bits
    or byte [v2_page_or_mask], 40h
.leaf_bits:
    mov al, [v2_page_or_mask]
    and al, [v2_page_pte]
    cmp al, [v2_page_or_mask]
    je .translated
    mov ax, [v2_page_pte_address]
    mov dx, [v2_page_pte_address+2]
    call v2_page_byte_or
    jc v2_page_return
.translated:
    mov ax, [v2_page_pte]
    and ax, 0f000h
    mov dx, [v2_page_pte+2]
    mov bx, [v2_page_linear]
    and bx, 0fffh
    or ax, bx
    call v2_map_physical           ;A/D precede data physical-provider bounds
    jc v2_page_result_error
    ; Publish the complete translation only after successful A/D and bus
    ; classification. Original raw entry snapshots remain diagnostic only.
    mov bx, [v2_page_slot]
    mov cx, dx
%rep 4
    shl cx, 1
%endrep
    mov si, ax
%rep 12
    shr si, 1
%endrep
    or cx, si                     ;physical page0..2047
    or cx, 4000h                  ;valid, published last below
    mov si, [v2_page_pde]
    and si, [v2_page_pte]
    test si, 4
    jz .write_right
    or cx, 0800h
.write_right:
    test si, 2
    jz .dirty
    or cx, 1000h
.dirty:
    cmp byte [v2_page_intent], 0
    jne .dirty_set
    test byte [v2_page_pte], 40h
    jz .table
.dirty_set:
    or cx, 2000h
.table:
    mov si, [v2_page_pte_address+2]
%rep 4
    shl si, 1
%endrep
    mov di, [v2_page_pte_address]
%rep 12
    shr di, 1
%endrep
    or si, di
    mov [v2_tlb_pte_tables+bx], si
    mov si, [v2_page_linear+2]
    mov [v2_tlb_tags+bx], si
    mov [v2_tlb_page_rights+bx], cx
    mov word [v2_tlb_nonempty], 1 ; only after complete successful publication
    jmp v2_page_cached
.absent_directory:
    xor dx, dx
    jmp v2_page_fault
.absent_leaf:
    ; Project policy: an absent PTE faults without updating PDE.A or the PTE.
    xor dx, dx
    jmp v2_page_fault
.reserved:
    mov ax, 4
    jmp v2_page_frontier

v2_page_cached:
    mov bx, [v2_page_slot]
    mov ax, [v2_tlb_page_rights+bx]
    and ax, 07ffh
    mov si, ax
    shl si, 1
    mov di, [v2_physical_frames+si]
    cmp [v2_tlb_frames+bx], di
    jne v2_page_frame_changed      ; usual resident hit falls through
v2_page_physical_address:
    pop di
    pop cx
    jmp ..@v2_page_quick_address
v2_page_return:
    pop di
    pop cx
    pop si
    pop bx
    ret

v2_page_frame_changed:
    V2_TLB_SET_FRAME               ; register the group only on changed residency
    jmp v2_page_physical_address

v2_page_frontier:
    mov [v2_page_reason], ax
    mov word [v2_stop], V2_FRONTIER
    stc
    jmp v2_page_return
v2_page_fault:
    ; DX=P. No guest CR2 publication for native errors or source boundaries.
    cmp byte [v2_page_intent], 0
    je .privilege
    or dx, 2
.privilege:
    cmp byte [v2_page_system], 0
    jne .address
    cmp byte [v2_cpl], 3
    jne .address
    or dx, 4
.address:
    mov ax, [v2_page_linear]
    mov [v2_cr2], ax
    mov ax, [v2_page_linear+2]
    mov [v2_cr2+2], ax
    mov al, 14
    call v2_pm_fault
    jmp v2_page_return
v2_page_result_error:
    call v2_page_native_error
    jmp v2_page_return
v2_page_native_error:
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    stc
    ret                           ;physical helpers return to their own caller

; Physical-only aligned DWORD read. No recursive linear translation or
; borrowed operand records; a late provider fill is never read/published.
v2_page_entry_read:
    call v2_map_physical
    jc v2_page_native_error
    mov [v2_walk_io], ax
    mov [v2_walk_io+2], dx
    call v2_resolve_ram
    jc v2_page_native_error
    V2_NOTE_VGA_READ si,4
    mov ax, [es:si]
    mov dx, [es:si+2]
    clc
    ret

; Single-CPU virtual A/D byte store after current-byte read. Native failure
; retains previous real bytes. ROM ignores writes under the existing map.
v2_page_byte_or:
    call v2_map_physical
    jc v2_page_native_error
    mov [v2_walk_io], ax
    mov [v2_walk_io+2], dx
    call v2_resolve_ram
    jc v2_page_native_error
    mov ax, [v2_walk_io]
    mov dx, [v2_walk_io+2]
    call v2_operand_rom
    jz .done
    V2_NOTE_VGA_READ si,1
    mov al, [es:si]
    mov ah, al
    or al, [v2_page_or_mask]
    cmp al, ah
    je .done
    mov [es:si], al
    mov ax, [v2_walk_io]
    mov dx, [v2_walk_io+2]
    call v2_operand_written        ;physical dirty/SMC; cannot fail or allocate
.done:
    clc
    ret

%endif ; shared cold implementation

%ifndef V2_CHECKED_COPY
section .data
v2_page_metadata db 'V2PG0001'
dw v2_page_linear,v2_page_walk_linear,v2_page_pde,v2_page_pte
dw v2_page_pde_address,v2_page_pte_address,v2_page_intent,v2_page_reason
dw v2_page_stage,v2_page_walks,v2_tlb_frames,v2_tlb_tags,v2_tlb_page_rights,v2_tlb_pte_tables
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
resb ($-$$)&1
v2_page_state:
v2_page_linear resd 1
v2_page_walk_linear resd 1
v2_page_pde resd 1
v2_page_pte resd 1
v2_page_pde_address resd 1
v2_page_pte_address resd 1
v2_walk_io resd 1
v2_page_slot resw 1
v2_page_reason resw 1
v2_page_walks resd 1
v2_page_intent resb 1
v2_page_stage resb 1
v2_page_or_mask resb 1
v2_page_system resb 1
resb ($-v2_page_state)&1
v2_page_state_end:
%endif ; shared native data
