; Selected post-BIOS BOOT state, not the physical386 power-on reset vector.
; Full DWORD guest state uses word pairs on the native8086 host.
section .text
v2_cpu_boot_state:
    push ax
    push cx
    push di
    push es
    push ds
    pop es
    cld
    xor ax, ax
    mov di, v2_arch_begin
    mov cx, (v2_arch_end-v2_arch_begin)/2
    rep stosw
    mov di, v2_debug_registers
    mov cx, 16
    rep stosw                    ; selected undefined initial DR values
    mov word [v2_regs+16], 7c00h
%ifdef MZ_LAYOUT_ENABLED
    mov al, [v2_boot_drive]
    mov [v2_regs+8], al             ; real INT13 boot drive,not a floppy alias
    xor ax, ax
%endif
    mov word [v2_eip], 7c00h
    mov word [v2_eflags], 0202h
    mov word [v2_cr0], 10h  ; selected checked386/noFPU post-BIOS profile
    mov word [v2_gdtr], 0ffffh
    mov word [v2_idtr], 03ffh
    mov byte [v2_a20], 1
    mov di, v2_segment_limits
    mov cx, 6
.limits:
    mov word [di], 0ffffh
    add di, 4
    loop .limits
    mov di, v2_segment_access
    mov al, 93h
    mov cx, 6
    rep stosb
    mov byte [v2_segment_access+1], 9bh
    mov di, v2_segment_attributes
    mov al, 1
    mov cx, 6
    rep stosb
    pop es
    pop di
    pop cx
    pop ax
    ret

; Physical bus address DX:AX. Preserve every bit except the actual A20 gate.
; Caller has already checked its segment and translated any linear address.
v2_map_physical:
    cmp dx, 80h
    jae .outside
    cmp byte [v2_a20], 0
    jne .size
    and dx, 0ffefh
.size:
    cmp dx, [v2_ram_limit_hi]
    jae .outside
.done:
    clc
    ret
.outside:
    mov ax, 0fe01h          ; native/profile boundary, NOT an invented guest PF
    stc
    ret

; Translation/host-pointer invalidation, never physical RAM discard. CR3 loads
; (including identical values), PG/PE changes and reset invoke this explicitly.
v2_tlb_flush:
    push ax
    push cx
    push di
    push es
    push ds
    pop es
    cld
    xor ax, ax
    cmp word [v2_tlb_nonempty], 0
    je .memos                    ; no valid translation was published
    ; The rights word carries validity. Leave conservative frame-group
    ; hints with the stale pointers: a later fill can reuse the pointer
    ; without republishing its group, and eviction still clears it.
    mov di, v2_tlb_page_rights
    mov cx, V2_TLB_SLOTS
    rep stosw
    mov [v2_tlb_nonempty], ax
.memos:
    mov word [v2_descriptor_live], 0 ; exact lazy expiry,including equal CR3
%ifdef V2_TEMPLATE_TRANSLATION
    call v2_tx_flush
%endif
%ifdef V2_DECODED_CACHE
    call v2_dc_flush
%endif
 .pointer_memos:
    call v2_scalar_clear
    mov di, v2_segment_frames
    mov cx, 6
    rep stosw
    mov di, v2_segment_references
    mov cx, 6
    rep stosw
    mov di, v2_segment_page_keys
    mov ax, 0ffffh
    mov cx, 6
    rep stosw
    xor ax, ax
    mov [v2_window_frame], ax
    mov [v2_window_length], ax
    mov [v2_direct_frame], ax
    mov [v2_direct_safe_end], ax
    mov word [v2_buffer_safe_end], v2_fetch_window-1
    pop es
    pop di
    pop cx
    pop ax
    ret

 ; CPL/VM change invalidates segment/fetch pointer memos, not cached page
; translations. CR3/PG/PE/A20/reset still use the full flush above.
v2_mapping_changed:
    V2_FLAT_CONTEXT_CHANGED
    push ax
    push cx
    push di
    push es
    push ds
    pop es
    cld
    jmp v2_tlb_flush.pointer_memos

; AL=0/1 from a fully validated gate-control instruction/service. A change
; expires translations/memos without clearing pending IRQs, shadows, dirty
; physical RAM or a provider transaction. Invalid control data is unsupported.
v2_set_a20:
    cmp al, 1
    ja .unsupported
    cmp al, [v2_a20]
    je .done
    mov [v2_a20], al
    call v2_tlb_flush
.done:
    clc
    ret
.unsupported:
    mov ax, 0fe04h
    stc
    ret

section .bss
resb ($-$$)&1
v2_arch_begin:
v2_regs resd 8             ; AX,CX,DX,BX,SP,BP,SI,DI, complete high halves
v2_segments resw 6         ; ES,CS,SS,DS,FS,GS
v2_segment_bases resd 6
v2_segment_limits resd 6
v2_segment_access resb 6
v2_segment_attributes resb 6
v2_gdtr resb 6
v2_idtr resb 6
v2_cr0 resd 1
v2_cr2 resd 1
v2_cr3 resd 1
v2_eip resd 1
v2_eflags resd 1
v2_retired resd 1
v2_a20 resb 1
v2_cpl resb 1              ; actual admitted privilege, not selector low bits
v2_arch_end:
v2_debug_registers resd 8        ; DR4/5 slots reserved,never guest-accessible
; Device/event state has its own reset/acceptance lifetime, not TLB lifetime.
v2_clock_pending resb 1
v2_irq_inservice resb 1
v2_interrupt_shadow resb 1
