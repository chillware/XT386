; Successful protected segment validation,not a new architectural cache.
; Key:complete descriptor linear address,selector,validation class,CPL,return
; kind. Source RAM must still be resident and its eight CURRENT bytes must
; match. Writes elsewhere on that page do not change the proof. Eviction
; expires the page;CR3/PG/PE/A20/reset expire all entries via the live mask.
; Source table bounds run before lookup. Target checks,accessed-bit effects,
; ordered stack/frame checks and actual hidden-cache publication still run.
; No invalid/unsupported validation is cached. Cross-page sources stay checked.
; A16-bit live mask expires all proofs in one store,no generation/wrap issue.
; DS/ES/FS/GS follow the identical data-register validation path in protected.inc.
; Share that proof only;the actual destination remains in pm_destination for
; publication. CS and SS keep distinct type/privilege/presence rules and keys.
%unmacro V2_DESCRIPTOR_DESTINATION_KEY 0
%macro V2_DESCRIPTOR_DESTINATION_KEY 0
    mov ax, [v2_pm_destination]
    cmp ax, 6
    jb %%ready                 ; ES0,CS2,SS4 remain distinct
    cmp ax, 10
    ja %%ready                 ; unknown internal indices never gain a proof
    test al, 1
    jnz %%ready
    xor ax, ax                 ; DS6,FS8,GS10 share the ES data-validation key
%%ready:
%endmacro
section .text
v2_descriptor_key:
    mov bx, [v2_pm_descriptor_address]
%rep 3
    shr bx, 1
%endrep
    and bx, V2_DESCRIPTOR_SLOTS-1
    shl bx, 1
    mov ax, [v2_descriptor_bits+bx]
%rep 5
    shl bx, 1
%endrep
    add bx, v2_descriptor_memos
    ret

v2_descriptor_lookup:
    cmp byte [v2_provider_active], 0
    jne v2_descriptor_miss
    call v2_descriptor_key
    test [v2_descriptor_live], ax
    jz v2_descriptor_miss
    cmp word [bx+4], 0
    je v2_descriptor_miss
    mov ax, [v2_pm_descriptor_address]
    cmp ax, [bx]
    jne v2_descriptor_miss
    mov ax, [v2_pm_descriptor_address+2]
    cmp ax, [bx+2]
    jne v2_descriptor_miss
    mov ax, [v2_pm_selector]
    cmp ax, [bx+8]
    jne v2_descriptor_miss
    V2_DESCRIPTOR_DESTINATION_KEY
    cmp ax, [bx+10]
    jne v2_descriptor_miss
    mov al, [v2_cpl]
    mov ah, [v2_pm_outer_return]
    cmp ax, [bx+12]
    jne v2_descriptor_miss
    mov si, [bx+6]
    test word [v2_cr0+2], 8000h
    jz .physical_ready
    ; A conflict replacement in the finite TLB also ends this translation
    ; proof. Do not silently create an extra undocumented TLB lifetime.
    mov dx, [v2_pm_descriptor_address+2]
    mov ax, [v2_pm_descriptor_address]
    mov al, ah
    mov ah, dl
    and al, 0f0h
    and ah, 7fh
%rep 3
    shr ax, 1
%endrep
    mov si, ax
    test word [v2_tlb_page_rights+si], 4000h
    jz v2_descriptor_miss
    cmp [v2_tlb_tags+si], dx
    jne v2_descriptor_miss
    mov ax, [v2_tlb_page_rights+si]
    and ax, 07ffh
    cmp ax, [bx+6]
    jne v2_descriptor_miss
    mov si, [bx+6]
.physical_ready:
    shl si, 1
    mov ax, [bx+4]
    cmp ax, [v2_physical_frames+si]
    jne v2_descriptor_miss
    mov si, [bx+34]
    cmp byte [si+v2_frame_descriptors-v2_frame_reference], 0
    je v2_descriptor_miss
    push es
    mov es, ax
    mov di, [v2_pm_descriptor_address]
    and di, 0fffh
    mov si, bx
    add si, 26
    mov cx, 4
    cld
    repe cmpsw                 ; actual descriptor bytes,not a page epoch
    pop es
    jne v2_descriptor_miss
v2_descriptor_cache_hit:
    mov si, [bx+34]
    mov byte [si], V2_FRAME_TOUCHED
%assign I 0
%rep 2
    mov ax, [bx+16+I*2]
    mov [v2_pm_new_base+I*2], ax
    mov ax, [bx+20+I*2]
    mov [v2_pm_new_limit+I*2], ax
%assign I I+1
%endrep
    mov ax, [bx+24]
    mov [v2_pm_new_access], al
    mov [v2_pm_new_attributes], ah
%assign I 0
%rep 4
    mov ax, [bx+26+I*2]
    mov [v2_pm_descriptor+I*2], ax
%assign I I+1
%endrep
    clc
    ret
v2_descriptor_miss:
    stc
    ret

v2_descriptor_publish:
    cmp byte [v2_provider_active], 0
    jne .done
    cmp word [v2_operand_second_count], 0
    jne .done
    pushf
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    mov ax, [v2_operand_first_frame]
    or ax, ax
    jz .restored
    sub ax, [v2_first_frame]
    mov al, ah
    xor ah, ah
    cmp ax, [v2_frame_count]
    jae .restored              ; no video/adapterROM cache proof
    add ax, v2_frame_reference
    mov di, ax
    call v2_descriptor_key
    mov [bx+14], ax
    not ax
    and [v2_descriptor_live], ax
    mov word [bx+4], 0         ; valid only after the entire proof
    mov ax, [v2_pm_descriptor_address]
    mov [bx], ax
    mov ax, [v2_pm_descriptor_address+2]
    mov [bx+2], ax
    mov ax, [v2_pm_selector]
    mov [bx+8], ax
    V2_DESCRIPTOR_DESTINATION_KEY
    mov [bx+10], ax
    mov al, [v2_cpl]
    mov ah, [v2_pm_outer_return]
    mov [bx+12], ax
    mov [bx+34], di
    mov si, [v2_operand_first]
    mov cx, [v2_operand_first+2]
    mov ax, si
    mov al, ah
    mov ah, cl
    and al, 0f0h
%rep 4
    shr ax, 1
%endrep
    mov [bx+6], ax
    mov si, ax
%assign I 0
%rep 2
    mov ax, [v2_pm_new_base+I*2]
    mov [bx+16+I*2], ax
    mov ax, [v2_pm_new_limit+I*2]
    mov [bx+20+I*2], ax
%assign I I+1
%endrep
    mov al, [v2_pm_new_access]
    mov ah, [v2_pm_new_attributes]
    mov [bx+24], ax
%assign I 0
%rep 4
    mov ax, [v2_pm_descriptor+I*2]
    mov [bx+26+I*2], ax
%assign I I+1
%endrep
    mov byte [di+v2_frame_descriptors-v2_frame_reference], 1
    mov ax, [v2_operand_first_frame]
    mov [bx+4], ax
    mov ax, [bx+14]
    or [v2_descriptor_live], ax
.restored:
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    popf
.done:
    ret

section .data
v2_descriptor_bits:
%assign I 0
%rep V2_DESCRIPTOR_SLOTS
    dw 1<<I
%assign I I+1
%endrep
