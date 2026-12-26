; Main-code entry paths for checked scalar helpers. The cold implementation
; retains all walks, first writes, faults, frame refreshes and diagnostics.
%macro V2_MAIN_TRANSLATE_LINEAR 1
    test word [v2_cr0+2], 8000h
    jz v2_map_physical
    ; DX:AX and BL are the original address and intent at every slow exit.
    ; ES is volatile under the translation ABI; all general registers other
    ; than the mapped address survive.
    mov es, di
    mov di, bx
    mov bl, ah
    mov bh, dl
    and bx, 7ff0h
%rep 3
    shr bx, 1
%endrep
    test word [v2_tlb_page_rights+bx], 4000h
    jz .checked
    cmp [v2_tlb_tags+bx], dx
    jne .checked
    cmp byte [v2_cpl], 0
    je .supervisor
    cmp byte [v2_cpl], 3
    jne .checked
    cmp byte [v2_page_system], 0
    jne .supervisor
    test word [v2_tlb_page_rights+bx], 0800h
    jz .checked
    test di, 00ffh
    jz .resident
    test word [v2_tlb_page_rights+bx], 1000h
    jz .checked
    jmp .dirty
.supervisor:
    test di, 00ffh
    jz .resident
.dirty:
    test word [v2_tlb_page_rights+bx], 2000h
    jz .checked
.resident:
    push dx
    mov dx, [v2_tlb_frames+bx]
    test dx, dx
    jz .frame_changed
    mov bx, [v2_tlb_page_rights+bx]
    and bx, 07ffh
    shl bx, 1
    cmp dx, [v2_physical_frames+bx]
    jne .frame_changed
.resident_hit:
    pop dx
    shr bx, 1
%rep 4
    ror bx, 1
%endrep
    mov dx, bx
    and dx, 007fh
    and bx, 0f000h
    and ax, 0fffh
    or ax, bx
    mov bx, di
    mov di, es
    ret
.frame_changed:
    pop dx
.checked:
    mov bx, di
    mov di, es
    call far [%1]
    ret
%endmacro

; BX is the segment index. Prove the same normal read/write rights that the
; cold helper tests before limits. On denial the original helper decides
; #SS versus #GP, with the original address and intent left untouched.
%macro V2_MAIN_MEMORY_RIGHTS 1
    test word [v2_eflags+2], 2
    jnz .valid
    test byte [v2_segment_attributes+bx], 1
    jz .checked
    cmp byte [v2_operand_write], 0
    jne .write
    test byte [v2_segment_access+bx], 8
    jz .valid
    jmp .readable_or_writable
.write:
    test byte [v2_segment_access+bx], 8
    jnz .checked
.readable_or_writable:
    test byte [v2_segment_access+bx], 2
    jz .checked
.valid:
    clc
    ret
.checked:
    call far [%1]
    ret
%endmacro
