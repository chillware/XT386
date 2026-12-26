; Retained original-386 absent-coprocessor contract. Post-BIOS CR0=10h already supplied by the v2 boot/reset.
; BUSY#/ERROR# inactive,PEREQ0: no transfer or invented coprocessor result.
; Only the checked decoder calls this cold body. Protected and VM #NM use
; the guest IDT. The MP0/TS1 ESC source disagreement stays closed.
section .text
v2_no_fpu:
    mov ax, [v2_cr0]
    cmp byte [v2_opcode], 09bh
    je .wait
    test al, 4
    jnz .nm
    test al, 8
    jz .escape
    test al, 2
    jz v2_mode_frontier
    jmp .nm
.wait:
    and al, 0ah
    cmp al, 0ah
    je .nm
    jmp v2_retire               ; EM alone does not trap WAIT
.nm:
    mov byte [v2_segment_limit_fault], 7
    jmp v2_step_return
.escape:
    V2_FETCH8 v2_step_return
    cmp al, 0c0h
    jae .done
    mov [v2_modrm], al
    and al, 7
    test byte [v2_address32], 1
    jnz .address32
    cmp byte [v2_modrm], 40h
    jae .mode16
    cmp al, 6
    jne .done
    mov al, 2
    jmp .tail
.mode16:
    mov al, 1
    cmp byte [v2_modrm], 80h
    jb .tail
    inc al
    jmp .tail
.address32:
    cmp al, 4
    jne .base32
    V2_FETCH8 v2_step_return
    and al, 7
.base32:
    cmp byte [v2_modrm], 40h
    jae .mode32
    cmp al, 5
    jne .done
    mov al, 4
    jmp .tail
.mode32:
    mov al, 1
    cmp byte [v2_modrm], 80h
    jb .tail
    mov al, 4
.tail:
    ; Branch displacement scratch has a disjoint instruction lifetime. This
    ; functional byte count survives checked page refills/provider helpers.
    mov [v2_displacement], al
.byte:
    V2_FETCH8 v2_step_return
    dec byte [v2_displacement]
    jnz .byte
.done:
    jmp v2_retire
