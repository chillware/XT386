; Original386 LAR/LSL.
; The memory selector is read before the implicit descriptor read. Neither
; descriptor presence nor its accessed bit is a segment-load side effect.
section .text
v2_descriptor_query:
    mov [v2_system_operation], al
    test word [v2_cr0], 1
    jz v2_invalid_opcode
    test word [v2_eflags+2], 2
    jnz v2_invalid_opcode
    mov byte [v2_operand_width], 2 ; selector,not destination width
    call v2_modrm_decode
    jc v2_step_return
    jmp .operand
.after_decode:
    mov [v2_system_operation], al
.operand:
    cmp byte [v2_modrm_memory], 0
    je .register
    mov byte [v2_operand_write], 0
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    jmp .selector
.register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.selector:
    mov [v2_system_selector], ax
    and ax, 0fffch
    jz .invisible
    mov ax, [v2_system_selector]
    and ax, 0fff8h
    mov dx, ax
    add dx, 7
    test byte [v2_system_selector], 4
    jnz .LDT
    cmp dx, [v2_gdtr]
    ja .invisible
    xor dx, dx
    add ax, [v2_gdtr+2]
    adc dx, [v2_gdtr+4]
    jc v2_mode_frontier
    jmp .descriptor
.LDT:
    cmp byte [v2_system_LDTR+12], 0
    je .invisible
    cmp word [v2_system_LDTR+8], 0
    jne .LDT_base
    cmp dx, [v2_system_LDTR+6]
    ja .invisible
.LDT_base:
    xor dx, dx
    add ax, [v2_system_LDTR+2]
    adc dx, [v2_system_LDTR+4]
    jc v2_mode_frontier
.descriptor:
    mov byte [v2_operand_width], 8
    mov byte [v2_operand_write], 0
    mov cx, 7
    mov byte [v2_page_system], 1
    call v2_operand_ready.linear_ready
    mov byte [v2_page_system], 0
    jc v2_step_return
    mov es, [v2_operand_first_frame]
    mov si, [v2_operand_first]
    and si, 0fffh
    mov di, v2_system_descriptor
    mov cx, 4
.read:
    call v2_pointer_word
    mov [di], ax
    add di, 2
    loop .read
    mov al, [v2_system_descriptor+5]
    test al, 10h
    jnz .segment
    and al, 0fh
    cmp al, 0
    je .invisible
    cmp al, 8
    je .invisible
    cmp al, 0ah
    je .invisible
    cmp al, 0dh
    je .invisible
    cmp byte [v2_system_operation], 3
    jne .LAR_gate
    cmp al, 4
    je .invisible
    cmp al, 5
    je .invisible
    cmp al, 0ch
    jae .invisible
    cmp al, 6
    je .invisible
    cmp al, 7
    je .invisible
    jmp .privilege
.LAR_gate:
    cmp byte [v2_system_operation], 2
    je .privilege              ; original LAR table admits6/7/E/F,even NP
    jmp .invisible             ; VERR and VERW reject all system types
.segment:
    and al, 0ch
    cmp al, 0ch                  ; conforming code ignores RPL
    je .visible
.privilege:
    mov al, [v2_system_descriptor+5]
    and al, 60h
%rep 5
    shr al, 1
%endrep
    mov dl, [v2_system_selector]
    and dl, 3
    cmp dl, al
    ja .invisible
    cmp [v2_cpl], al
    ja .invisible
.visible:
    cmp byte [v2_system_operation], 20h
    jae .verify
    cmp byte [v2_system_operation], 3
    je .limit
    mov ah, [v2_system_descriptor+5]
    xor al, al
    xor dx, dx
    mov dl, [v2_system_descriptor+6] ; Windows round-trips the limit nibble with the rights
    jmp .publish
.limit:
    mov ax, [v2_system_descriptor]
    xor dx, dx
    mov dl, [v2_system_descriptor+6]
    and dl, 0fh
    test byte [v2_system_descriptor+6], 80h
    jz .publish
%rep 12
    shl ax, 1
    rcl dx, 1
%endrep
    or ax, 0fffh
.publish:
    call v2_data_width
    mov bx, [v2_modrm_reg_pointer]
    call v2_write_register
    or word [v2_eflags], 40h
    jmp v2_retire
.invisible:
    and word [v2_eflags], 0ffbfh
    jmp v2_retire
.verify:
    mov al, [v2_system_descriptor+5]
    test al, 10h
    jz .invisible
    ; Verification checks type and privilege without loading the segment.
    test al, 8
    jz .verify_data
    cmp byte [v2_system_operation], 28h
    je .invisible                 ; VERW never admits code
    test al, 2
    jz .invisible
    jmp .verified
.verify_data:
    cmp byte [v2_system_operation], 28h
    jne .verified
    test al, 2
    jz .invisible
.verified:
    or word [v2_eflags], 40h
    jmp v2_retire
