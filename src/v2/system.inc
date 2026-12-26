; Original TR/LDTR word operations, not task switching or TSS memory use.
section .text
v2_system_reset:
    push ax
    push cx
    push di
    push es
    push ds
    pop es
    cld
    xor ax, ax
    mov di, v2_system_TR
    mov cx, 13
    rep stosw
    pop es
    pop di
    pop cx
    pop ax
    ret

v2_system_group:
    test word [v2_cr0], 1
    jz v2_mode_frontier          ; realUD delivery not added by this subset
    V2_FETCH8 v2_step_return
    mov [v2_modrm], al
    and al, 38h
    cmp al, 28h
    ja v2_mode_frontier
    mov [v2_system_operation], al
    mov byte [v2_operand_width], 2 ; independent of66 and CS.D
    call v2_modrm_after_byte
    jc v2_step_return
    test word [v2_eflags+2], 2
    jz .vm_valid
    mov al, 6
    xor dx, dx
    call v2_pm_fault
    jmp v2_step_return
.vm_valid:
    cmp byte [v2_system_operation], 20h
    jae .verify
    cmp byte [v2_system_operation], 10h
    jb .store
    call v2_vm_privileged         ; before any selector operand read
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je .source_register
    mov byte [v2_operand_write], 0
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    jmp .selector
.source_register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.selector:
    mov [v2_system_selector], ax
    test al, 4
    jnz .GP                     ; both system descriptors require GDT
    mov dx, ax
    and dx, 0fff8h
    jnz .descriptor
    cmp byte [v2_system_operation], 10h
    jne .GP
    or ax, ax
    jnz .outside                ; nonzero-null LDTR not silently admitted
    push ds
    pop es
    mov di, v2_system_LDTR
    mov cx, 13
    cld
    rep stosb                   ; AX0, selected invalid-cache policy
    jmp v2_retire
.verify:
    ; Reuse the selector query's checked operand/descriptor visibility path.
    mov al, [v2_system_operation]
    jmp v2_descriptor_query.after_decode
.descriptor:
    mov ax, dx
    add dx, 7
    cmp dx, [v2_gdtr]
    ja .GP
    xor dx, dx
    add ax, [v2_gdtr+2]
    adc dx, [v2_gdtr+4]
    jc .outside                 ; unrepresentable linear descriptor address
    mov [v2_system_address], ax
    mov [v2_system_address+2], dx
    mov byte [v2_operand_width], 8
    mov byte [v2_operand_write], 0
    mov cx, 7
    call v2_operand_ready.linear_ready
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
    and al, 1fh
    cmp byte [v2_system_operation], 10h
    je .ldt_type
    cmp al, 1
    je .present                 ; available 286-format TSS
    cmp al, 9
    jne .GP                     ; both busy TSS types are unavailable to LTR
    jmp .present
.ldt_type:
    cmp al, 2
    jne .GP
.present:
    test byte [v2_system_descriptor+5], 80h
    jz .NP
    cmp al, 1
    jne .system_flags
    cmp word [v2_system_descriptor+6], 0
    jne .outside                ; require the original 286 reserved word zero
.system_flags:
    test byte [v2_system_descriptor+6], 60h
    jnz .outside                ; original reserved system flags
    cmp byte [v2_system_operation], 10h
    je .publish_LDT
    mov ax, [v2_system_address]
    mov dx, [v2_system_address+2]
    add ax, 5
    adc dx, 0
    mov byte [v2_operand_width], 1
    mov byte [v2_operand_write], 2
    xor cx, cx
    call v2_operand_ready.linear_ready
    jc v2_step_return
    cmp word [v2_operand_first_frame], 0
    je .outside                 ; ignored ROM write cannot mark a TSS busy
    mov al, [v2_system_descriptor+5]
    or al, 2
    mov [v2_system_descriptor+5], al
    mov [v2_operand_value], al
    call v2_operand_store        ; real busy byte, no fallible call after it
    mov bx, v2_system_TR
    jmp .publish
.publish_LDT:
    mov bx, v2_system_LDTR
.publish:
    mov ax, [v2_system_selector]
    mov [bx], ax
    mov ax, [v2_system_descriptor+2]
    mov [bx+2], ax
    mov al, [v2_system_descriptor+4]
    mov ah, [v2_system_descriptor+7]
    mov [bx+4], ax
    mov ax, [v2_system_descriptor]
    xor dx, dx
    mov dl, [v2_system_descriptor+6]
    and dl, 0fh
    test byte [v2_system_descriptor+6], 80h
    jz .limit
%rep 12
    shl ax, 1
    rcl dx, 1
%endrep
    or ax, 0fffh
.limit:
    mov [bx+6], ax
    mov [bx+8], dx
    mov al, [v2_system_descriptor+5]
    mov [bx+10], al
    mov al, [v2_system_descriptor+6]
    mov [bx+11], al
    mov byte [bx+12], 1
    jmp v2_retire
.store:
    mov bx, v2_system_LDTR
    cmp byte [v2_system_operation], 0
    je .snapshot
    mov bx, v2_system_TR
.snapshot:
    mov ax, [bx]
    mov [v2_system_selector], ax
    cmp byte [v2_modrm_memory], 0
    je .destination_register
    mov byte [v2_operand_write], 2
    call v2_operand_ready
    jc v2_step_return
    mov ax, [v2_system_selector]
    mov [v2_operand_value], ax
    call v2_operand_store
    jmp v2_retire
.destination_register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_write_register
    jmp v2_retire
.GP:
    mov al, 13
    jmp .fault
.NP:
    mov al, 11
.fault:
    mov dx, [v2_system_selector]
    and dx, 0fffch               ; EXT0, TI/index retained, RPL discarded
    call v2_pm_fault             ; detected, no protected delivery claim
    jmp v2_step_return
.outside:
    mov al, 40
    call v2_pm_outside
    jmp v2_step_return

%ifndef V2_CHECKED_COPY
section .data
v2_system_metadata db 'V2TS0001'
dw v2_system_TR,v2_system_LDTR
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_system_TR resb 13             ; selector2/base4/limit4/access1/flags1/valid1
v2_system_LDTR resb 13
v2_system_selector resw 1
v2_system_operation resb 1
v2_system_descriptor resb 8
v2_system_address resd 1
%endif ; shared native data
