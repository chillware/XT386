; Real/owned reflected-query virtual BIOS15.
; No native guest frame/IP/SP edit, protected BIOS callback or IRQ clearing.
section .text
v2_bios_memory:
    test word [v2_cr0], 1
    jnz .vm
    test word [v2_cr0+2], 8000h
    jnz v2_mode_frontier
    test word [v2_eflags+2], 0fffeh ; RF is not a firmware eligibility bit
    jnz v2_mode_frontier
    test word [v2_eflags], 100h
    jnz v2_mode_frontier
    jmp .length
.vm:
    mov ax, [v2_eflags+2]
    and ax, 0fffeh
    cmp ax, 2
    jne v2_mode_frontier
    cmp byte [v2_cpl], 3
    jne v2_mode_frontier
    test word [v2_eflags], 100h ; exact owned escape,any IOPL;TF remains closed
    jne v2_mode_frontier
    mov ax, [v2_regs]
    cmp ah, 87h
    jne .query_vm
    ; The monitor owns A20 during a reflected move. Do not switch address
    ; spaces underneath its page tables or the mapped firmware stub.
    cmp byte [v2_a20], 1
    jne v2_mode_frontier
.query_vm:
    cmp ax, 2400h
    je v2_mode_frontier
    cmp ax, 2401h
    je v2_mode_frontier         ; no unchecked A20 transition while paging
.length:
    mov bx, bp
    sub bx, [v2_instruction_start]
    cmp bx, 2
    jne v2_mode_frontier
    cmp byte [v2_b87_active], 0
    jne v2_mode_frontier
    test word [v2_eflags+2], 2
    jnz .service               ; event path checked the current mapped stub
    call v2_memory_signature
    jc v2_step_return
.service:
    mov ax, [v2_regs]
    cmp ah, 87h
    je v2_bios87
    cmp ah, 88h
    je .size
    cmp ax, 2400h
    jb .missing
    cmp ax, 2402h
    ja .missing
    cmp al, 2
    je .query
    call v2_set_a20
.query:
    xor ax, ax
    mov al, [v2_a20]
    jmp .result
.size:
    mov ax, [v2_extended_kib]
.result:
    mov [v2_regs], ax
    and word [v2_eflags], 0fffeh
    jmp v2_retire
.missing:
    mov byte [v2_regs+1], 86h
    or word [v2_eflags], 1
    jmp v2_retire

v2_memory_signature:
    mov ax, 0fe40h
    mov dx, 0fh
    call v2_resolve_ram
    jc .native
    mov di, v2_memory_rom
    mov cx, 23
.byte:
    mov al, [es:si]
    cmp al, [di]
    jne .bad
    inc si
    inc di
    loop .byte
    clc
    ret
.bad:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret
.native:
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    stc
    ret

v2_bios87:
    cmp byte [v2_kbc_pending], 0
    jne v2_mode_frontier
    cmp byte [v2_kbc_full], 0
    jne v2_mode_frontier
    mov word [v2_b87_done], 0
    mov cx, [v2_regs+4]
    cmp cx, 8000h
    ja .bad
    mov [v2_b87_left], cx
    xor bx, bx
    jcxz .length
    mov bx, cx
    shl bx, 1
    dec bx
.length:
    mov [v2_b87_last], bx
    mov ax, [v2_regs+24]
    cmp ax, 0ffd0h
    ja .bad
    xor dx, dx
    add ax, [v2_segment_bases]
    adc dx, [v2_segment_bases+2]
    jc .bad
    mov [v2_b87_table], ax
    mov [v2_b87_table+2], dx
    add ax, 47
    adc dx, 0
    jc .bad
    ; Preflight the complete writable span before changing any descriptor.
    ; Keep physical page numbers, never host frame pointers. A table can
    ; straddle two unrelated pages, including at a 64 KiB linear carry.
    mov word [v2_b87_index], 0
.read_table:
    mov ax, [v2_b87_table]
    mov dx, [v2_b87_table+2]
    add ax, [v2_b87_index]
    adc dx, 0
    mov bx, 2
    call v2_translate_linear
    jnc .translated
    test word [v2_cr0+2], 8000h
    jnz v2_step_return           ; page fault or native error
    jmp .bad                     ; nonpaged physical range failure
.translated:
    call v2_operand_rom
    jz .bad
    mov bx, [v2_b87_index]
    or bx, bx
    jz .save_page
    test ax, 0fffh
    jnz .read_byte
    mov bx, 4
.save_page:
    mov [v2_b87_pages+bx], ax
    mov [v2_b87_pages+bx+2], dx
.read_byte:
    call v2_b87_get
    jc .native
    mov bx, [v2_b87_index]
    mov [v2_b87_buffer+bx], al
    inc word [v2_b87_index]
    cmp word [v2_b87_index], 48
    jb .read_table
    mov si, v2_b87_buffer
    mov cx, 8
.null:
    cmp byte [si], 0
    jne .bad
    inc si
    loop .null
    cmp byte [v2_b87_buffer+13], 0
    jne .bad
    cmp word [v2_b87_buffer+46], 0
    jne .bad
    mov si, v2_b87_buffer+16
    call v2_b87_descriptor
    jc .bad
    mov [v2_b87_source], ax
    mov [v2_b87_source+2], dx
    mov si, v2_b87_buffer+24
    call v2_b87_descriptor
    jc .bad
    mov [v2_b87_target], ax
    mov [v2_b87_target+2], dx
    cmp dx, 10h
    jae .target_valid
    add ax, [v2_b87_last]
    adc dx, 0
    cmp dx, 0ch                ; no part of the transfer may write ROM
    jae .bad
.target_valid:
    mov word [v2_b87_buffer+8], 0ffffh
    mov ax, [v2_b87_table]
    mov [v2_b87_buffer+10], ax
    mov al, [v2_b87_table+2]
    mov [v2_b87_buffer+12], al
    mov word [v2_b87_buffer+14], 0
    mov word [v2_b87_buffer+32], 0ffffh
    mov word [v2_b87_buffer+34], 0
    mov word [v2_b87_buffer+36], 09b0fh
    mov word [v2_b87_buffer+38], 0
    mov ax, [v2_segments+4]
    xor dx, dx
%rep 4
    shl ax, 1
    rcl dx, 1
%endrep
    mov word [v2_b87_buffer+40], 0ffffh
    mov [v2_b87_buffer+42], ax
    mov [v2_b87_buffer+44], dl
    mov byte [v2_b87_buffer+45], 93h
    test word [v2_eflags+2], 2
    jnz .commit
    mov byte [v2_b87_active], 1
    mov al, 1
    call v2_set_a20
.commit:
    mov di, 8
    mov cx, 5
    call v2_b87_commit_table
    jc .native
    mov di, 14
    mov cx, 2
    call v2_b87_commit_table
    jc .native
    mov di, 32
    mov cx, 8
    call v2_b87_commit_table
    jc .native
    mov di, 40
    mov cx, 6
    call v2_b87_commit_table
    jc .native
    mov di, 21
    call v2_b87_accessed
    jc .native
    mov di, 29
    call v2_b87_accessed
    jc .native
.word:
    cmp word [v2_b87_left], 0
    je .success
    mov ax, [v2_b87_source]
    mov dx, [v2_b87_source+2]
    call v2_b87_get
    jc .native
    mov [v2_b87_buffer+48], al
    mov ax, [v2_b87_source]
    mov dx, [v2_b87_source+2]
    add ax, 1
    adc dx, 0
    call v2_b87_get
    jc .native
    mov [v2_b87_buffer+49], al
    mov ax, [v2_b87_target]
    mov dx, [v2_b87_target+2]
    mov bl, [v2_b87_buffer+48]
    call v2_b87_put
    jc .native
    mov ax, [v2_b87_target]
    mov dx, [v2_b87_target+2]
    add ax, 1
    adc dx, 0
    mov bl, [v2_b87_buffer+49]
    call v2_b87_put
    jc .native
    add word [v2_b87_source], 2
    adc word [v2_b87_source+2], 0
    add word [v2_b87_target], 2
    adc word [v2_b87_target+2], 0
    inc word [v2_b87_done]
    dec word [v2_b87_left]
    jmp .word
.success:
    cmp byte [v2_b87_active], 0
    je .returned
    xor al, al
    call v2_set_a20
    mov byte [v2_b87_active], 0
.returned:
    mov byte [v2_regs+1], 0
    and word [v2_eflags], 0fffeh
    or word [v2_eflags], 40h
    jmp v2_retire
.bad:
    mov byte [v2_regs+1], 2
    or word [v2_eflags], 1
    and word [v2_eflags], 0ffbfh
    jmp v2_retire
.native:
    mov [v2_native_error], ax
    cmp byte [v2_b87_active], 0
    je .unwound
    xor al, al
    call v2_set_a20
    mov byte [v2_b87_active], 0
.unwound:
    mov word [v2_stop], V2_NATIVE_ERROR
    jmp v2_step_return

v2_b87_descriptor:
    mov al, [si+5]
    and al, 9eh
    cmp al, 92h
    jne .bad
    cmp word [si+6], 0
    jne .bad
    cmp word [v2_b87_left], 0
    je .base
    mov ax, [v2_b87_last]
    cmp [si], ax
    jb .bad
.base:
    mov ax, [si+2]
    xor dx, dx
    mov dl, [si+4]
    ; A 24-bit base plus the unsigned last offset fits in DX:AX.
    push ax
    push dx
    add ax, [v2_b87_last]
    adc dx, 0
    cmp dx, [v2_ram_limit_hi]
    pop dx
    pop ax
    jae .bad
    clc
    ret
.bad:
    stc
    ret

v2_b87_accessed:
    test byte [v2_b87_buffer+di], 1
    jnz .done
    or byte [v2_b87_buffer+di], 1
    mov cx, 1
    jmp v2_b87_commit_table
.done:
    clc
    ret
v2_b87_commit_table:
    mov [v2_b87_index], di
    mov [v2_b87_range_left], cx
.byte:
    mov ax, [v2_b87_pages]
    mov dx, [v2_b87_pages+2]
    mov si, [v2_b87_index]
    mov bx, ax
    add ax, si
    xor bx, ax
    test bx, 1000h
    jz .mapped
    and ax, 0fffh
    or ax, [v2_b87_pages+4]
    mov dx, [v2_b87_pages+6]
.mapped:
    mov bl, [v2_b87_buffer+si]
    call v2_b87_put
    jc .done
    inc word [v2_b87_index]
    dec word [v2_b87_range_left]
    jnz .byte
    clc
.done:
    ret

; Physical BIOS addresses. Complete each source byte before ordered target
; writes; no pointer survives a provider. No recursive page walk or fake PF.
v2_b87_get:
    call v2_map_physical
    jc .done
    call v2_resolve_ram
    jc .done
    V2_NOTE_VGA_READ si,1
    mov al, [es:si]
    clc
.done:
    ret
v2_b87_put:
    mov [v2_b87_byte], bl
    call v2_map_physical
    jc .done
    mov [v2_b87_physical], ax
    mov [v2_b87_physical+2], dx
    call v2_resolve_ram
    jc .done
    mov bl, [v2_b87_byte]
    mov [es:si], bl
    mov ax, [v2_b87_physical]
    mov dx, [v2_b87_physical+2]
    call v2_operand_written
    clc
.done:
    ret

%ifndef V2_CHECKED_COPY
section .bss
v2_b87_active resb 1
v2_b87_byte resb 1
v2_b87_done resw 1
v2_b87_left resw 1
v2_b87_last resw 1
v2_b87_table resd 1
v2_b87_pages resd 2
v2_b87_source resd 1
v2_b87_target resd 1
v2_b87_physical resd 1
v2_b87_index resw 1
v2_b87_range_left resw 1
v2_b87_buffer resb 50
%endif ; shared native data
