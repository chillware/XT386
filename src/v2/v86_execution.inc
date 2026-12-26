; Original386 VM execution.
; Small cold privilege helpers, never a native guest/BIOS callback.
section .text
v2_cli_iopl:
    test word [v2_cr0], 1
    jz v2_vm_require_iopl.allowed
    push ax
    mov ax, [v2_eflags]
%rep 12
    shr ax, 1
%endrep
    and al, 3
    cmp al, [v2_cpl]
    pop ax
    jb v2_vm_gp
    clc
    ret
v2_vm_require_iopl:
    test word [v2_eflags+2], 2
    jz .allowed
    push ax
    mov ax, [v2_eflags]
    and ax, 3000h
    cmp ax, 3000h
    pop ax
    jne v2_vm_gp
.allowed:
    clc
    ret
v2_vm_privileged:
    test word [v2_cr0], 1
    jz v2_vm_require_iopl.allowed
    cmp byte [v2_cpl], 0
    je v2_vm_require_iopl.allowed
v2_vm_gp:
    mov al, 13
    xor dx, dx
    jmp v2_pm_fault

; VM always consults the cached386 TSS bitmap, independent of IOPL.
; AX=port survives success. CPU CPL is never patched for implicit reads.
v2_vm_io_permission:
    test word [v2_eflags+2], 2
    jnz .bitmap
    test word [v2_cr0], 1
    jz v2_vm_require_iopl.allowed
    push ax
    mov ax, [v2_eflags]
%rep 12
    shr ax, 1
%endrep
    and al, 3
    cmp al, [v2_cpl]
    pop ax
    jae v2_vm_require_iopl.allowed
.bitmap:
    call v2_vm_io_bitmap
    jc .failed
    jnz v2_vm_gp
.failed:
    ret

; AX=port. CF reports an incomplete lookup. On success ZF is set for
; permitted I/O and clear for a bit owned by the protected monitor.
v2_vm_io_bitmap:
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    mov [v2_vm_port], ax
    cmp byte [v2_system_TR+12], 1
    jne .denied
    mov bl, [v2_system_TR+10]
    and bl, 0fh
    cmp bl, 0bh
    jne .denied
    cmp word [v2_system_TR+8], 0
    jne .tss_valid
    cmp word [v2_system_TR+6], 103
    jb .denied
.tss_valid:
    mov ax, [v2_system_TR+2]
    mov dx, [v2_system_TR+4]
    add ax, 66h
    adc dx, 0
    jc .outside
    mov [v2_vm_io_linear], ax
    mov [v2_vm_io_linear+2], dx
    call .word
    jc .return
    ; Original8.3.2: bitmap base >= TSS limit means no admitted ports.
    cmp word [v2_system_TR+8], 0
    jne .map
    cmp ax, [v2_system_TR+6]
    jae .denied
.map:
    mov bx, [v2_vm_port]
    shr bx, 1
    shr bx, 1
    shr bx, 1
    xor dx, dx
    add ax, bx
    adc dx, 0
    mov bx, ax
    mov cx, dx
    add bx, 1
    adc cx, 0
    cmp cx, [v2_system_TR+8]
    ja .denied
    jb .within
    cmp bx, [v2_system_TR+6]
    ja .denied                    ; no complete permission word in this TSS
.within:
    add ax, [v2_system_TR+2]
    adc dx, [v2_system_TR+4]
    jc .outside
    mov [v2_vm_io_linear], ax
    mov [v2_vm_io_linear+2], dx
    call .word
    jc .return
    mov bx, [v2_vm_port]
    and bx, 7
    test al, [v2_vm_bit_masks+bx]
    jmp .return                  ; TEST left CF clear and ZF equal to permission
.denied:
    or al, 1                     ; no bitmap permits this port
    jmp .return
.outside:
    mov word [v2_stop], V2_FRONTIER
    stc
.return:
    mov byte [v2_page_system], 0
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
.word:
    call .byte
    jc .word_done
    mov [v2_vm_io_low], al
    add word [v2_vm_io_linear], 1
    adc word [v2_vm_io_linear+2], 0
    jc .word_outside
    call .byte
    jc .word_done
    mov ah, al
    mov al, [v2_vm_io_low]
    clc
.word_done:
    ret
.word_outside:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret
.byte:
    mov ax, [v2_vm_io_linear]
    mov dx, [v2_vm_io_linear+2]
    xor bx, bx
    V2_IMPLICIT_PROOF_BARRIER
    mov byte [v2_page_system], 1
    call v2_translate_linear
    mov byte [v2_page_system], 0    ; MOV preserves the actual CF result
    jc .byte_done
    call v2_resolve_ram
    jc .native_error
    V2_NOTE_VGA_READ si,1
    mov al, [es:si]
    clc
.byte_done:
    ret
.native_error:
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    stc
    ret

%ifndef V2_CHECKED_COPY
section .data
v2_vm_metadata db 'V2VM0001'
dw v2_page_system
v2_vm_bit_masks db 1,2,4,8,16,32,64,128
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_vm_port resw 1
v2_vm_io_linear resd 1
v2_vm_io_low resb 1
%endif ; shared native data
