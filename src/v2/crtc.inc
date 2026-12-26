; Selected virtual CGA indexed state. MC6845 cursor/start address widths,
; original BIOS cursor/shape order, and explicit readable-state profile.
; Two independent register banks by direct human choice. No raster engine,
; card forwarding, invented status timing or claim of two complete displays.
; AX=exact byte port. CF1: unclaimed/pre-effect frontier, AX preserved.
; CF0: IN AL result / OUT committed. BX/CX/SI/DI scratch, BP survives.
%ifdef V2_SPLIT_CORE
section .cold
%else
section .text
%endif
v2_crtc_reset:
    mov di, v2_crtc_banks
    mov cx, 2
.bank:
    mov word [di], 0600h          ; index0, cursor-start6
    mov word [di+2], 7            ; cursor-end7, start-high0
    mov word [di+4], 0
    mov word [di+6], 0
    add di, 8
    loop .bank
    mov byte [v2_crtc_mode], 29h
    ret

v2_crtc_in:
    cmp ax, 03dah
    je .host_status
    cmp ax, 03d5h
    je .data
    cmp ax, 03d4h
    je .index
    cmp ax, 03b4h
    je .mono_index
    cmp ax, 03b5h
    je .mono_data
    cmp ax, 03bah
    jne .no
.absent:
    mov al, 0ffh                 ; no status/raster receiver at03BA
    clc
    ret
.index:
    mov di, v2_crtc_banks
    jmp .read_index
.mono_index:
    mov di, v2_crtc_banks+8
.read_index:
    mov al, [di]                 ; declared virtual latch readback
    clc
    ret
.data:
    mov di, v2_crtc_banks
    jmp .read_data
.mono_data:
    mov di, v2_crtc_banks+8
.read_data:
    call v2_crtc_slot
    jc .no
    mov al, [di+bx+1]
    clc
    ret
.no:
    stc
    ret
.host_status:
    ; Selected color presentation backend only. Guest IOPL/bitmap is checked
    ; by v2_port_in before this call; native card supplies every status bit.
    ; This also performs the card's real attribute flipflop reset on a read.
    push dx
    mov dx, 03dah
    in al, dx
    pop dx
    clc
    ret

v2_crtc_out:
    cmp ax, 03d9h
    je .host_color
    cmp ax, 03d4h
    je .index
    cmp ax, 03d5h
    je .data
    cmp ax, 03d8h
    je .mode
    cmp ax, 03b4h
    je .mono_index
    cmp ax, 03b5h
    je .mono_data
    cmp ax, 03bah
    jne .no
.done:
    clc
    ret
.index:
    mov di, v2_crtc_banks
    jmp .write_index
.mono_index:
    mov di, v2_crtc_banks+8
.write_index:
    mov al, [v2_io_output_value]
    and al, 1fh
    mov [di], al
    jmp .done
.data:
    mov di, v2_crtc_banks
    jmp .write_data
.mono_data:
    mov di, v2_crtc_banks+8
.write_data:
    call v2_crtc_slot
    jc .no
    mov al, [v2_io_output_value]
    and al, [v2_crtc_masks+bx]
    mov [di+bx+1], al
    jmp .done
.mode:
    mov al, [v2_io_output_value]
    and al, 3fh
    cmp al, 09h
    je .store_mode
    cmp al, 29h
    jne .no
.store_mode:
    mov [v2_crtc_mode], al         ; direct I/O never rewrites BDA shadows
    jmp .done
.host_color:
    push dx
    mov dx, 03d9h
    mov al, [v2_io_output_value]
    out dx, al                   ; actual selected card,not virtual BDA state
    pop dx
    jmp .done
.no:
    stc
    ret

v2_crtc_slot:
    xor bx, bx
    mov bl, [di]
    sub bl, 10
    cmp bl, 5
    ja .no
    clc
    ret
.no:
    stc
    ret

; Existing BIOS service has its actual BDA frame resident in ES. No provider,
; guest RAM write or native port access here. BIOS queries still use BDA.
v2_crtc_bios_shape:
    mov ax, [es:460h]
    and ax, 7f1fh
    mov [v2_crtc_registers], ah
    mov [v2_crtc_registers+1], al
    mov byte [v2_crtc_index], 11
    ret
v2_crtc_bios_set:
    mov al, [v2_regs+13]
    cmp al, [es:462h]
    je v2_crtc_bios_cursor
    ret                          ; inactive page BDA change is not hardware
v2_crtc_bios_page:
    mov ax, [es:44eh]
    shr ax, 1
    and ax, 3fffh
    mov [v2_crtc_registers+2], ah
    mov [v2_crtc_registers+3], al
v2_crtc_bios_cursor:
    xor bx, bx
    mov bl, [es:462h]
    shl bx, 1
    mov dx, [es:bx+450h]          ; actual raw row/column of active page
    xor ax, ax
    mov al, dh
    xor cx, cx
    mov cl, [es:44ah]
    xor di, di
    mov bx, 8
.product:
    shr ax, 1
    jnc .skip
    add di, cx
.skip:
    shl cx, 1
    dec bx
    jnz .product                 ; no host MUL/DIV added
    xor dh, dh
    add di, dx
    mov ax, [es:44eh]
    shr ax, 1
    add ax, di
    and ax, 3fffh
    mov [v2_crtc_registers+4], ah
    mov [v2_crtc_registers+5], al
    mov byte [v2_crtc_index], 15
    ret

section .data
v2_crtc_masks db 7fh,1fh,3fh,0ffh,3fh,0ffh
v2_crtc_metadata db 'V2CG0001'
dw v2_crtc_index,v2_crtc_registers,v2_crtc_mode
section .bss
v2_crtc_banks resb 16            ; index,R10..R15,pad per independent bank
v2_crtc_index equ v2_crtc_banks
v2_crtc_registers equ v2_crtc_banks+1
v2_crtc_mode resb 1
section .text
