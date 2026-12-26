; Real owned BIOS16 word service. BIOS_ENTRY16/KEYBOARD_EVENT_CONTRACT.
; Actual guest firmware owns waiting/FLAGS/frame/return. No IRQ1 fiction.
section .text
v2_bios_keyboard:
    test word [v2_cr0], 1
    jnz .vm
    test word [v2_cr0+2], 8000h
    jnz v2_mode_frontier
    test word [v2_eflags+2], 0fffeh ; RF follows normal completion rules
    jnz v2_mode_frontier
    jmp .flags
.vm:
    mov ax, [v2_eflags+2]
    and ax, 0fffeh
    cmp ax, 2
    jne v2_mode_frontier
    cmp byte [v2_cpl], 3
    jne v2_mode_frontier
    ; Complete owned match already established;IOPL is not an escape gate.
    ; Existing IF/DF/TF restrictions still apply below.
.flags:
    mov ax, [v2_eflags]
    and ax, 0700h
    cmp ax, 0200h               ; actual STI/CLD, no private flag repair
    jne v2_mode_frontier
    mov bx, bp
    sub bx, [v2_instruction_start]
    cmp bx, 2
    jne v2_mode_frontier
    test word [v2_eflags+2], 2
    jnz .signature_ready        ; complete current mapped stub checked at entry
    call v2_keyboard_signature
    jc v2_step_return
.signature_ready:
    cmp byte [v2_regs+1], 2
    ja v2_retire                 ; XT higher functions leave caller data
    ; Shared cold firmware BDA resolver uses current USER translation/RAM;
    ; no video operation runs inside this service and no native reentry occurs.
    call v2_video_bda
    jc v2_step_return
    mov byte [v2_keyboard_written], 0
    cmp byte [v2_regs+1], 2
    je .shift
    mov bx, [es:41ah]
    mov di, [es:41ch]
    cmp bx, 1eh
    jb v2_mode_frontier
    cmp bx, 3ch
    ja v2_mode_frontier
    test bl, 1
    jnz v2_mode_frontier
    cmp di, 1eh
    jb v2_mode_frontier
    cmp di, 3ch
    ja v2_mode_frontier
    test di, 1
    jnz v2_mode_frontier
    cmp bx, di
    jne .ready
    cmp byte [v2_kbc_pending], 0
    jne .ready
    cmp byte [v2_kbc_full], 0
    jne .ready
    test byte [v2_kbc_command], 10h
    jnz .ready                   ; defer NEW host word, never discard old ring
    ; Host words enter through the actual IRQ09 make/break handler. AH00's
    ; existing guest firmware really waits; no second direct-input shortcut.
.ready:
    cmp byte [v2_regs+1], 1
    je .peek
    cmp bx, di
    je v2_mode_frontier          ; no invented consume; normal AH0 waits
    mov ax, [es:bx+400h]
    mov dx, bx
    add dx, 2
    cmp dx, 3eh
    jb .head
    mov dx, 1eh
.head:
    push ax
    push dx
    call v2_video_bda_write     ; permission+reacquire before the actual head store
    pop dx
    pop ax
    jc v2_step_return
    mov [es:41ah], dx
    mov byte [v2_keyboard_written], 1
    mov [v2_regs], ax
    jmp .finish
.peek:
    cmp bx, di
    pushf
    pop cx
    mov ax, bx                  ; original empty result is head
    je .peek_value
    mov ax, [es:bx+400h]
.peek_value:
    mov [v2_regs], ax
    and cx, 08d5h               ; arithmetic only, never native controls
    and word [v2_eflags], 0f72ah
    or [v2_eflags], cx
    jmp .finish
.shift:
    mov al, [es:417h]
    mov [v2_regs], al            ; AH and all high halves remain caller data
.finish:
    cmp byte [v2_keyboard_written], 0
    je .done
    mov ax, [v2_video_bda_physical]
    mov dx, [v2_video_bda_physical+2]
    call v2_operand_written      ; metadata only after actual BDA stores
.done:
    jmp v2_retire

v2_keyboard_signature:
    mov ax, 0ff90h
    mov dx, 0fh
    call v2_resolve_ram
    jc v2_bios_native_failure
    mov di, v2_keyboard_rom
    mov cx, 31
.byte:
    mov al, [es:si]
    cmp al, [di]
    jne v2_bios_bad_helper
    inc si
    inc di
    loop .byte
    clc
    ret

%ifndef V2_CHECKED_COPY
section .bss
v2_keyboard_written resb 1
%endif ; shared native data
