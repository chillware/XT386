; Intel8259A231468-003,configured8086 master20/21 + slaveA0/A1 on IR2.
; Device register effects only. Never forwards host PIC ports or enters CPU.
; Existing timer/keyboard source latches remain independent of masks/EOI.
%define P_VECTOR 0
%define P_ICW1 1
%define P_ICW4 2
%define P_CASCADE 3
%define P_PHASE 4
%define P_LOWEST 5
%define P_SPECIAL 6
%define P_ROTATE 7
%define P_POLL 8
%define P_POLL_IRQ 9
%define P_KEY_HOLD 10
section .text
v2_pic_reset:
    push ds
    pop es
    cld
    xor ax, ax
    mov di, v2_pic_state
    mov cx, 32
    rep stosb
    mov word [v2_pic_mask], 0ff00h
    mov word [v2_pic_read_isr], 0
    mov byte [v2_pic_state+P_VECTOR], 8
    mov byte [v2_pic_state+16+P_VECTOR], 70h
    mov byte [v2_pic_state+P_ICW1], 11h
    mov byte [v2_pic_state+16+P_ICW1], 11h
    mov byte [v2_pic_state+P_ICW4], 1
    mov byte [v2_pic_state+16+P_ICW4], 1
    mov byte [v2_pic_state+P_CASCADE], 4
    mov byte [v2_pic_state+16+P_CASCADE], 2
    mov byte [v2_pic_state+P_LOWEST], 7
    mov byte [v2_pic_state+16+P_LOWEST], 7
    mov byte [v2_pic_extra_irr], 0
    mov byte [v2_pic_slave_irr], 0
    mov byte [v2_pic_slave_isr], 0
    mov byte [v2_pic_selected_irq], 0
    mov byte [v2_pic_poll_line], 0
    mov byte [v2_pic_resolved+8], 0
    mov byte [v2_pic_resolved+16+8], 0
    ret                         ; IOreset alone is not core timer/ISR reset

; BX=bank0/1 -> SI=state,not an electrical/runtime hardware auto-detection.
v2_pic_bank:
    mov si, bx
    shl si, 1
    shl si, 1
    shl si, 1
    shl si, 1
    add si, v2_pic_state
    ret

; BX=bank,AL=raw IRR -> AL=highest eligible input,CF1:none.
; Priority applies to all8 stored ISR/IMR bits,not only populated sources.
v2_pic_resolve:
    call v2_pic_bank
    ; Exact input snapshot,not a pending-interrupt latch. The virtual device
    ; sources may change at many checked boundaries;compare their current
    ; encoder inputs instead of relying on a fragile list of write hooks.
    ; IF belongs to CPU admission,but is included in this cache lifetime.
    lea di, [si+v2_pic_resolved-v2_pic_state]
    mov ah, [v2_pic_mask+bx]
    mov dl, [v2_irq_inservice]
    or bx, bx
    jz .master_key
    mov dl, [v2_pic_slave_isr]
.master_key:
    mov dh, [v2_eflags+1]
    and dh, 2
    mov cx, [si+P_PHASE]         ; phase and lowest priority are adjacent
    cmp byte [di+8], 0
    je .changed
    cmp [di], ax                ; actual IRR and mask
    jne .changed
    cmp [di+2], dx              ; actual ISR and guest IF
    jne .changed
    cmp [di+4], cx              ; initialization phase and rotation
    jne .changed
    mov cl, [si+P_SPECIAL]
    cmp [di+6], cl
    jne .changed
    mov al, [di+7]
    cmp al, 0ffh
    je .none
    clc
    ret
.changed:
    mov cx, [si+P_PHASE]         ; CL may hold SPECIAL after a late key miss
    mov [di], ax
    mov [di+2], dx
    mov [di+4], cx
    mov cl, [si+P_SPECIAL]
    mov [di+6], cl
    mov byte [di+8], 1
    push di
    call v2_pic_resolve_cold
    pop di
    jc .save_none
    mov [di+7], al
    ret
.save_none:
    mov byte [di+7], 0ffh
.none:
    stc
    ret

; Same original encoder and precedence. A cache fill never acknowledges an
; IRQ or changes a source,ISR,mask or architectural state.
v2_pic_resolve_cold:
    cmp byte [si+P_PHASE], 0
    jne .none
    mov ah, [v2_pic_mask+bx]
    not ah
    and al, ah
    mov cl, al
    mov ch, [v2_irq_inservice]
    or bx, bx
    jz .service
    mov ch, [v2_pic_slave_isr]
.service:
    cmp byte [si+P_SPECIAL], 0
    je .priority
    and ch, ah                 ; masked ISR does not block in special mode
.priority:
    mov dl, [si+P_LOWEST]
    inc dl
    and dl, 7
    mov dh, 8
.scan:
    xor ax, ax
    mov al, dl
    mov di, ax
    mov al, [v2_pic_bits+di]
    test ch, al
    jnz .none                  ; same/lower priority blocked by service
    test cl, al
    jnz .selected
    inc dl
    and dl, 7
    dec dh
    jnz .scan
.none:
    stc
    ret
.selected:
    mov al, dl
    clc
    ret

; Raw IRR read is independent of masks and does not acknowledge anything.
; Only the cascade output depends on the slave's priority/mask selection.
v2_pic_raw:
    push bx
    push cx
    push dx
    push si
    push di
    or bx, bx
    jnz .slave
    mov al, [v2_pic_extra_irr]
    or al, [v2_clock_pending]
    mov ah, [v2_keyboard_phase]
    cmp ah, [v2_pic_state+P_KEY_HOLD]
    je .cascade
    mov byte [v2_pic_state+P_KEY_HOLD], 0
    test ah, 1
    jz .cascade
    or al, 2
.cascade:
    test byte [v2_pic_state+P_CASCADE], 4
    jz .done
    cmp byte [v2_pic_state+16+P_CASCADE], 2
    jne .done
    cmp byte [v2_pic_state+16+P_POLL], 0
    jne .done
    push ax
    mov bx, 1
    mov al, [v2_pic_slave_irr]
    call v2_pic_resolve
    pop ax
    jc .done
    or al, 4
    jmp .done
.slave:
    mov al, [v2_pic_slave_irr]
.done:
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    ret

; CPU-paced selection. No IRR/ISR publication occurs before checked entry.
; AX=vector*4,CF0;CF1:none. Other registers survive this cold boundary.
v2_pic_select:
    push bx
    push cx
    push dx
    push si
    push di
    cmp byte [v2_pic_state+P_POLL], 0
    jne .none
    xor bx, bx
    call v2_pic_raw
    cmp word [v2_clock_pace], 0
    je .resolve
    and al, 0feh               ; existing virtual timer pacing,not IRR clear
.resolve:
    call v2_pic_resolve
    jc .none
    mov [v2_pic_selected_irq], al
    cmp al, 2
    jne .master
    mov bx, 1
    mov al, [v2_pic_slave_irr]
    call v2_pic_resolve
    jc .none
    mov ah, al
    add ah, 8
    mov [v2_pic_selected_irq], ah
    add al, [v2_pic_state+16+P_VECTOR]
    jmp .vector
.master:
    add al, [v2_pic_state+P_VECTOR]
.vector:
    xor ah, ah
    shl ax, 1
    shl ax, 1
    clc
    jmp .done
.none:
    stc
.done:
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    ret

; BX=bank,AL=input:post-ack automatic EOI/rotation only. Never consumes IRR.
v2_pic_auto_eoi:
    call v2_pic_bank
    test byte [si+P_ICW4], 2
    jz .done
    push ax
    xor ah, ah
    mov di, ax
    mov ah, [v2_pic_bits+di]
    not ah
    or bx, bx
    jnz .slave
    and [v2_irq_inservice], ah
    jmp .rotate
.slave:
    and [v2_pic_slave_isr], ah
.rotate:
    cmp byte [si+P_ROTATE], 0
    je .pop
    mov [si+P_LOWEST], al
.pop:
    pop ax
.done:
    ret

; Existing checked CPU acceptance has published ISR/IRR and context already.
v2_pic_after_accept:
    push ax
    push bx
    push si
    push di
    mov al, [v2_pic_selected_irq]
    xor bx, bx
    cmp al, 8
    jb .ack
    inc bx
    sub al, 8
.ack:
    call v2_pic_auto_eoi
    pop di
    pop si
    pop bx
    pop ax
    ret

; AX=20/21/A0/A1,register/command side effects only,CF0:AL reply.
v2_pic_read:
    mov dx, ax
    xor bx, bx
    test al, 80h
    jz .bank
    inc bx
.bank:
    call v2_pic_bank
    cmp byte [si+P_POLL], 0
    jne .poll
    test dl, 1
    jnz .mask
    cmp byte [v2_pic_read_isr+bx], 0
    je .irr
    mov al, [v2_irq_inservice]
    or bx, bx
    jz .ok
    mov al, [v2_pic_slave_isr]
    jmp .ok
.irr:
    call v2_pic_raw
    jmp .ok
.mask:
    mov al, [v2_pic_mask+bx]
.ok:
    clc
    ret
.poll:
    mov byte [si+P_POLL], 0
    mov al, [si+P_POLL_IRQ]
    cmp al, 8
    jb .poll_ack
    xor al, al
    jmp .ok
.poll_ack:
    mov [v2_pic_poll_line], al
    xor ah, ah
    mov di, ax
    mov dl, [v2_pic_bits+di]
    mov dh, dl
    not dh
    or bx, bx
    jnz .poll_slave
    or [v2_irq_inservice], dl
    and [v2_pic_extra_irr], dh
    cmp al, 0
    jne .poll_key
    mov byte [v2_clock_pending], 0
    mov byte [v2_clock_blocked], 1 ; polled service is not owned BIOS folding
    push bx
    call v2_clock_irq_committed
    pop bx
    jmp .poll_auto
.poll_key:
    cmp al, 1
    jne .poll_auto
    inc byte [v2_keyboard_phase]
    jmp .poll_auto
.poll_slave:
    and [v2_pic_slave_irr], dh
    or [v2_pic_slave_isr], dl
.poll_auto:
    mov al, [v2_pic_poll_line]
    call v2_pic_auto_eoi
    mov al, [v2_pic_poll_line]
    or al, 80h
    V2_COLD_WORK_SET
    jmp .ok

; AX=port,output latch already captured by IN/OUT or stringIO caller.
v2_pic_write:
    mov dx, ax
    xor bx, bx
    test al, 80h
    jz .bank
    inc bx
.bank:
    call v2_pic_bank
    mov byte [si+v2_pic_resolved-v2_pic_state+8], 0
    mov al, [v2_io_output_value]
    test dl, 1
    jnz .data
    test al, 10h
    jnz .initialize
    cmp byte [si+P_POLL], 0
    jne .outside               ; programming inside frozen poll not admitted
    test al, 8
    jnz .ocw3
    test al, 18h
    jnz .outside
    mov ah, al
    and ah, 0e0h
    cmp ah, 0c0h
    je .set_priority
    test ah, 20h
    jnz .eoi
    cmp ah, 40h
    je .ok                     ; documented OCW2 no-operation
    mov byte [si+P_ROTATE], 0
    test ah, 80h
    jz .ok
    mov byte [si+P_ROTATE], 1
    jmp .ok
.set_priority:
    and al, 7
    mov [si+P_LOWEST], al
    jmp .changed
.eoi:
    test ah, 40h
    jnz .specific
    mov cl, [v2_irq_inservice]
    or bx, bx
    jz .eoi_mask
    mov cl, [v2_pic_slave_isr]
.eoi_mask:
    cmp byte [si+P_SPECIAL], 0
    je .eoi_scan
    mov dl, [v2_pic_mask+bx]
    not dl
    and cl, dl
.eoi_scan:
    mov dl, [si+P_LOWEST]
    mov ch, 8
.next:
    inc dl
    and dl, 7
    xor ax, ax
    mov al, dl
    mov di, ax
    mov al, [v2_pic_bits+di]
    test cl, al
    jnz .found
    dec ch
    jnz .next
    jmp .changed               ; no selected ISR,no invented rotation
.specific:
    and al, 7
    xor ah, ah
    mov di, ax
    mov dl, al
    mov al, [v2_pic_bits+di]
.found:
    not al
    or bx, bx
    jnz .eoi_slave
    and [v2_irq_inservice], al
    jmp .eoi_rotation
.eoi_slave:
    and [v2_pic_slave_isr], al
.eoi_rotation:
    test byte [v2_io_output_value], 80h
    jz .changed
    mov [si+P_LOWEST], dl
    jmp .changed
.ocw3:
    test al, 80h
    jnz .outside
    test al, 40h
    jz .read_selection
    mov ah, al
    and ah, 20h
    mov [si+P_SPECIAL], ah       ; normalized below,no host register exposure
    jz .read_selection
    mov byte [si+P_SPECIAL], 1
.read_selection:
    test al, 2
    jz .poll_mode
    mov ah, al
    and ah, 1
    mov [v2_pic_read_isr+bx], ah
.poll_mode:
    test al, 4
    jz .changed
    call v2_pic_raw
    call v2_pic_resolve
    jnc .poll_latch
    mov al, 0ffh
.poll_latch:
    mov [si+P_POLL_IRQ], al
    mov byte [si+P_POLL], 1
    jmp .changed
.initialize:
    test al, 8
    jnz .outside               ; held-level input backend is not implemented
    test al, 1
    jz .outside                ; MCS80/85 bus-output mode remains closed
    mov [si+P_ICW1], al
    mov byte [si+P_PHASE], 2
    mov byte [si+P_LOWEST], 7
    mov byte [si+P_SPECIAL], 0
    mov byte [si+P_ROTATE], 0
    mov byte [si+P_POLL], 0
    mov byte [v2_pic_read_isr+bx], 0
    mov byte [v2_pic_mask+bx], 0
    or bx, bx
    jnz .initialize_slave
    ; Chip master-clear is an explicit ICW1 effect,never a pass workaround.
    ; Clock debt and keyboard device data survive. Old held key cannot create
    ; another edge until its phase changes. Other PIC is untouched.
    mov byte [v2_irq_inservice], 0
    mov byte [v2_clock_pending], 0
    mov byte [v2_pic_extra_irr], 0
    mov al, [v2_keyboard_phase]
    mov [si+P_KEY_HOLD], al
    jmp .changed
.initialize_slave:
    mov byte [v2_pic_slave_isr], 0
    mov byte [v2_pic_slave_irr], 0
    jmp .changed
.data:
    cmp byte [si+P_PHASE], 2
    je .icw2
    cmp byte [si+P_PHASE], 3
    je .icw3
    cmp byte [si+P_PHASE], 4
    je .icw4
    mov [v2_pic_mask+bx], al
    jmp .changed
.icw2:
    and al, 0f8h
    mov [si+P_VECTOR], al
    mov byte [si+P_PHASE], 4
    test byte [si+P_ICW1], 2
    jnz .changed
    mov byte [si+P_PHASE], 3
    jmp .changed
.icw3:
    or bx, bx
    jz .cascade
    and al, 7
.cascade:
    mov [si+P_CASCADE], al
    mov byte [si+P_PHASE], 4
    jmp .changed
.icw4:
    test al, 0f8h              ; buffered/SFNM and reserved fields stay closed
    jnz .outside
    test al, 1
    jz .outside
    mov [si+P_ICW4], al
    mov byte [si+P_PHASE], 0
.changed:
    V2_COLD_WORK_SET
.ok:
    clc
    ret
.outside:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret

section .data
v2_pic_bits db 1,2,4,8,16,32,64,128
v2_pic_program_metadata db 'V2PI0001'
dw v2_pic_state,v2_pic_mask,v2_pic_read_isr,v2_pic_extra_irr,v2_pic_slave_irr,v2_pic_slave_isr,v2_pic_selected_irq
section .bss
v2_pic_state resb 32
v2_pic_extra_irr resb 1
v2_pic_slave_irr resb 1
v2_pic_slave_isr resb 1
v2_pic_selected_irq resb 1
v2_pic_poll_line resb 1
v2_pic_resolved resb 32          ; two16-byte exact encoder keys/results
