; Unprefixed byte I/O uses the SAME device effects as careful decode.
; The checked TSS/permission helper remains faultable and runs before effects.
; Precise IP and prior retirements publish before it;native cursor/budget
; survive calls. Device writes that queue work take normal cold completion.
section .text
%ifdef V2_TEMPLATE_TRANSLATION
v2_tight_in_immediate:
v2_tight_in_dx:
v2_tight_out_immediate:
v2_tight_out_dx:
v2_tight_cli:
v2_tight_sti:
    jmp v2_tight_to_checked      ; retained closed experiment's old ABI
%else
v2_tight_in_immediate:
    mov byte [v2_opcode], 0e4h
    es lodsb
    xor ah, ah
    mov cx, 2
    mov byte [v2_tight_io_write], 0
    jmp v2_tight_io
v2_tight_in_dx:
    mov byte [v2_opcode], 0ech
    mov ax, [v2_regs+8]
    mov cx, 1
    mov byte [v2_tight_io_write], 0
    jmp v2_tight_io
v2_tight_out_immediate:
    mov byte [v2_opcode], 0e6h
    es lodsb
    xor ah, ah
    mov cx, 2
    mov byte [v2_tight_io_write], 1
    jmp v2_tight_io
v2_tight_out_dx:
    mov byte [v2_opcode], 0eeh
    mov ax, [v2_regs+8]
    mov cx, 1
    mov byte [v2_tight_io_write], 1
v2_tight_io:
    call v2_tight_io_context
    push dx
    push si
    call v2_vm_io_permission     ; VM always consults bitmap,even IOPL3
    jc v2_tight_io_failed
    cmp byte [v2_tight_io_write], 0
    jne .write
    call v2_io_read_effect
    jc v2_tight_io_failed
    mov [v2_regs], al            ; no change to guest AH/high EAX or FLAGS
    jmp .success
.write:
    call v2_io_write_effect
    jc v2_tight_io_failed
.success:
    pop si
    pop dx
    mov es, [v2_direct_frame]    ; expired source is caught BEFORE next LODS
    cmp byte [v2_work_pending], 0
    jne v2_tight_io_cold_success
    V2_TIGHT_RETIRE 0
v2_tight_io_failed:
    pop si
    pop dx
    mov bp, si
    mov es, [v2_direct_frame]
    jmp v2_step_return          ; checked fault delivery AFTER native unwind

; AX port survives;CX is actual decoded length. No synthetic guest frame.
v2_tight_io_context:
    mov [v2_tight_io_length], cx
    push ax
    push si
    sub si, cx
    mov [v2_instruction_start], si
    call v2_tight_publish_cursor ; FIRST instruction byte before faultable work
    pop si
    call v2_tight_flush_interval ; rebases continuing budget;never double-count
    pop ax
    mov byte [v2_operand32], 0
    mov byte [v2_address32], 0
    mov byte [v2_data_segment], 3
    mov byte [v2_segment_override], 0
    ret

v2_tight_io_cold_success:
    mov bp, si
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    add ax, [v2_tight_io_length]
    adc dx, 0
v2_tight_retire_1007:
    jmp v2_complex_retire_publish ; one real completion,including RF/shadow/IRQ

; Privilege failure keeps the existing checked #GP path before any IF effect.
%macro V2_TIGHT_IOPL 0
    test word [v2_cr0], 1
    jz %%allowed
    test word [v2_eflags+2], 2
    jz %%protected
    mov ax, [v2_eflags]
    and ax, 3000h
    cmp ax, 3000h
    V2_TIGHT_FALLBACK jne,1
    jmp %%allowed
%%protected:
    mov al, [v2_eflags+1]
    and al, 30h
%rep 4
    shr al, 1
%endrep
    cmp al, [v2_cpl]
    V2_TIGHT_FALLBACK jb,1       ; checked handler faults at this exact opcode
%%allowed:
%endmacro
v2_tight_cli:
%ifdef MZ_LAYOUT_ENABLED
    cmp word [v2_direct_page], 0feh
    V2_TIGHT_FALLBACK je,1      ; ROM reset entry needs the checked BIOS path
%endif
    V2_TIGHT_IOPL
    mov byte [v2_opcode], 0fah
    and word [v2_eflags], 0fdffh
    V2_WORK_SET                 ; eligibility changes;IRR is never cleared
    V2_TIGHT_RETIRE 1
v2_tight_sti:
    V2_TIGHT_IOPL
    mov byte [v2_opcode], 0fbh
    mov cx, 1
    call v2_tight_io_context
    ; A second STI consumes the first shadow, without extending it.
    cmp byte [v2_interrupt_shadow], 2
    je .enabled
    mov byte [v2_interrupt_shadow], 4
.enabled:
    or word [v2_eflags], 0200h
    V2_COLD_WORK_SET             ; mandatory cold completion expires no shadow
    jmp v2_tight_io_cold_success
section .bss
v2_tight_io_length resw 1
v2_tight_io_write resb 1
%endif
section .text
