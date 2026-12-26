; Full2W dividend, exactly W restoring rounds. MULTIPLY_DIVIDE and
; ARITHMETIC_FAULTS selected real word-frame contract. No host DIV/FPU.
; AX:DX quotient, BX:SI remainder; BP remains the decode cursor.
section .text
v2_divide:
%define V2_DIVIDE_FAILURE v2_divide_error
%include "src/v2/divide_value.inc"
%undef V2_DIVIDE_FAILURE
.commit:
    cmp byte [v2_operand_width], 1
    je .commit_byte
    mov [v2_regs], ax
    cmp byte [v2_operand_width], 4
    je .commit_dword
    mov [v2_regs+8], bx
    jmp v2_retire
.commit_dword:
    mov [v2_regs+2], dx
    mov [v2_regs+8], bx
    mov [v2_regs+10], si
    jmp v2_retire
.commit_byte:
    mov ah, bl
    mov [v2_regs], ax
    jmp v2_retire

v2_divide_error:
    ; Complete decode/source, no quotient/remainder/FLAGS publication.
    test word [v2_cr0], 1
    jz .real
    xor ax, ax                  ; #DE, restart at the first prefix
    xor dx, dx
    call v2_pm_fault
    jmp v2_step_return
.real:
    ; Actual word-frame entry uses first prefix without PIC acceptance.
    mov byte [v2_event_external], 2
    mov byte [v2_operand32], 0
    mov word [v2_event_vector_index], 0
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    mov [v2_decode_ip], ax
    mov [v2_decode_ip+2], dx
    jmp v2_event_entry
