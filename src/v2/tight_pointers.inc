; LES/LDS16. Complete old EA/read proof and both source words precede either
; destination,including aliases. Protected loads retain the original checked
; descriptor/accessed/publication helper. Crossings,prefixes and misses re-decode.
section .text
v2_tight_pointer16:
%ifdef V2_TEMPLATE_TRANSLATION
    jmp v2_tight_to_checked
%else
    mov cl, al
    es lodsb
    mov ch, al
    cmp al, 0c0h
    V2_TIGHT_FALLBACK jae,2
    test word [v2_cr0], 1
    jz v2_tight_real_segment_default
    mov byte [v2_tight_memory_length], 2
    xor bx, bx
    mov bl, ch
    shl bx, 1
    call word [v2_tight_ea_table+bx]
    sub di, [bp+SC_FIRST]
    mov ax, [bp+SC_WORD_END]
    sub ax, 2                    ; complete four-byte offset16:selector16
    jbe v2_tight_memory_miss
    cmp di, ax
    jae v2_tight_memory_miss
    add di, [bp+SC_OFFSET]
    mov es, [bp+SC_FRAME]
    mov ax, [es:di]
    mov [v2_pointer_offset], ax
    mov ax, [es:di+2]
    mov [v2_far_selector], ax
v2_tight_pointer_ready:
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    mov [v2_opcode], cl
    mov [v2_modrm], ch
    push si
    xor ax, ax
    mov al, [v2_tight_memory_length]
    sub si, ax
    mov [v2_instruction_start], si
    call v2_tight_publish_cursor
    pop si
    call v2_tight_leave_interval
    mov ax, si
    add ax, [v2_tight_ip_bias]
    mov [v2_decode_ip], ax
    mov word [v2_decode_ip+2], 0
    mov ax, [v2_far_selector]
    xor bx, bx
    cmp byte [v2_opcode], 0c4h
    je .publish_segment
    mov bx, 6
.publish_segment:
    mov bp, si                  ; exact decoded end on a descriptor fault
    call v2_publish_real_segment ; checked protected path may fail BEFORE GPR
    jc v2_step_return
    xor bx, bx
    mov bl, [v2_modrm]
    shl bx, 1
    mov bp, [v2_tight_modrm_reg16+bx]
    mov ax, [v2_pointer_offset]
    mov [bp], ax                 ; preserve upper GPR,old EA already consumed
    mov es, [v2_direct_frame]
    mov ax, [v2_decode_ip]
    xor dx, dx
v2_tight_retire_1005:
    jmp v2_complex_retire_publish
%endif
