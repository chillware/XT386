; Ordinary data operations. Native8086 word pairs; full old EA before any
; destination mutation, no diagnostic gate or native guest instruction escape.
section .text
; LES/LDS/LSS/LFS/LGS: complete the old source before publishing either destination.
; The selected real reload policy applies. A four/six-byte
; pointer is two architectural fields, not a RAM span/commit journal. Width
; six is only used for whole range/residency preparation, never passed to
; the scalar4byte value/bounce reader. No provider call follows preparation.
v2_pointer_legacy:
    cmp byte [v2_opcode], 0fh
    je .extended
    xor bx, bx                     ; LES: ES
    cmp byte [v2_opcode], 0c4h
    je .source
    mov bx, 6                      ; LDS: DS
    jmp .source
.extended:
    mov bx, 4                      ; LSS: SS
    cmp al, 0b2h
    je .source
    mov bx, 8                      ; LFS: FS
    cmp al, 0b4h
    je .source
    mov bx, 10                     ; LGS: GS
.source:
    mov [v2_pointer_destination], bx
    call v2_data_width
    V2_FETCH8 v2_step_return
    cmp al, 0c0h
    jb .memory_source
    cmp byte [v2_opcode], 0fh
    je v2_invalid_opcode
    jmp v2_mode_frontier
.memory_source:
    mov [v2_modrm], al
    call v2_modrm_after_byte
    jc v2_step_return
    add byte [v2_operand_width], 2
    mov byte [v2_operand_write], 0
    cmp byte [v2_operand32], 0
    jne .wide_source
    ; Replace the four-byte preparation/read, rather than publishing the
    ; same proof unconditionally after it. Both old fields are captured
    ; before either destination changes. A crossing keeps the existing
    ; checked four-byte bounce; no six-byte value enters that scalar ABI.
    call v2_scalar_prepare
    jc v2_step_return
    call v2_scalar_read
    mov [v2_pointer_offset], ax
    mov word [v2_pointer_offset+2], 0
    mov ax, dx
    jmp .select_destination
.wide_source:
    call v2_operand_ready
    jc v2_step_return
    mov es, [v2_operand_first_frame]
    mov si, [v2_operand_first]
    and si, 0fffh
    call v2_pointer_word
    mov [v2_pointer_offset], ax
    call v2_pointer_word
    mov [v2_pointer_offset+2], ax
    call v2_pointer_word
.select_destination:
    mov bx, [v2_pointer_destination]
    cmp bx, 4
    jne .ordinary_segment
    ; LSS changes both stack components together and adds no MOV/POP SS shadow.
    mov cl, [v2_interrupt_shadow]
    push cx
    call v2_publish_real_segment
    pop cx
    jc v2_step_return
    mov [v2_interrupt_shadow], cl
    jmp .publish_offset
.ordinary_segment:
    call v2_publish_real_segment
    jc v2_step_return
.publish_offset:
    call v2_data_width
    mov bx, [v2_modrm_reg_pointer]
    mov ax, [v2_pointer_offset]
    mov dx, [v2_pointer_offset+2]
    call v2_write_register
    jmp v2_retire

; Read a checked architectural word from the two already resident frames.
; Transition only when another actual byte is requested. BP/DS/SS/CX survive;
; no speculative read, allocation, dirty/reference mutation or fallible call.
v2_pointer_word:
    cmp si, 4095
    jae .boundary
    V2_NOTE_VGA_READ si,2
    mov ax, [es:si]              ; both bytes already proved in this frame
    inc si
    inc si                     ; same final INC flags and CF1 as byte path
    ret
.boundary:
    cmp si, 4096
    jne .first
    mov es, [v2_operand_last_frame]
    xor si, si
.first:
    V2_NOTE_VGA_READ si,1
    mov al, [es:si]
    inc si
    cmp si, 4096
    jne .second
    mov es, [v2_operand_last_frame]
    xor si, si
.second:
    V2_NOTE_VGA_READ si,1
    mov ah, [es:si]
    inc si
    ret

v2_data_width:
    mov byte [v2_operand_width], 2
    cmp byte [v2_operand32], 0
    je .done
    mov byte [v2_operand_width], 4
.done:
    ret
v2_lea:
    call v2_data_width
    call v2_modrm_decode
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je v2_mode_frontier
    mov ax, [v2_immediate]
    mov dx, [v2_immediate+2]
    mov bx, [v2_modrm_reg_pointer]
    call v2_write_register           ; pure EA: no segment/span/provider access
    jmp v2_retire

v2_exchange_accumulator:
    call v2_data_width
    xor bx, bx
    mov bl, [v2_opcode]
    and bl, 7
    shl bx, 1
    shl bx, 1
    mov ax, [v2_regs]
    xchg ax, [v2_regs+bx]
    mov [v2_regs], ax
    cmp byte [v2_operand_width], 4
    jne v2_retire
    mov ax, [v2_regs+2]
    xchg ax, [v2_regs+bx+2]
    mov [v2_regs+2], ax
    jmp v2_retire

v2_exchange:
    call v2_data_width
    cmp byte [v2_opcode], 86h
    jne .width
    mov byte [v2_operand_width], 1
.width:
    call v2_modrm_decode
    jc v2_step_return
    mov bx, [v2_modrm_reg_pointer]
    call v2_read_register
    mov [v2_exchange_reg], ax
    mov [v2_exchange_reg+2], dx
    cmp byte [v2_modrm_memory], 0
    je .register
    mov byte [v2_operand_write], 4
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    mov [v2_exchange_rm], ax
    mov [v2_exchange_rm+2], dx
    mov ax, [v2_exchange_reg]
    mov dx, [v2_exchange_reg+2]
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    call v2_operand_store
    mov ax, [v2_exchange_rm]
    mov dx, [v2_exchange_rm+2]
    mov bx, [v2_modrm_reg_pointer]
    call v2_write_register           ; context after actual prepared memory store
    jmp v2_retire
.register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
    mov bx, [v2_modrm_reg_pointer]
    call v2_write_register
    mov ax, [v2_exchange_reg]
    mov dx, [v2_exchange_reg+2]
    mov bx, [v2_modrm_rm_pointer]
    call v2_write_register
    jmp v2_retire

v2_xlat:
    mov byte [v2_operand_width], 1
    mov byte [v2_operand_write], 0
    mov ax, [v2_regs+12]
    xor dx, dx
    cmp byte [v2_address32], 0
    je .index
    mov dx, [v2_regs+14]
.index:
    xor bx, bx
    mov bl, [v2_regs]
    add ax, bx
    adc dx, 0
    cmp byte [v2_address32], 0
    jne .address
    xor dx, dx                      ; EA16 wraps before its segment-base add
.address:
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    mov [v2_regs], al
    jmp v2_retire

; AL secondary opcode. Source byte/word width and destination word/dword width
; are independent. Unprefixed B7/BF retains the selected v1 outside-domain stop.
v2_extend_move:
    mov [v2_extension], al
    mov byte [v2_extension_width], 2
    cmp byte [v2_operand32], 0
    je .destination
    mov byte [v2_extension_width], 4
.destination:
    mov byte [v2_operand_width], 1
    test al, 1
    jz .decode
    cmp byte [v2_extension_width], 4
    jne v2_mode_frontier
    mov byte [v2_operand_width], 2
.decode:
    call v2_modrm_decode
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je .register
    mov byte [v2_operand_write], 0
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    jmp .extend
.register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.extend:
    test byte [v2_extension], 8
    jz .zero
    cmp byte [v2_operand_width], 1
    jne .word
    cbw
.word:
    cwd
    jmp .publish
.zero:
    xor dx, dx
.publish:
    mov si, ax
    mov di, dx
    mov al, [v2_extension_width]
    mov [v2_operand_width], al
    mov al, [v2_modrm]
    shr al, 1
    shr al, 1
    shr al, 1
    call v2_register_offset
    mov ax, si
    mov dx, di
    call v2_write_register
    jmp v2_retire

%ifndef V2_CHECKED_COPY
section .bss
v2_pointer_offset resd 1
v2_pointer_destination resw 1
v2_exchange_reg resd 1
v2_exchange_rm resd 1
v2_extension resb 1
v2_extension_width resb 1
%endif ; shared native data
