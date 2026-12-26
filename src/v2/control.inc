; Original386 SMSW r/m16: operation is r/m16 := MSW, FLAGS unaffected.
; Both operand sizes store one word. Preserve the undefined high half
; of a dword register destination.
; Table operations use admitted virtual store convention:
; full48 bits at both sizes, retaining the original source contradiction.
section .text
v2_smsw:
    V2_FETCH8 v2_step_return
    mov [v2_modrm], al
    and al, 38h
    cmp al, 18h
    jbe v2_table_register
    cmp al, 30h
    je v2_lmsw
    cmp al, 20h
    jne v2_mode_frontier
    mov byte [v2_operand_width], 2
    call v2_modrm_after_byte
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je .register
    mov byte [v2_operand_write], 2
    call v2_operand_ready
    jc v2_step_return
    mov ax, [v2_cr0]
    mov [v2_operand_value], ax
    call v2_operand_store
    jmp v2_retire
.register:
    mov ax, [v2_cr0]
    mov bx, [v2_modrm_rm_pointer]
    call v2_write_register
    jmp v2_retire

; Original MOVRS always transfers32bits, independent of CS.D and66. The
; selected undefined arithmetic-FLAGS policy preserves their stored values.
v2_control_register:
    mov [v2_control_extension], al
    V2_FETCH8 v2_step_return
    mov [v2_modrm], al
    cmp al, 0c0h
    jb v2_mode_frontier
    and al, 38h
    mov si, v2_cr0
    jz .selected
    mov si, v2_cr2
    cmp al, 10h
    je .selected
    mov si, v2_cr3
    cmp al, 18h
    jne v2_mode_frontier
.selected:
    call v2_vm_privileged
    jc v2_step_return
    mov byte [v2_operand_width], 4
    mov al, [v2_modrm]
    call v2_register_offset
    cmp byte [v2_control_extension], 22h
    je .write
    mov ax, [si]
    mov dx, [si+2]
    call v2_write_register
    jmp v2_retire
.write:
    call v2_read_register
    cmp si, v2_cr0
    je v2_control_commit
    cmp si, v2_cr3
    jne .store
    test ax, 0fffh                ; explicit reserved-field profile frontier
    jnz v2_mode_frontier
    call v2_tlb_flush             ; preserves AX/DX/SI, even identical CR3
.store:
    mov [si], ax
    mov [si+2], dx
    jmp v2_retire

v2_clts:
    call v2_vm_privileged
    jc v2_step_return
    and word [v2_cr0], 0fff7h
    jmp v2_retire

; Original MOVRS/Fig12-1,disabled-breakpoint profile. These are actual DWORD
; registers,not a fabricated DR6 reply. Initial zero is a selected post-BIOS
; value for original386-undefined initial state. Active debugging/ICE and
; changes to reserved fields stay explicit before publication.
v2_debug_register:
    mov [v2_control_extension], al
    V2_FETCH8 v2_step_return
    mov [v2_modrm], al
    cmp al, 0c0h
    jb v2_invalid_opcode         ; register-only operand;no memory read
    and al, 38h
    cmp al, 20h
    je v2_invalid_opcode         ; DR4/5 are not later-CPU aliases
    cmp al, 28h
    je v2_invalid_opcode
    xor ah, ah
    shr ax, 1                    ; ModRM.reg*4,8086 fixed shift
    mov si, v2_debug_registers
    add si, ax
    cmp byte [v2_cpl], 0
    jne .privilege
    test word [v2_eflags+2], 2
    jnz .privilege
    mov byte [v2_operand_width], 4 ; CS.D/66 do not change MOV-special width
    mov al, [v2_modrm]
    call v2_register_offset
    cmp byte [v2_control_extension], 23h
    je .write
    mov ax, [si]
    mov dx, [si+2]
    call v2_write_register
    jmp v2_retire
.privilege:
    call v2_vm_gp
    jmp v2_step_return
.write:
    call v2_read_register
    cmp si, v2_debug_registers+6*4
    je .status
    cmp si, v2_debug_registers+7*4
    jne .store
    test al, 0ffh                ; no silently ignored active breakpoint
    jnz v2_mode_frontier
    mov cx, ax
    xor cx, [si]
    test cx, 0fc00h              ; original Intel-reserved bits10..15
    jnz v2_mode_frontier
    jmp .store                   ; disabled RW/LEN and LE/GE are stored data
.status:
    cmp dx, [si+2]               ; reserved fields may only be preserved
    jne v2_mode_frontier
    mov cx, ax
    xor cx, [si]
    test cx, 1ff0h               ; original status fields are B0..3/BD/BS/BT
    jnz v2_mode_frontier
.store:
    mov [si], ax
    mov [si+2], dx
    jmp v2_retire

v2_lmsw:
    mov byte [v2_operand_width], 2 ;66 has no effect on this instruction
    call v2_modrm_after_byte
    jc v2_step_return
    call v2_vm_privileged
    jc v2_step_return
    cmp byte [v2_modrm_memory], 0
    je .register
    mov byte [v2_operand_write], 0
    call v2_operand_ready
    jc v2_step_return
    call v2_operand_read
    jmp .value
.register:
    mov bx, [v2_modrm_rm_pointer]
    call v2_read_register
.value:
    and ax, 0fh
    mov dx, [v2_cr0]
    and dx, 1
    or ax, dx                     ; LMSW cannot clear PE
    or ax, 10h
    mov dx, [v2_cr0+2]           ; LMSW never changes the paging bit
v2_control_commit:
    test dx, 7fffh
    jnz v2_mode_frontier          ;reserved high fields, not later controls
    test dx, 8000h
    jz .paging_valid
    test ax, 1
    jnz .paging_valid
    mov al, 13
    xor dx, dx
    call v2_pm_fault              ; original PG1/PE0 #GP0, not delivered
    jmp v2_step_return
.paging_valid:
    mov bx, ax
    and bx, 0fff0h
    cmp bx, 10h
    jne v2_mode_frontier
    mov [v2_control_value], ax
    mov [v2_control_value+2], dx
    test word [v2_cr0], 1
    jz .cache_valid
    test ax, 1
    jnz .cache_valid
    call v2_real_return_cache_check
    jc v2_step_return
.cache_valid:
    mov ax, [v2_control_value]
    mov dx, [v2_control_value+2]
    mov bx, ax
    xor bx, [v2_cr0]
    test bx, 1
    jnz .flush
    mov bx, dx
    xor bx, [v2_cr0+2]
    test bx, 8000h
    jz .store_cr0
.flush:
    V2_FLAT_CONTEXT_CHANGED
    call v2_tlb_flush
.store_cr0:
    mov [v2_cr0], ax
    mov [v2_cr0+2], dx
    V2_WORK_SET
    jmp v2_retire

; Single architectural six-byte tuple, never a generic span/value journal.
; All six logical bytes and both resident frames precede source reads/stores.
v2_table_register:
    mov [v2_control_extension], al
    cmp byte [v2_modrm], 0c0h
    jae v2_mode_frontier
    mov byte [v2_operand_width], 6
    call v2_modrm_after_byte
    jc v2_step_return
    test byte [v2_control_extension], 10h
    jz .privilege_valid
    call v2_vm_privileged
    jc v2_step_return
.privilege_valid:
    mov byte [v2_operand_write], 0
    test byte [v2_control_extension], 10h
    jnz .prepare
    mov byte [v2_operand_write], 2
.prepare:
    call v2_operand_ready
    jc v2_step_return
    test byte [v2_control_extension], 10h
    jz .snapshot
    mov es, [v2_operand_first_frame]
    mov si, [v2_operand_first]
    and si, 0fffh
    call v2_pointer_word
    mov [v2_control_value], ax
    call v2_pointer_word
    mov [v2_control_value+2], ax
    call v2_pointer_word
    mov [v2_control_value+4], ax
    cmp byte [v2_operand32], 0
    jne .publish
    mov byte [v2_control_value+5], 0 ; original LGDT/LIDT16 base24
.publish:
    call .table
    mov ax, [v2_control_value]
    mov [di], ax
    mov ax, [v2_control_value+2]
    mov [di+2], ax
    mov ax, [v2_control_value+4]
    mov [di+4], ax
    jmp v2_retire
.snapshot:
    call .table
    mov ax, [di]
    mov [v2_control_value], ax
    mov ax, [di+2]
    mov [v2_control_value+2], ax
    mov ax, [di+4]
    mov [v2_control_value+4], ax
    mov es, [v2_operand_first_frame]
    mov di, [v2_operand_first]
    and di, 0fffh
    mov si, v2_control_value
    mov cx, [v2_operand_first_count]
    call .store_part
    mov ax, [v2_operand_first]
    mov dx, [v2_operand_first+2]
    call .written
    mov cx, [v2_operand_second_count]
    jcxz .done
    mov es, [v2_operand_last_frame]
    mov di, [v2_operand_last]
    and di, 0fffh
    sub di, cx
    inc di
    mov si, v2_control_value
    add si, [v2_operand_first_count]
    call .store_part
    mov ax, [v2_operand_last]
    mov dx, [v2_operand_last+2]
    call .written
.done:
    jmp v2_retire
.table:
    mov di, v2_gdtr
    test byte [v2_control_extension], 8
    jz .selected
    mov di, v2_idtr
.selected:
    ret
.store_part:
    mov ax, es
    or ax, ax
    jz .ignored                  ; prepared readonly-ROM write
.byte:
    lodsb
    mov [es:di], al
    inc di
    loop .byte
.ignored:
    ret
.written:
    mov bx, es
    or bx, bx
    jz .ignored
    jmp v2_operand_written       ; metadata only; no fallible provider

%ifndef V2_CHECKED_COPY
section .data
v2_debug_metadata db 'V2DB0001'
dw v2_debug_registers
section .bss
v2_control_extension resb 1
v2_control_value resb 6
%endif ; shared native data
