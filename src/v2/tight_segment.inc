; Word MOV Sreg from a register or one already-proved scalar memory word.
; Native8086. Only decode/explicit-source preparation is replaced:the original
; checked descriptor validation,accessed update,publication and fault unwind
; remain mandatory. No frame/source pointer survives the fallible load.
section .text
v2_tight_segment_memory:
    cmp cl, 08eh
    V2_TIGHT_FALLBACK jne,2      ; memory MOV from Sreg keeps its old route
    mov al, ch
    and al, 38h
    cmp al, 28h
    V2_TIGHT_FALLBACK ja,2
    cmp al, 08h
    V2_TIGHT_FALLBACK je,2       ; MOV CS remains checked invalid-opcode work
%ifndef V2_TEMPLATE_TRANSLATION
    test word [v2_cr0],1
    jnz .existing
    test al,al
    jz v2_tight_real_segment_default
    cmp al,18h
    je v2_tight_real_segment_default
.existing:
%endif
    mov byte [v2_tight_memory_length], 2
    xor bx, bx
    mov bl, ch
    shl bx, 1
    call word [v2_tight_ea_table+bx]
    sub di, [bp+SC_FIRST]
    cmp di, [bp+SC_WORD_END]
    jae v2_tight_memory_miss     ; no read,publication or partial source on miss
    add di, [bp+SC_OFFSET]
    mov es, [bp+SC_FRAME]
    mov ax, [es:di]
    mov bx, [bp+SC_REFERENCE]
    mov byte [bx], V2_FRAME_TOUCHED
    jmp v2_tight_segment_selected

v2_tight_segment_protected:
    mov byte [v2_tight_memory_length], 2
    mov ax, [bp]                ; complete old GPR selector before publication
v2_tight_segment_selected:
    xor bx, bx
    mov bl, ch
    and bx, 38h
    shr bx, 1
    shr bx, 1                 ; selector-byte index,not ordinal
    mov [v2_modrm], ch
v2_tight_segment_destination:
    mov [v2_far_selector], ax
    mov [v2_opcode], cl
    push bx                    ; destination survives interval/heartbeat work
    ; Publish the FIRST instruction IP and previous retirements before any
    ; fallible descriptor/provider work. BP retains the actual decoded end.
    mov bp, si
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
    pop bx
    mov ax, [v2_far_selector]
    call v2_publish_real_segment ; PE/VM dispatch and every checked proof intact
    jc v2_step_return           ; actual caller unwind before guest delivery
    cmp byte [v2_opcode], 20h
    jae .not_pop
    add word [v2_regs+16], 2    ; only old SS16 POP ES/DS;SS stays checked
.not_pop:
    mov es, [v2_direct_frame]   ; safe_end decides whether it can be reused
    mov ax, [v2_decode_ip]
    xor dx, dx
v2_tight_retire_1015:
    jmp v2_complex_retire_publish ; ordinary RF/SS-shadow/clock retirement

v2_tight_pop_segment_protected:
    cmp cl, 17h
    V2_TIGHT_FALLBACK je,1      ; mixed old/new SS and its shadow stay checked
    mov di, [v2_regs+16]
    call v2_tight_stack_read
    V2_TIGHT_FALLBACK jc,1      ; SS32,crossing,limit/rights or expired proof
    mov ax, [es:di]
    xor bx, bx
    mov bl, cl
    sub bl, 6
    and bx, 18h
    shr bx, 1
    shr bx, 1
    mov byte [v2_tight_memory_length], 1
    jmp v2_tight_segment_destination
