; Unprefixed16-bit LODS dataflow.
; DS:SI is the sole source; ES/DI and FLAGS are untouched. Native SI remains
; the code cursor and DX the measured boundary countdown.
; BX remains preserved scratch in this helper. No value/span staging.
; A read memo was published by the checked path after complete rights/page/
; provider validation. Context/flush/eviction clears its frame. Every miss
; returns before a data read so the complete old first-fault path still owns it.
section .text
%macro V2_TIGHT_LODS 2
%%miss:
    jmp v2_tight_to_checked
%1:
%if %2 = 1
v2_tight_lods8_operand:
%else
v2_tight_lods16_operand:
%endif
    ; Compile-time width; preserve BX/DX/SI. AX/BP/DI/FLAGS scratch.
    V2_SCALAR_LAST bp,6 ; DS read variant
    mov di, [v2_regs+24]
    sub di, [bp+SC_FIRST]
%if %2 = 1
    cmp di, [bp+SC_BYTE_END]
%else
    cmp di, [bp+SC_WORD_END]
%endif
    jae %%miss
    add di, [bp+SC_OFFSET]
    mov es, [bp+SC_FRAME]
    mov bp, [bp+SC_REFERENCE]
    mov byte [bp], V2_FRAME_TOUCHED             ; same actual second-chance hit as checked read
%if %2 = 1
v2_tight_lods8_read:
%else
v2_tight_lods16_read:
%endif
%if %2 = 1
    mov al, [es:di]
    mov [v2_regs], al
%else
    mov ax, [es:di]
    mov [v2_regs], ax
%endif
    ; The complete source has succeeded. Low SI wraps; upper ESI survives.
    test word [v2_eflags], 0400h
    jnz %%reverse
    add word [v2_regs+24], %2
    jmp %%ready
%%reverse:
    sub word [v2_regs+24], %2
%%ready:
    mov es, [v2_direct_frame]
    V2_TIGHT_RETIRE 1
%endmacro
V2_TIGHT_LODS v2_tight_op_lods8,1
V2_TIGHT_LODS v2_tight_op_lods16,2
