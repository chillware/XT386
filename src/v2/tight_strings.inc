; Ordinary byte/word strings. Prefix/dword/boundary misses keep the checked
; primitive. Both complete memo intervals precede the first guest read/write;
; no fallible helper follows. SI=code,DX=countdown remain owned by the loop.
; Read and write proofs are separate, expired by the existing context/eviction
; paths. No privilege, paging or provider checks are bypassed on a miss.
section .text
%macro V2_TIGHT_STRING 3
%define %%device_store 0
%ifdef V2_FAST_VGA_STORES
%define %%device_store (%3 = 2)
%endif
v2_tight_string_%1%2:
%if %3=0 || %3=1
    V2_SCALAR_LAST bp,6 ; DS read
    mov di, [v2_regs+24]
    sub di, [bp+SC_FIRST]
%if %2=1
    cmp di, [bp+SC_BYTE_END]
%else
    cmp di, [bp+SC_WORD_END]
%endif
    V2_TIGHT_FALLBACK jae,1
    add di, [bp+SC_OFFSET]
    mov bx, di                   ; source pointer, not a staged guest value
    mov cx, [bp+SC_FRAME]
    mov [v2_tight_string_source_memo], bp
%endif
%if %3=0 || %3=2
    V2_SCALAR_LAST bp,1 ; ES write
%else
    V2_SCALAR_LAST bp,0          ; ES read
%endif
    mov di, [v2_regs+28]
    sub di, [bp+SC_FIRST]
%if %2=1
    cmp di, [bp+SC_BYTE_END]
%else
    cmp di, [bp+SC_WORD_END]
%endif
%if %%device_store
    jae %%video
%else
    V2_TIGHT_FALLBACK jae,1
%endif
    add di, [bp+SC_OFFSET]
    ; Every proof succeeded. No provider/allocator or faulting operation
    ; remains; publish real second chances only now.
    mov [v2_tight_memory_memo], bp
    mov bp, [bp+SC_REFERENCE]
    mov byte [bp], V2_FRAME_TOUCHED
%if %3=0 || %3=1
    mov bp, [v2_tight_string_source_memo]
    mov bp, [bp+SC_REFERENCE]
    mov byte [bp], V2_FRAME_TOUCHED
    mov es, cx
%if %2=1
    mov al, [es:bx]
%else
    mov ax, [es:bx]
%endif
%else
    mov ax, [v2_regs]
%endif
    mov bp, [v2_tight_memory_memo]
    mov es, [bp+SC_FRAME]
%if %3=0 || %3=2
%if %2=1
    mov [es:di], al
%else
    mov [es:di], ax
%endif
%else
%if %2=1
    cmp al, [es:di]
%else
    cmp ax, [es:di]
%endif
    V2_TIGHT_FLAGS 0
%endif
    test word [v2_eflags], 0400h
    jnz %%reverse
%if %3=0 || %3=1
    add word [v2_regs+24], %2
%endif
    add word [v2_regs+28], %2
    jmp %%indices
%%reverse:
%if %3=0 || %3=1
    sub word [v2_regs+24], %2
%endif
    sub word [v2_regs+28], %2
%%indices:
%if %3=0 || %3=2
    mov byte [v2_tight_memory_length], 1
    V2_TIGHT_WRITTEN v2_tight_string_finish,1
%else
    jmp v2_tight_string_finish
%endif
%if %%device_store
%%video:
    cmp byte [v2_video_store_seen], 0
    V2_TIGHT_FALLBACK je,1
    mov di, [v2_regs+28]
    mov cx, %2-1
    xor bx, bx
    call v2_tight_video_pointer16
    V2_TIGHT_FALLBACK jc,1
    mov es, [v2_bulk_video_interval+SC_FRAME]
    mov ax, [v2_regs]
%if %2=1
    mov [es:di], al
%else
    mov [es:di], ax
%endif
    test word [v2_eflags], 0400h
    jnz %%video_reverse
    add word [v2_regs+28], %2
    jmp %%video_done
%%video_reverse:
    sub word [v2_regs+28], %2
%%video_done:
    mov byte [v2_tight_memory_length], 1
    V2_TIGHT_WRITTEN v2_tight_string_finish,1,1
%endif
%endmacro
V2_TIGHT_STRING movs,1,0
V2_TIGHT_STRING movs,2,0
V2_TIGHT_STRING cmps,1,1
V2_TIGHT_STRING cmps,2,1
V2_TIGHT_STRING stos,1,2
V2_TIGHT_STRING stos,2,2
V2_TIGHT_STRING scas,1,3
V2_TIGHT_STRING scas,2,3
v2_tight_string_finish:
    mov es, [v2_direct_frame]
    V2_TIGHT_RETIRE 1
