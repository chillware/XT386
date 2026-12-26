; The CS32 decoder and its per-instruction retirement stay in the device
; segment. Cross CS only at lane boundaries or for a shared native helper.
; Every link retains the existing register/FLAGS ABI and uses DS-owned
; pointers fixed once at load. One-segment test builds stay near.
%macro V2_FLAT32_JUMPS 0
    V2_LINK v2_tight_checked_entry
    V2_LINK v2_tight_resolve_failure
    V2_LINK v2_tight_boundary
    V2_LINK v2_tight_refill
    V2_LINK v2_tight_to_checked
    V2_LINK v2_tight_to_checked_2
    V2_LINK v2_tight_fallback_cursor
    V2_LINK v2_tight_shift
%ifdef V2_SINGLE_STEP
    V2_LINK v2_tight_commit
%endif
%endmacro

%macro V2_FLAT32_CALLS 0
    V2_LINK v2_tight_resolve
    V2_LINK v2_tight_publish_cursor
    V2_LINK v2_tight_flush_interval
    V2_LINK v2_operand_written
    V2_LINK v2_complex_shift_compute
    V2_LINK v2_complex_condition_true
%ifdef V2_STOP_AT_RETIRED
    V2_LINK v2_measure_budget
%endif
%if V2_SCALAR_PAGES > 1
    V2_LINK v2_scalar_recent_flat32
    V2_LINK v2_scalar_save
    V2_LINK v2_scalar_publish
%endif
%ifdef V2_FAST_VGA_STORES
    V2_LINK v2_video_store_pointer
%endif
%endmacro

%macro V2_FLAT32_ALUS 0
    V2_LINK v2_alu_add
    V2_LINK v2_alu_or
    V2_LINK v2_alu_adc
    V2_LINK v2_alu_sbb
    V2_LINK v2_alu_and
    V2_LINK v2_alu_sub
    V2_LINK v2_alu_xor
%endmacro

%macro V2_FLAT32_CALL 1
%ifdef V2_SPLIT_CORE
    call far [v2_flat32_ptr_%+%1]
%else
    call %1
%endif
%endmacro

%macro V2_FLAT32_ALU_CALL 0
%ifdef V2_SPLIT_CORE
    shl bx, 1
    call far [v2_flat32_alu_ptrs+bx]
%else
    call word [v2_alu_table+bx]
%endif
%endmacro

%ifdef V2_SPLIT_CORE
section .text
v2_flat32_enter:
    jmp far [v2_flat32_entry_ptr]
v2_flat32_resume_retire:
    jmp far [v2_flat32_retire_ptr]

v2_flat32_link_init:
    mov ax, cs
    mov di, v2_flat32_main_ptrs
    mov cx, (v2_flat32_main_end-v2_flat32_main_ptrs)/4
.main:
    mov [di+2], ax
    add di, 4
    loop .main
    add ax, strict word V2_DEVICE_PARAS
    mov [v2_flat32_entry_ptr+2], ax
    mov [v2_flat32_retire_ptr+2], ax
    ret

%macro V2_LINK 1
v2_flat32_far_%+%1:
    call %1
    retf
%endmacro
V2_FLAT32_CALLS
V2_FLAT32_ALUS
%unmacro V2_LINK 1

section .devices
%macro V2_LINK 1
v2_flat32_jump_%+%1:
    jmp far [v2_flat32_ptr_%+%1]
%endmacro
V2_FLAT32_JUMPS
%unmacro V2_LINK 1

section .data
v2_flat32_entry_ptr dw v2_flat32_entry,0
v2_flat32_retire_ptr dw v2_tight_retire_2100,0
v2_flat32_main_ptrs:
%macro V2_LINK 1
v2_flat32_ptr_%+%1: dw %1,0
%endmacro
V2_FLAT32_JUMPS
%unmacro V2_LINK 1
%macro V2_LINK 1
v2_flat32_ptr_%+%1: dw v2_flat32_far_%+%1,0
%endmacro
V2_FLAT32_CALLS
v2_flat32_alu_ptrs:
V2_FLAT32_ALUS
    dw v2_flat32_far_v2_alu_sub,0 ; CMP uses SUB's flag operation
%unmacro V2_LINK 1
v2_flat32_main_end:
%else
v2_flat32_enter equ v2_flat32_entry
v2_flat32_resume_retire equ v2_tight_retire_2100
%macro V2_LINK 1
v2_flat32_jump_%+%1 equ %1
%endmacro
V2_FLAT32_JUMPS
%unmacro V2_LINK 1
%endif
section .text
