; Physical cache working set,not a new guest scheduling event. Hot references
; set the existing replacement byte to3 (same native instruction as before).
; Evictions retain their old page in a bitmap;existing cold clock boundaries
; close windows of AT LEAST100000 published retirements,with actual length.
%define V2_MEMORY_WINDOW_INSTRUCTIONS 100000
%macro V2_MW_SAVE 0
    pushf
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push es
%endmacro
%macro V2_MW_RESTORE 0
    pop es
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    popf
%endmacro
%ifdef MZ_LAYOUT_ENABLED
section .cold
%else
section .text
%endif
v2_memory_window_reset:
    V2_MW_SAVE
    push ds
    pop es
    cld
    xor ax, ax
    mov di, v2_memory_windows_begin
    mov cx, (v2_memory_windows_end-v2_memory_windows_begin)/2
    rep stosw
    V2_MW_RESTORE
    ret

; BX=successfully evicted slot,before its tag/mapping changes. A failed dirty
; spill never calls this:the still-resident audit bit remains observable.
section .text
v2_memory_window_evict:
    pushf
    push ax
    push bx
    push dx
    push di
    test byte [v2_frame_reference+bx], 2
    jz .done
    and byte [v2_frame_reference+bx], 0fdh
    shl bx, 1
    mov ax, [v2_frame_pages+bx]
    cmp ax, V2_PHYSICAL_PAGES
    jae .done
    call v2_valid_bit
    or [v2_memory_window_bitmap+bx], dl
.done:
    pop di
    pop dx
    pop bx
    pop ax
    popf
    ret

; Internal:capture resident hits into the same bitmap,clear only their audit
; bit,then return its exact popcount in CX. Never reads freed frame contents.
%ifdef MZ_LAYOUT_ENABLED
section .cold
%endif
v2_memory_window_gather:
    xor si, si
.resident:
    cmp si, [v2_frame_count]
    jae .count
    test byte [v2_frame_reference+si], 2
    jz .next
    and byte [v2_frame_reference+si], 0fdh
    mov bx, si
    shl bx, 1
    mov ax, [v2_frame_pages+bx]
    cmp ax, V2_PHYSICAL_PAGES
    jae .next
%ifdef MZ_LAYOUT_ENABLED
    call v2_valid_bit_cs_out
%else
    call v2_valid_bit
%endif
    or [v2_memory_window_bitmap+bx], dl
.next:
    inc si
    jmp .resident
.count:
    xor cx, cx
    mov si, v2_memory_window_bitmap
    mov bx, 256
.byte:
    mov al, [si]
    mov dl, 8
.bit:
    shr al, 1
    adc cx, 0
    dec dl
    jnz .bit
    inc si
    dec bx
    jnz .byte
    ret

; DX:AX=actual published retirement count. Preserve all inputs and FLAGS.
; Called ONLY at existing clock-account boundaries:no new IRQ/PIT boundary.
v2_memory_window_observe:
    V2_MW_SAVE
    sub ax, [v2_memory_window_last_end]
    sbb dx, [v2_memory_window_last_end+2]
    cmp dx, V2_MEMORY_WINDOW_INSTRUCTIONS >> 16
    jb .done
    ja .due
    cmp ax, V2_MEMORY_WINDOW_INSTRUCTIONS & 0ffffh
    jb .done
.due:
    mov [v2_memory_window_last_length], ax
    mov [v2_memory_window_last_length+2], dx
    add [v2_memory_window_last_end], ax
    adc [v2_memory_window_last_end+2], dx
    call v2_memory_window_gather
    mov [v2_memory_window_last_distinct], cx
    add [v2_memory_window_total_distinct], cx
    adc word [v2_memory_window_total_distinct+2], 0
    cmp [v2_memory_window_maximum], cx
    jae .maximum
    mov [v2_memory_window_maximum], cx
.maximum:
    add word [v2_memory_window_completed], 1
    adc word [v2_memory_window_completed+2], 0
    push ds
    pop es
    cld
    xor ax, ax
    mov di, v2_memory_window_bitmap
    mov cx, 128
    rep stosw
.done:
    V2_MW_RESTORE
    ret

; DX:AX already holds the wrap-safe elapsed count proven due by clock_account.
v2_memory_window_due:
    V2_MW_SAVE
    jmp v2_memory_window_observe.due

; Final report retains the incomplete interval separately. Call before native
; cleanup;no guest RAM is read/written and no guest clock work is triggered.
v2_memory_window_finish:
    V2_MW_SAVE
    sub ax, [v2_memory_window_last_end]
    sbb dx, [v2_memory_window_last_end+2]
    mov [v2_memory_window_partial_instructions], ax
    mov [v2_memory_window_partial_instructions+2], dx
    xor cx, cx
    or ax, dx
    jz .empty
    call v2_memory_window_gather
.empty:
    mov [v2_memory_window_partial_distinct], cx
    V2_MW_RESTORE
    ret

section .bss
resb ($-$$)&1
v2_memory_windows_begin:
v2_memory_window_completed resd 1
v2_memory_window_last_end resd 1
v2_memory_window_last_length resd 1
v2_memory_window_last_distinct resw 1
v2_memory_window_total_distinct resd 1
v2_memory_window_maximum resw 1
v2_memory_window_partial_instructions resd 1
v2_memory_window_partial_distinct resw 1
v2_memory_window_bitmap resb 256
v2_memory_windows_end:
