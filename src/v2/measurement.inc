; Explicit stop-count measurement build only. No injected guest endpoint and
; no pending IRQ consumption. Default builds contain none of these routines.
%ifdef V2_STOP_AT_RETIRED
%assign V2_MEASURE_STAMPS V2_STOP_AT_RETIRED / 1000000
section .text
v2_measure_reset:
    push ax
    push cx
    push di
    push es
    push ds
    pop es
    xor ax, ax
    mov di, v2_measure_ticks
    mov cx, 2*V2_MEASURE_STAMPS
    cld
    rep stosw
    pop es
    pop di
    pop cx
    pop ax
    mov word [v2_measure_count], 0
    mov word [v2_measure_next], 1000000&65535
    mov word [v2_measure_next+2], 1000000>>16
    jmp v2_measure_clip_next

v2_measure_clip_next:
    cmp word [v2_measure_next+2], V2_STOP_AT_RETIRED>>16
    jb .done
    ja .clip
    cmp word [v2_measure_next], V2_STOP_AT_RETIRED&65535
    jbe .done
.clip:
    mov word [v2_measure_next], V2_STOP_AT_RETIRED&65535
    mov word [v2_measure_next+2], V2_STOP_AT_RETIRED>>16
.done:
    ret

; DX=existing fast interval budget. Never skip a million/endpoint boundary;
; retain the original clock/pace/65536 deadlines when they are earlier.
v2_measure_budget:
    push ax
    push bx
    mov ax, [v2_measure_next]
    mov bx, [v2_measure_next+2]
    sub ax, [v2_retired]
    sbb bx, [v2_retired+2]
    or bx, bx
    jnz .done
    cmp ax, dx
    jae .done
    mov dx, ax
.done:
    pop bx
    pop ax
    ret

; Called only at a published instruction boundary. Extra outer clock reads
; are measurement overhead included in native timings,not subtracted away.
v2_measure_boundary:
    cmp word [v2_stop], V2_RUN
    jne .done
    push ax
    push bx
    push cx
    push dx
    cmp word [v2_measure_count], V2_MEASURE_STAMPS
    jae .endpoint
    ; A clipped endpoint before the next million is not a million stamp.
    cmp word [v2_retired+2], V2_STOP_AT_RETIRED>>16
    jne .stamp
    cmp word [v2_retired], V2_STOP_AT_RETIRED&65535
    jne .stamp
%if V2_STOP_AT_RETIRED % 1000000
    jmp .endpoint
%endif
.stamp:
    call v2_clock_native
    sub dx, [v2_guest_start_ticks]
    sbb cx, [v2_guest_start_ticks+2]
    mov bx, [v2_measure_count]
    shl bx, 1
    shl bx, 1
    mov [v2_measure_ticks+bx], dx
    mov [v2_measure_ticks+bx+2], cx
    inc word [v2_measure_count]
    add word [v2_measure_next], 1000000&65535
    adc word [v2_measure_next+2], 1000000>>16
    call v2_measure_clip_next
.endpoint:
    cmp word [v2_retired+2], V2_STOP_AT_RETIRED>>16
    jne .restored
    cmp word [v2_retired], V2_STOP_AT_RETIRED&65535
    jne .restored
    mov word [v2_stop], 22        ; actual stop-count endpoint,not HLT/GUI exit
.restored:
    pop dx
    pop cx
    pop bx
    pop ax
.done:
    ret

; Build decimal labels in one shared buffer at report time. Only the actual
; timestamp slots grow with the selected count. No extra per-step work.
v2_measure_report:
    mov dx, v2_measure_label_count
    call v2_report_emit
    mov ax, [v2_measure_count]
    call v2_hex_word
    mov dx, v2_newline
    call v2_report_emit
%if V2_MEASURE_STAMPS
    mov bp, 1
    mov si, v2_measure_ticks
.stamp:
    mov dx, v2_measure_label_prefix
    call v2_report_emit
    mov ax, bp
    aam
    add ax, 3030h
    mov [v2_measure_label_digits], ah
    mov [v2_measure_label_digits+1], al
    mov dx, v2_measure_label_digits
    cmp ah, '0'
    jne .print_digits
    inc dx
.print_digits:
    call v2_report_emit
    mov dx, v2_measure_label_suffix
    call v2_report_emit
    mov ax, [si+2]
    call v2_hex_word
    lodsw
    call v2_hex_word
    add si, 2
    mov dx, v2_newline
    call v2_report_emit
    inc bp
    cmp bp, V2_MEASURE_STAMPS
    jbe .stamp
%endif
    ret

section .data
v2_measure_metadata db 'V2ME0001'
dw v2_measure_next,v2_measure_count,v2_measure_ticks
dd V2_STOP_AT_RETIRED
v2_measure_label_count db 'MILLION_STAMPS=$'
v2_measure_label_prefix db 'MILLION_$'
v2_measure_label_digits db '00$'
v2_measure_label_suffix db '_TICKS=$'
section .bss
v2_measure_next resd 1
v2_measure_count resw 1
v2_measure_ticks resd V2_MEASURE_STAMPS
%endif
