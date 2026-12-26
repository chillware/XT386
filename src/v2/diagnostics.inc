; Stop-only current-memory diagnostics. This is NOT an architectural access:
; no provider calls, page walks with side effects, reference/dirty updates or
; replacement. Missing resident bytes are reported unavailable. AX/BX/CX/DX/
; SI/DI/ES/FLAGS volatile; BP/DS/SS survive. Never changes the primary stop.
%ifndef V2_SHARED_DATA_ONLY
section .text
v2_diagnostic_capture:
    mov byte [v2_stop_bytes_read], 0
    mov byte [v2_stop_byte_policy], 0
    cmp byte [v2_diag_write_valid], 0
    je .begin
    mov ax, [v2_retired]
    cmp ax, [v2_diag_write_retired]
    jne .begin
    mov ax, [v2_retired+2]
    cmp ax, [v2_diag_write_retired+2]
    jne .begin
    mov ax, [v2_eip]
    cmp ax, [v2_diag_write_ip]
    jne .begin
    mov ax, [v2_eip+2]
    cmp ax, [v2_diag_write_ip+2]
    jne .begin
    mov ax, [v2_segment_bases+4]
    cmp ax, [v2_diag_write_base]
    jne .begin
    mov ax, [v2_segment_bases+6]
    cmp ax, [v2_diag_write_base+2]
    jne .begin
    mov byte [v2_stop_byte_policy], 1 ; re-read after modification
.begin:
    xor cx, cx
    mov cl, [v2_decoded_length]
    cmp cx, 15
    jbe .count
    mov cx, 15
.count:
    jcxz .done
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    add ax, [v2_segment_bases+4]
    adc dx, [v2_segment_bases+6]
    jc .unavailable
    mov [v2_diag_address], ax
    mov [v2_diag_address+2], dx
.byte:
    push cx
    call v2_diagnostic_pointer
    pop cx
    jc .unavailable
    xor bx, bx
    mov bl, [v2_stop_bytes_read]
    mov al, [es:si]
    mov [v2_stop_bytes+bx], al
    inc byte [v2_stop_bytes_read]
    add word [v2_diag_address], 1
    adc word [v2_diag_address+2], 0
    mov ax, [v2_diag_address]
    mov dx, [v2_diag_address+2]
    loop .byte
.done:
    ret
.unavailable:
    or byte [v2_stop_byte_policy], 2
    ret

; Linear DX:AX -> current resident ES:SI. Retained stale TLB translations take
; precedence; a miss uses a read-only walk of RESIDENT physical table entries.
; No permission/fault/A-D publication and no substitute bytes on failure.
v2_diagnostic_pointer:
    mov [v2_diag_linear], ax
    mov [v2_diag_linear+2], dx
    test word [v2_cr0+2], 8000h
    jz v2_diagnostic_physical
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
    and bh, 7fh
%rep 3
    shr bx, 1
%endrep
    test word [v2_tlb_page_rights+bx], 4000h
    jz .walk
    cmp [v2_tlb_tags+bx], dx
    jne .walk
    mov dx, [v2_tlb_page_rights+bx]
    and dx, 07ffh
    mov ax, dx
%rep 4
    shr dx, 1
%endrep
%rep 12
    shl ax, 1
%endrep
    jmp .offset
.walk:
    mov ax, [v2_cr3]
    and ax, 0f000h
    mov dx, [v2_diag_linear+2]
%rep 4
    shr dx, 1
%endrep
    and dx, 0ffch
    add ax, dx
    mov dx, [v2_cr3+2]
    call v2_diagnostic_physical
    jc .failed
    test byte [es:si], 1
    jz .failed
    mov ax, [es:si]
    mov dx, [es:si+2]
    and ax, 0f000h
    mov bx, [v2_diag_linear]
%rep 10
    shr bx, 1
%endrep
    mov cx, [v2_diag_linear+2]
    and cx, 003fh
%rep 6
    shl cx, 1
%endrep
    or bx, cx
    and bx, 0ffch
    add ax, bx
    call v2_diagnostic_physical
    jc .failed
    test byte [es:si], 1
    jz .failed
    mov ax, [es:si]
    mov dx, [es:si+2]
    and ax, 0f000h
.offset:
    mov bx, [v2_diag_linear]
    and bx, 0fffh
    or ax, bx
    jmp v2_diagnostic_physical
.failed:
    stc
    ret

; Physical pointer lookup without touching replacement or presentation state.
v2_diagnostic_physical:
    cmp dx, 80h
    jae .missing
    cmp byte [v2_a20], 0
    jne .bus
    and dx, 0ffefh
.bus:
    cmp dx, 0ah
    jb .ordinary
    cmp dx, 0ch
    jb .missing                  ; never touch VGA memory/latches for a report
.ordinary:
    mov bl, ah
    mov bh, dl
    and bl, 0f0h
%rep 3
    shr bx, 1
%endrep
    mov [v2_diag_physical_index], bx
    mov es, [v2_physical_frames+bx]
    mov bx, es
    or bx, bx
    jz .missing
    mov si, ax
    and si, 0fffh
    clc
    ret
.missing:
    stc
    ret

; BX=actually written physical page. Called only after a code-page store.
; Latch the retirement epoch only when this instruction's reported code page
; was written. No per-instruction clearing/capture, and no provider operation.
; Preserve the caller's complete native address/value/FLAGS environment.
v2_diagnostic_note_write:
    pushf
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push es
    mov [v2_diag_written_page], bx
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    add ax, [v2_segment_bases+4]
    adc dx, [v2_segment_bases+6]
    jc .done
    mov [v2_diag_address], ax
    mov [v2_diag_address+2], dx
    call v2_diagnostic_pointer
    jc .last
    mov ax, [v2_diag_physical_index]
    shr ax, 1
    cmp ax, [v2_diag_written_page]
    je .record
.last:
    mov cx, bp
    sub cx, [v2_instruction_start]
    jcxz .done
    cmp cx, 15
    jbe .length
    mov cx, 15
.length:
    dec cx
    mov ax, [v2_diag_address]
    mov dx, [v2_diag_address+2]
    add ax, cx
    adc dx, 0
    jc .done
    call v2_diagnostic_pointer
    jc .done
    mov ax, [v2_diag_physical_index]
    shr ax, 1
    cmp ax, [v2_diag_written_page]
    jne .done
.record:
    mov ax, [v2_retired]
    mov [v2_diag_write_retired], ax
    mov ax, [v2_retired+2]
    mov [v2_diag_write_retired+2], ax
    mov ax, [v2_eip]
    mov [v2_diag_write_ip], ax
    mov ax, [v2_eip+2]
    mov [v2_diag_write_ip+2], ax
    mov ax, [v2_segment_bases+4]
    mov [v2_diag_write_base], ax
    mov ax, [v2_segment_bases+6]
    mov [v2_diag_write_base+2], ax
    mov byte [v2_diag_write_valid], 1
.done:
    pop es
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    popf
    ret

%endif ; shared cold implementation

%ifndef V2_CHECKED_COPY
section .data
v2_diagnostic_abi db 'V2DG0001'
dw v2_stop_bytes_read,v2_stop_byte_policy,v2_diagnostic_physical
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_stop_bytes_read resb 1
v2_stop_byte_policy resb 1       ; bit0 modified this instruction, bit1 unavailable
v2_diag_address resd 1
v2_diag_linear resd 1
v2_diag_write_valid resb 1
v2_diag_write_retired resd 1
v2_diag_write_ip resd 1
v2_diag_write_base resd 1
v2_diag_physical_index resw 1
v2_diag_written_page resw 1
%endif ; shared native data
