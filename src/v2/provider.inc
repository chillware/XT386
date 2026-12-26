; Native DOS page-provider transport. Physical only, never recursive paging.
; Caller owns exclusive handle/lazy validity/lifecycle. No guest CPU/PIC/FLAGS
; publication occurs here. This is actual INT21 I/O, not a guest BIOS callback.
; BP/DS/SS survive; AX/error, BX,CX,DX,SI,DI,ES and native FLAGS are volatile.
; A collision gives no authority over the existing file. Keep the 8.3
; extension and try another numbered basename using DOS exclusive create.
; This macro is shared by the resident provider and the device segment.
%macro V2_NEXT_SCRATCH_NAME 2
    mov bx, %1+4
    mov cx, 3
%%digit:
    cmp byte [bx], '9'
    jne %%increment
    mov byte [bx], '0'
    dec bx
    loop %%digit
    jmp short %%check
%%increment:
    inc byte [bx]
%%check:
    cmp word [%1+2], '38'
    jne %%ready
    cmp byte [%1+4], '6'
    jne %%ready
    mov ax, 80
    stc
    jmp %2
%%ready:
%endmacro

; BX=owned file, low word of final byte is FFFFh. Each caller supplies its
; error labels and preserves ownership until normal cleanup.
%macro V2_RESERVE_BACKING 4
    mov cx, %1
    mov dx, 0ffffh
    mov ax, 4200h
    int 21h
    cld
    jc %2
    cmp ax, 0ffffh
    jne %4
    cmp dx, %1
    jne %4
    mov bx, [v2_backing_handle]
    mov dx, v2_reserve_zero
    mov cx, 1
    mov ah, 40h
    int 21h
    cld
    jc %2
    cmp ax, 1
    jne %3
    mov bx, [v2_backing_handle]
    xor cx, cx
    xor dx, dx
    mov ax, 4202h
    int 21h
    cld
    jc %2
    or ax, ax
    jnz %4
    cmp dx, %1+1
    jne %4
%endmacro
section .text
%ifdef V2_BANKED_BACKING
%include "src/v2/provider_banks.inc"
%else
; Exclusive scratch creation. A collision never opens/truncates/deletes the
; preexisting file. A later reservation failure leaves actual ownership for
; the caller's normal cleanup; it is not a successful memory initialization.
v2_backing_create:
    cmp byte [v2_backing_owned], 0
    jne .ownership
    cmp byte [v2_backing_open], 0
    jne .ownership
.create:
    mov dx, v2_backing_name
    xor cx, cx
    mov ax, 5b00h
    int 21h
    cld
    jc .create_error
    mov [v2_backing_handle], ax
    mov byte [v2_backing_owned], 1
    mov byte [v2_backing_open], 1
    mov bx, ax
    V2_RESERVE_BACKING 7fh,.done,.short,.seek_error
    clc
.done:
    ret
.create_error:
    cmp ax, 80
    je .collision
    stc
    ret
.collision:
    V2_NEXT_SCRATCH_NAME v2_backing_name,.done
    jmp .create
.ownership:
    mov ax, 0fe02h
    stc
    ret
.short:
    mov ax, 0ff01h
    stc
    ret
.seek_error:
    mov ax, 0ff02h
    stc
    ret

; Only a successfully closed owned file can be deleted. Failed close/delete
; preserves the corresponding ownership field and actual native DOS error.
v2_backing_finish:
    cmp byte [v2_backing_open], 0
    je .delete
    mov bx, [v2_backing_handle]
    mov ah, 3eh
    int 21h
    cld
    jc .done
    mov byte [v2_backing_open], 0
    mov word [v2_backing_handle], 0ffffh
.delete:
    cmp byte [v2_backing_owned], 0
    je .closed
    mov dx, v2_backing_name
    mov ah, 41h
    int 21h
    cld
    jc .done
    mov byte [v2_backing_owned], 0
.closed:
    clc
.done:
    ret
%endif
%unmacro V2_RESERVE_BACKING 4

v2_backing_read_page:
    mov byte [v2_io_operation], 3fh
    jmp v2_page_io
v2_backing_write_page:
    mov byte [v2_io_operation], 40h
v2_page_io:
    ; AX=physical page, ES=actual4096-byte frame, offset0. No near copy.
    mov [v2_io_segment], es
%ifdef V2_BANKED_BACKING
%ifdef V2_MANY_BACKING_FILES
    mov bx, ax
%rep 5
    shr bx, 1
%endrep
    shl bx, 1
    mov bx, [v2_backing_bank_handles+bx]
    mov [v2_backing_handle], bx
    and ax, 31                  ; 32 physical pages per 128 KiB bank
%else
    xor bx, bx
    mov bl, ah
    shl bx, 1
    mov bx, [v2_backing_bank_handles+bx]
    mov [v2_backing_handle], bx
    xor ah, ah                 ; page offset within one 256-page bank
%endif
%endif
    mov dx, ax
    and dx, 15
    ; page*4096: low=low_nibble<<12, high=page>>4, all immediate shifts.
    mov dh, dl
    xor dl, dl
    shl dx, 1
    shl dx, 1
    shl dx, 1
    shl dx, 1
    mov [v2_seek_low], dx
    shr ax, 1
    shr ax, 1
    shr ax, 1
    shr ax, 1
    mov [v2_seek_high], ax
    mov cx, ax
    mov bx, [v2_backing_handle]
    mov ax, 4200h
    int 21h
    cld
    jc .done
    cmp ax, [v2_seek_low]
    jne .seek_mismatch
    cmp dx, [v2_seek_high]
    jne .seek_mismatch
    mov bx, [v2_backing_handle]
    mov cx, 4096
    xor dx, dx
    mov ah, [v2_io_operation]
    push ds
    mov ds, [v2_io_segment]
    int 21h
    pop ds
    cld
    jc .done
    cmp ax, 4096
    je .done
    mov ax, 0ff01h           ; complete returned count was short, not success
    stc
    ret
.seek_mismatch:
    mov ax, 0ff02h
    stc
.done:
    ret

section .data
v2_backing_handle dw 0ffffh
%ifndef V2_BANKED_BACKING
v2_backing_owned db 0
v2_backing_open db 0
v2_backing_name db 'XT386.$$$',0
%endif
v2_reserve_zero db 0
v2_io_segment dw 0
v2_seek_low dw 0
v2_seek_high dw 0
v2_io_operation db 0
