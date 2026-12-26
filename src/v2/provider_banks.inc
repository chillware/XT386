; Default DOS backing transport. Eight independent 1 MiB scratch extents
; keep FAT chain traversal within a bank. Logical page validity is unchanged.
%ifdef V2_MANY_BACKING_FILES
%define V2_BANK_COUNT 64
%define V2_BANK_END_HIGH 1
%define V2_BANK_OWNED (v2_backing_bank_owned+bx)
%else
%define V2_BANK_COUNT 8
%define V2_BANK_END_HIGH 000fh
%define V2_BANK_OWNED v2_backing_bank_owned
%endif

section .text
%ifdef V2_MANY_BACKING_FILES
v2_backing_prepare_handles:
    ; Five inherited handles, the executable, HDD and current floppy,
    ; plus the replacement floppy and the graphics menu scratch file.
    ; DOS allocates the JFT before XT386 measures free frame memory.
    mov bx, V2_BANK_COUNT+10
    mov ah, 67h
    int 21h
    cld
    ret
%endif
v2_backing_create:
    mov byte [v2_backing_bank], 0
.next:
    call v2_backing_bank_select
    test [V2_BANK_OWNED], cl
    jnz .ownership_error
    mov dx, v2_backing_bank_name
    xor cx, cx
    mov ax, 5b00h
    int 21h
    cld
    jc .create_error
    mov [v2_backing_handle], ax
    call v2_backing_bank_select
    mov [v2_backing_bank_handles+bx], ax
    or [V2_BANK_OWNED], cl
    mov bx, ax
    V2_RESERVE_BACKING V2_BANK_END_HIGH,.done,.short,.seek_error
    inc byte [v2_backing_bank]
    cmp byte [v2_backing_bank], V2_BANK_COUNT
    jb .next
    clc
.done:
    ret
.create_error:
    cmp ax, 80
    je .collision
    stc
    ret
.collision:
    ; Close and unlink only the earlier banks created by this invocation.
    ; The colliding filename never acquired a handle or ownership bit.
    call v2_backing_finish
    jc .done
    V2_NEXT_SCRATCH_NAME v2_backing_bank_name,.done
    jmp v2_backing_create
.ownership_error:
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

; All bank operations are attempted; report the first actual error. A
; failed close keeps its handle and ownership and must not delete the file.
v2_backing_finish:
    mov word [v2_backing_bank_error], 0
    mov word [v2_backing_handle], 0ffffh
    mov byte [v2_backing_bank], 0
.next:
    call v2_backing_bank_select
    test [V2_BANK_OWNED], cl
    jz .continue
    mov bx, [v2_backing_bank_handles+bx]
    cmp bx, 0ffffh
    je .delete
    mov ah, 3eh
    int 21h
    cld
    jc .close_error
    call v2_backing_bank_select
    mov word [v2_backing_bank_handles+bx], 0ffffh
.delete:
    mov dx, v2_backing_bank_name
    mov ah, 41h
    int 21h
    cld
    jc .error
    call v2_backing_bank_select
    not cl
    and [V2_BANK_OWNED], cl
    jmp .continue
.close_error:
    call v2_backing_bank_select
    mov dx, [v2_backing_bank_handles+bx]
    mov [v2_backing_handle], dx
.error:
    cmp word [v2_backing_bank_error], 0
    jne .continue
    mov [v2_backing_bank_error], ax
.continue:
    inc byte [v2_backing_bank]
    cmp byte [v2_backing_bank], V2_BANK_COUNT
    jb .next
    mov ax, [v2_backing_bank_error]
    cmp ax, 1
    cmc
    ret

; Return word-handle offset in BX, ownership mask in CL, and select the
; owned basename. AX preserves the actual native success or error value.
v2_backing_bank_select:
    xor bx, bx
    mov bl, [v2_backing_bank]
%ifdef V2_MANY_BACKING_FILES
    mov ch, bl
    and bl, 0fh
    mov cl, [v2_backing_bank_digits+bx]
    mov [v2_backing_bank_name+8], cl
    mov bl, ch
%rep 4
    shr bl, 1
%endrep
    mov cl, [v2_backing_bank_digits+bx]
    mov [v2_backing_bank_name+7], cl
    mov bl, ch
    mov cl, 1
%else
    mov cl, [v2_backing_bank_bits+bx]
    add bl, '0'
    mov [v2_backing_bank_name+8], bl
    sub bl, '0'
%endif
    shl bx, 1
    ret

section .data
%ifdef V2_MANY_BACKING_FILES
db 'V2BK0002'
dw V2_BANK_COUNT
v2_backing_bank_name db 'XT386.$00',0
v2_backing_bank_digits db '0123456789ABCDEF'
%else
db 'V2BK0001'
v2_backing_bank_name db 'XT386.$00',0
v2_backing_bank_bits db 1,2,4,8,16,32,64,128
%endif
v2_backing_bank_handles times V2_BANK_COUNT dw 0ffffh
v2_backing_bank dw 0
%ifdef V2_MANY_BACKING_FILES
v2_backing_bank_owned times V2_BANK_COUNT dw 0
%else
v2_backing_bank_owned db 0
%endif
v2_backing_bank_error dw 0
section .text

%undef V2_BANK_COUNT
%undef V2_BANK_END_HIGH
%undef V2_BANK_OWNED
