; Public real-mode source and stack ordering fixture, executed inside XT386.
cpu 386
bits 16
org 7c00h

%assign DEST ((INITIAL_SP - 2) & 0ffffh)
%if ADDRESS == 1
    %define OPERAND es:bx
    %assign SOURCE_SEG 3000h
%elif ADDRESS == 2
    %define OPERAND bp
    %assign SOURCE_SEG STACK_SEG
%else
    %define OPERAND bx
    %assign SOURCE_SEG 2000h
%endif

    cli
    mov ax,STACK_SEG
    mov ss,ax
    mov esp,09abc0000h + INITIAL_SP
    push strict word 5aa5h
    pop di
    mov ax,2000h
    mov ds,ax
    mov ax,3000h
    mov es,ax
    mov ax,SOURCE_SEG
    mov fs,ax
    mov ebx,0cafe0000h + SOURCE
    mov ebp,0dead0000h + SOURCE
%ifdef WARM_WRAP
    ; Leave the high stack page's write interval current when SP wraps to FFFEh.
    mov word [ss:((DEST+2) & 0ffffh)],3cc3h
    mov word [ss:((DEST-2) & 0ffffh)],8142h
%else
    mov word [ss:((DEST-2) & 0ffffh)],8142h
    mov word [ss:((DEST+2) & 0ffffh)],3cc3h
%endif
    mov word [fs:bx],0b16eh
%if WARM
    mov ax,[OPERAND]
%endif
    mov eax,098761234h
    stc
target:
    push word [byte OPERAND+0]
    hlt
finished:
    db 'PUSH'
    dw target,finished
    times 510-($-$$) db 0
    dw 0aa55h
