; Public guest input. The source defaults to SS because the base register is BP.
cpu 386
bits 16
org 7c00h
    cli
    mov ax,2000h
    mov ds,ax
    mov ax,1000h
    mov ss,ax
    mov fs,ax
    mov ax,3000h
    mov es,ax
    mov ebp,1357fffch
    mov esp,24680000h
    push word 159dh
    pop si
    mov word [ds:0fffch],9876h
    mov word [ds:0fffeh],7654h
    mov word [fs:0fffch],4321h
    mov word [fs:0fffeh],4000h
    stc
%if LOAD_SP
    les sp,[byte bp+0]
%else
    lds bp,[byte bp+0]
%endif
    hlt
end_guest:
    db 'BP41'
    dw end_guest
times 510-($-$$) db 0
dw 0aa55h
