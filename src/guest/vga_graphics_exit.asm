; Public graphics-entry/exit isolation after a native WIN count timeout.
; Deliberately leave mode12 active:XT386 must restore outer DOS at cleanup.
cpu 386
bits 16
org 7c00h
    cli
    xor ax,ax
    mov ds,ax
    mov ss,ax
    mov sp,7000h
    mov ax,12h
    int 10h
    mov ah,0fh
    int 10h
    cmp al,12h
    jne bad
    mov ax,0a000h
    mov es,ax
    mov word [es:0],55aah
    cmp word [es:0],55aah
    jne bad
    xor eax,eax
    mov ds,ax
    mov es,ax
    mov fs,ax
    mov gs,ax
    mov ebx,eax
    mov ecx,eax
    mov edx,eax
    mov ebp,eax
    mov esi,eax
    mov edi,eax
    mov eax,0beefh
    push word 2
    popf
    cli
    hlt
done:
bad:
    mov eax,0bad00001h
    cli
    hlt
db 'VGAGEXIT'
dw done
times 510-($-$$) db 0
dw 0aa55h
