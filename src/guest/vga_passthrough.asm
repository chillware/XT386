; Public cold port/aperture component,not Windows or a speed benchmark.
; Restore the actual sequencer index/map mask and text cell before stopping.
cpu 386
bits 16
org 7c00h
    cli
    xor ax,ax
    mov ds,ax
    mov es,ax
    mov sp,7000h
    xor bp,bp
    mov dx,3cch
    in al,dx
    mov [4000h],al
    mov dx,3c4h
    in al,dx
    push ax
    mov al,2
    out dx,al
    inc dx
    in al,dx
    push ax
    xor al,0fh
    out dx,al
    in al,dx
    pop bx
    xor bl,0fh
    cmp al,bl
    je .ports_ok
    or bp,1
.ports_ok:
    xor bl,0fh
    mov al,bl
    out dx,al
    dec dx
    pop ax
    out dx,al
    mov ax,0b800h
    mov es,ax
    mov di,0ffeh
    mov ax,[es:di]
    push ax
    mov word [es:di],073ah
    cmp word [es:di],073ah
    je .memory_ok
    or bp,2
.memory_ok:
    pop ax
    mov [es:di],ax
    test bp,bp
    jnz bad
    mov eax,0beefh
    mov bx,0
    mov cx,0
    mov dx,0
    mov si,0
    mov di,0
    mov bp,0
    push ds
    pop es
    push word 2
    popf
    cli
    hlt
done:
bad:
    mov eax,0dead0001h
    hlt
db 'VGAPORT1'
dw done
times 510-($-$$) db 0
dw 0aa55h
