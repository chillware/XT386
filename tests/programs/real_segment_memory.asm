; Public 386 guest for the memory-to-segment lane. Executes inside XT386.
cpu 386
bits 16
org 7c00h
    cli
    xor ax,ax
    mov ds,ax
    mov word [34h],gp
    mov word [36h],0
%if LIMITED
    lgdt [gdtr]
    mov eax,cr0
    or al,1
    mov cr0,eax
    jmp 8:protected_entry
protected_entry:
    mov ax,10h
    mov ds,ax
    mov ax,18h
    mov es,ax
    mov eax,cr0
    and al,0feh
    mov cr0,eax
    jmp 0:real_entry
real_entry:
%endif
    mov ax,1000h
    mov ss,ax
    xor sp,sp
    push word 159dh
    pop si
    mov ax,2000h
    mov ds,ax
    mov ax,3000h
    mov es,ax
%if PREFIX==1
    mov ax,3000h
%elif PREFIX==2
    mov ax,1000h
%elif PREFIX==3
    mov ax,0                    ; CS source below the boot program
%elif PREFIX==5
    mov ax,4700h
%elif PREFIX==6
    mov ax,5200h
%else
    mov ax,2000h
%endif
    mov fs,ax                    ; prepare through a different segment
%if PREFIX==6
    mov gs,ax
%endif
    mov bx,OFFSET
%if PREFIX==4
    mov bp,bx                    ; DS must override BP's default SS
    %define SOURCE_REG bp
%else
    %define SOURCE_REG bx
%endif
%if FORM<2
    mov word [fs:bx],4000h
%else
    mov word [fs:bx],8765h
    mov word [fs:bx+2],4000h
%endif
%if PREFIX==6
    mov ax,6400h                 ; only GS still addresses the prepared words
    mov fs,ax
%endif
%if WARM
    mov ax,[bx]
%endif
    mov ebx,0cafe0000h+OFFSET
    mov eax,0abcd1357h
    stc
target:
%if PREFIX==1
    db 26h
%elif PREFIX==2
    db 36h
%elif PREFIX==3
    db 2eh
%elif PREFIX==4
    db 3eh
%elif PREFIX==5
    db 64h
%elif PREFIX==6
    db 65h
%endif
%if FORM==0
    mov es,[byte SOURCE_REG+0]
%elif FORM==1
    mov ds,[byte SOURCE_REG+0]
%elif FORM==2
    les bx,[byte SOURCE_REG+0]
%else
    lds bx,[byte SOURCE_REG+0]
%endif
    hlt
success_end:
gp:
    mov bp,sp
    mov di,[ss:bp]
    hlt
fault_end:
%if LIMITED
align 2,db 0
gdtr: dw gdt_end-gdt-1
      dd gdt
gdt:  dq 0
      dw 0ffffh,0
      db 0,9ah,0,0
      dw 0fffh,0
      db 2,92h,40h,0
      dw 0fffh,0
      db 3,0f2h,40h,0
gdt_end:
%endif
db 'SL41'
dw target,success_end,fault_end
times 510-($-$$) db 0
dw 0aa55h
