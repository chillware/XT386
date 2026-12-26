; Real-mode MOV ES/DS,m16 and LES/LDS r16,m16:16. A single explicit
; segment override is allowed. Any rejected read restarts at the first
; instruction byte before the guest register or segment is changed.
section .text
v2_tight_real_segment_prefixed:
    cmp al,8eh
    je .supported
    cmp al,0c4h
    je .supported
    cmp al,0c5h
    V2_TIGHT_FALLBACK jne,2
.supported:
    test word [v2_cr0],1
    V2_TIGHT_FALLBACK jnz,2
    es lodsb
    mov ch,al
    cmp al,0c0h
    V2_TIGHT_FALLBACK jae,3
    cmp cl,8eh
    jne .pointer
    and al,38h
    jz .pointer
    cmp al,18h
    V2_TIGHT_FALLBACK jne,3
.pointer:
    mov byte [v2_tight_memory_length],3
    call v2_tight_real_segment_ea
    mov bp,[v2_tight_override_memo]
    jmp short v2_tight_real_segment_read

v2_tight_real_segment_default:
    mov byte [v2_tight_memory_length],2
    call v2_tight_real_segment_ea
    jmp short v2_tight_real_segment_read

v2_tight_real_segment_ea:
    xor bx,bx
    mov bl,ch
    shl bx,1
    jmp word [v2_tight_ea_table+bx]

v2_tight_real_segment_read:
    test word [v2_eflags+2],2
    jnz v2_tight_memory_miss
    test word [v2_cr0+2],8000h
    jnz v2_tight_memory_miss
    mov al,[v2_provider_active]
    or al,[v2_page_system]
    jnz v2_tight_memory_miss
    ; Check the last word's position against the existing complete word proof.
    xor bx,bx
    cmp cl,8eh
    je .width
    mov bl,2
.width:
    mov ax,di
    sub ax,[bp+SC_FIRST]
    jc .resident
    add ax,bx
    jc .resident
    cmp ax,[bp+SC_WORD_END]
    jae .resident
    sub ax,bx
    add ax,[bp+SC_OFFSET]
    mov di,ax
    mov es,[bp+SC_FRAME]
    mov bx,[bp+SC_REFERENCE]
    mov byte [bx],V2_FRAME_TOUCHED
    jmp .load

.resident:
    call v2_tight_real_resident_source
    jc v2_tight_memory_miss
    mov byte [bx],V2_FRAME_TOUCHED
.load:
    mov ax,[es:di]
    xor bx,bx
    cmp cl,8eh
    je .mov
    ; Capture BOTH old memory words before writing a possibly aliased GPR.
    mov bp,[es:di+2]
    mov bl,ch
    shl bx,1
    mov bx,[v2_tight_modrm_reg16+bx]
    mov [bx],ax
    mov ax,bp
    xor bx,bx
    test cl,1                    ; C4 LES, C5 LDS
    jz .publish
    jmp short .ds
.mov:
    test ch,18h                  ; destination already restricted to ES/DS
    jz .publish
.ds:
    mov bx,6
.publish:
    push dx
    push si
    call v2_publish_real_segment ; real data reload preserves hidden limits/rights
    pop si
    pop dx
    jmp v2_tight_memory_finish

; BP=read proof, DI=segment offset, BX=0 for word or 2 for far pointer.
; Caller establishes real mode, paging off, no device/provider/system entry.
; On success ES:DI addresses all bytes, BX points to the frame reference.
v2_tight_real_resident_source:
    ; The source page may be resident without an L1 interval. Direct reads
    ; here are restricted to normal, expand-up, low conventional RAM. A20
    ; cannot change these physical addresses. No device/provider read occurs.
    push dx
    mov dx,bx
    inc dx                       ; last byte of a word or far pointer
    mov bx,bp
    sub bx,v2_scalar_memos
%if V2_SCALAR_PAGES > 1
%rep 6
    shr bx,1                     ; two 32-byte records per architectural segment
%endrep
%else
    xor bx,bx
.find_source:
    cmp bp,[v2_scalar_slots+bx]
    je .source_found
    add bx,2
    cmp bx,12
    jb .find_source
    jmp short .decline
.source_found:
    shr bx,1
%endif
    mov al,[v2_segment_access+bx]
    and al,0ch
    cmp al,4
    je .decline
    shl bx,1
    shl bx,1
    mov ax,di
    add ax,dx
    jc .decline
    cmp word [v2_segment_limits+bx+2],0
    jne .linear
    cmp ax,[v2_segment_limits+bx]
    ja .decline
.linear:
    mov ax,di
    add ax,[v2_segment_bases+bx]
    mov bx,[v2_segment_bases+bx+2]
    adc bx,0
    jc .decline
    cmp bx,0ah
    jae .decline
    cmp bx,[v2_ram_limit_hi]
    jae .decline
    mov di,ax
    and di,0fffh
    add dx,di
    cmp dx,0fffh
    ja .decline
    mov bh,bl
    mov bl,ah
    and bl,0f0h
%rep 3
    shr bx,1
%endrep
    mov ax,[v2_physical_frames+bx]
    or ax,ax
    jz .decline
    mov es,ax
    sub ax,[v2_first_frame]
    mov bl,ah
    xor bh,bh
    add bx,v2_frame_reference
    pop dx
    clc
    ret
.decline:
    pop dx
    stc
    ret
