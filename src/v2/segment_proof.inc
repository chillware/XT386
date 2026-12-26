; Two validated address16 proofs per ES/DS access direction. The four slots
; are independent of the ordinary scalar page banks. No guest data is saved.
; Each way contains the architectural part of a scalar proof (through
; SC_STACK_END), followed by selector, hidden cache, PE and CPL.


; SI=fixed L1, ES=DS. BX=architectural segment word index, DI=set.
v2_segment_proof_key:
    mov di,v2_segment_proof_sets
    xor bx,bx
    cmp si,v2_scalar_memos
    je .key
    add di,V2_SEG_SET_BYTES
    cmp si,v2_scalar_memos+V2_SCALAR_ENTRY_BYTES
    je .key
    mov bx,6
    add di,V2_SEG_SET_BYTES
    cmp si,v2_scalar_memos+6*V2_SCALAR_ENTRY_BYTES
    je .key
    add di,V2_SEG_SET_BYTES
    cmp si,v2_scalar_memos+7*V2_SCALAR_ENTRY_BYTES
    jne .miss
.key:
    test word [v2_eflags+2],2
    jnz .miss
    mov al,[v2_page_system]
    or al,[v2_provider_active]
    jnz .miss
    mov ax,[v2_segments+bx]
    mov [v2_segment_proof_scratch],ax
    shl bx,1
%assign I 0
%rep 2
    mov ax,[v2_segment_bases+bx+I]
    mov [v2_segment_proof_scratch+2+I],ax
    mov ax,[v2_segment_limits+bx+I]
    mov [v2_segment_proof_scratch+6+I],ax
%assign I I+2
%endrep
    shr bx,1
    shr bx,1
    mov al,[v2_segment_access+bx]
    mov ah,[v2_segment_attributes+bx]
    mov [v2_segment_proof_scratch+10],ax
    mov al,[v2_cr0]
    and al,1
    mov ah,[v2_cpl]
    mov [v2_segment_proof_scratch+12],ax
    clc
    ret
.miss:
    stc
    ret

; ZF=1 for an occupied way with the same complete segment key. ES=DS.
v2_segment_proof_matches:
    cmp word [di+SC_FRAME],1
    jb .empty
    push si
    push di
    push cx
    mov si,v2_segment_proof_scratch
    add di,V2_SEG_PROOF_BYTES
    mov cx,V2_SEG_KEY_BYTES/2
    repe cmpsw
    pop cx
    pop di
    pop si
.empty:
    ret

; SI is the fixed slot just published by the checked resolver. Preserve
; registers including the caller's ES:DI data address. CF is set by caller.
v2_segment_proof_remember:
    cmp word [si+SC_BYTE_END],0
    je .done
    push ax
    push bx
    push cx
    push di
    push si
    push es
    push ds
    pop es
    call v2_segment_proof_key
    jc .restore
    cld
    cmp byte [v2_segment_proof_live],0
    jne .choose
    push di
    mov di,v2_segment_proof_sets
    mov cx,4
.initialize:
    mov word [di+SC_FRAME],0
    mov word [di+V2_SEG_WAY_BYTES+SC_FRAME],0
    mov word [di+2*V2_SEG_WAY_BYTES],0
    add di,V2_SEG_SET_BYTES
    loop .initialize
    pop di
    mov byte [v2_segment_proof_live],1
.choose:
    mov bx,di
    call v2_segment_proof_matches
    je .first
    add di,V2_SEG_WAY_BYTES
    call v2_segment_proof_matches
    je .second
    cmp word [bx+SC_FRAME],0
    je .first
    cmp word [di+SC_FRAME],0
    je .second
    cmp word [bx+2*V2_SEG_WAY_BYTES],0
    jne .second
.first:
    mov di,bx
    mov word [bx+2*V2_SEG_WAY_BYTES],V2_SEG_WAY_BYTES
    jmp .copy
.second:
    mov word [bx+2*V2_SEG_WAY_BYTES],0
.copy:
    mov cx,V2_SEG_PROOF_BYTES/2
    rep movsw
    mov si,v2_segment_proof_scratch
    mov cx,V2_SEG_KEY_BYTES/2
    rep movsw
.restore:
    pop es
    pop si
    pop di
    pop cx
    pop bx
    pop ax
.done:
    ret

; BP=fixed L1, DI=original wrapped offset, CL bit 0=word. The caller
; rechecks the complete width before consuming the returned fixed proof.
v2_segment_proof_lookup:
    cmp byte [v2_segment_proof_live],0
    je .miss
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push es
    push ds
    pop es
    mov dx,di
    mov si,bp
    call v2_segment_proof_key
    jc .failed
    cld
    call v2_segment_proof_matches
    je .verify
    add di,V2_SEG_WAY_BYTES
    call v2_segment_proof_matches
    jne .failed
.verify:
    sub dx,[di+SC_FIRST]
    test cl,1
    jnz .word
    cmp dx,[di+SC_BYTE_END]
    jmp .bounded
.word:
    cmp dx,[di+SC_WORD_END]
.bounded:
    jae .failed
    mov bx,[di+SC_CODE_PAGE]
    shl bx,1
    mov ax,[di+SC_FRAME]
    cmp ax,[v2_physical_frames+bx]
    jne .failed
    mov si,di
    mov di,bp
    mov cx,V2_SEG_PROOF_BYTES/2
    rep movsw
    mov bx,bp
    sub bx,v2_scalar_memos
    shl bx,1
    add bx,v2_scalar_banks
    mov [bp+SC_OWNER],bx
    mov word [bp+SC_BIT],0
    cmp byte [v2_scalar_live_active],0
    je .found
    mov bx,[bx+36]
    mov [bx],bp
.found:
    clc
    jmp .restore
.failed:
    stc
.restore:
    pop es
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
.miss:
    stc
    ret
