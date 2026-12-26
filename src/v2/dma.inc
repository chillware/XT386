; Idle, no-DREQ programming domain. Intel8237A231466-005 pp7..11,
; IBM5170 SEP85 pp1-9..11, 1-37..39, and MAR84 BIOS Test 2 p5-57.
; Byte latches at 80h..8Fh. Board-specific mirrors stay outside this profile.
; No transfer/TC/HLDA/physical timing claim.
; Match preserves AX; IN returns AL, OUT reads guestAL. CF1 is a balanced
; pre-effect unsupported return. SI/DI/BP survive; BX/CX/AX are scratch.
cpu 8086
%ifndef V2_SHARED_DATA_ONLY
section .text
v2_dma_match:                         ; AX exact16-bit port, CF0=owned; AX preserved
    cmp ax, 0fh
    jbe .yes
    cmp ax, 80h
    jb .no
    cmp ax, 8fh
    jbe .yes
    cmp ax, 0c0h
    jb .no
    cmp ax, 0deh
    ja .no
    test al, 1
    jnz .no
.yes: clc
    ret
.no: stc
    ret

v2_dma_decode:                        ; AX controller port -> SI record/BX0..15
    mov bx, ax
    mov si, v2_dma_controller0
    cmp ax, 0c0h
    jb .done
    sub bx, 0c0h
    shr bx, 1
    add si, 42
.done: ret

v2_dma_in:
    push bx
    push cx
    push si
    cmp ax, 80h
    jb .controller
    cmp ax, 8fh
    ja .controller
    mov bx, ax
    and bx, 0fh
    mov al, [v2_dma_pages+bx]
    jmp .publish
.controller:
    call v2_dma_decode
    cmp bx, 8
    jb .pair
    je .status
    cmp bx, 13
    jne .bad               ; illegal reads NEVER toggle the pointer
    mov al, [si+40]
    jmp .publish
.status:
    mov al, [si+37]
    and byte [si+37], 0f0h
    jmp .publish
.pair:
    shl bx, 1
    xor cx, cx
    mov cl, [si+41]
    add bx, cx
    mov al, [si+bx]
    xor byte [si+41], 1
.publish:
    clc
    jmp .return
.bad:
    stc
.return:
    pop si
    pop cx
    pop bx
    ret

v2_dma_out:
    push bx
    push cx
    push si
    cmp ax, 80h
    jb .controller
    cmp ax, 8fh
    ja .controller
    mov bx, ax
    and bx, 0fh
    mov al, [v2_io_output_value]
    mov [v2_dma_pages+bx], al
    jmp .done
.controller:
    call v2_dma_decode
    mov al, [v2_io_output_value]
    cmp bx, 8
    jb .pair
    je .command
    cmp bx, 9
    je .request
    cmp bx, 10
    je .mask
    cmp bx, 11
    je .mode
    cmp bx, 12
    je .pointer
    cmp bx, 13
    je .clear
    cmp bx, 14
    je .unmask
    and al, 0fh
    mov [si+39], al
    jmp .done
.command:
    test al, 1                     ; no memory-to-memory service engine
    jnz .bad
    mov [si+36], al
    jmp .done
.request:
    test al, 4                     ; request-set is outside idle-only domain
    jnz .bad
    jmp .done                     ; all admitted requests already clear
.mask:
    xor bx, bx
    mov bl, al
    and bx, 3
    mov ah, [v2_dma_bits+bx]
    test al, 4
    jz .mask_clear
    or [si+39], ah
    jmp .done
.mask_clear:
    not ah
    and [si+39], ah
    jmp .done
.mode:
    mov ah, al
    and ah, 0ch
    cmp ah, 0ch                    ; illegal transfer type, no write
    je .bad
    xor ah, ah
    mov bx, ax
    and bx, 3
    shr al, 1
    shr al, 1
    mov [si+bx+32], al             ; six stored bits, channel selection separate
    jmp .done
.clear:
    mov byte [si+36], 0
    mov byte [si+37], 0
    mov byte [si+38], 0
    mov byte [si+39], 0fh
    mov byte [si+40], 0
.pointer:
    mov byte [si+41], 0
    jmp .done
.unmask:
    mov byte [si+39], 0
    jmp .done
.pair:
    shl bx, 1
    xor cx, cx
    mov cl, [si+41]
    add bx, cx
    mov [si+bx], al
    mov [si+bx+16], al             ; base and current loaded together
    xor byte [si+41], 1
.done:
    clc
    jmp .return
.bad:
    stc
.return:
    pop si
    pop cx
    pop bx
    ret

v2_dma_reset:                         ; virtual platform reset, not Master Clear
    push ax
    push cx
    push di
    mov di, v2_dma_state
    mov cx, v2_dma_end-v2_dma_state
.zero:
    mov byte [di], 0
    inc di
    loop .zero
    mov byte [v2_dma_controller0+39], 0fh
    mov byte [v2_dma_controller1+39], 0fh
    pop di
    pop cx
    pop ax
    ret
%endif ; shared cold implementation

%ifndef V2_CHECKED_COPY
section .data
v2_dma_bits db 1,2,4,8
v2_dma_metadata db 'V2DM0001'
dw v2_dma_state,v2_dma_end,v2_dma_pages,v2_dma_controller0,v2_dma_controller1,42
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_dma_state:
v2_dma_controller0 resb 42             ; current16/base16/mode4/cmd/status/req/mask/temp/ff
v2_dma_controller1 resb 42
v2_dma_pages resb 16                   ; AT page mapper, including POST scratch latches
v2_dma_end:
%endif ; shared native data
section .text
