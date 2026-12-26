; Logical initial contents are independent of unused native backing bytes.
; Only a complete successful spill publishes validity. Physical page numbers
; are already A20-mapped; provider transport never translates them recursively.
section .text
v2_lazy_discard:
    push ax
    push cx
    push di
    push es
    push ds
    pop es
    cld
    xor ax, ax
    mov di, v2_backing_valid
    mov cx, 128
    rep stosw
    pop es
    pop di
    pop cx
    pop ax
    ret

v2_read_page:
    cmp ax, 2048
    jae v2_lazy_bounds
    call v2_valid_bit
    test [v2_backing_valid+bx], dl
    jnz .backed
    push ax
    xor ax, ax
    xor di, di
    mov cx, 2048
    cld
    rep stosw                 ; initialize directly in the actual far frame
    pop ax
    ; The cold platform initializer supplies ROM/BDA/boot contents. It may
    ; not call the linear walker or publish a valid backing bit.
    call v2_initial_page
    jc .done
    add word [v2_zero_fills], 1
    adc word [v2_zero_fills+2], 0
    clc
.done:
    ret
.backed:
    call v2_backing_read_page
    jc .done
    add word [v2_backing_fills], 1
    adc word [v2_backing_fills+2], 0
    clc
    ret

v2_write_page:
    cmp ax, 2048
    jae v2_lazy_bounds
    push ax
    call v2_backing_write_page
    pop bx                    ; preserve CF/errorAX from the real provider
    jc .done
    mov ax, bx
    call v2_valid_bit
    or [v2_backing_valid+bx], dl
    add word [v2_dirty_spills], 1
    adc word [v2_dirty_spills+2], 0
    clc
.done:
    ret
v2_lazy_bounds:
    mov ax, 0fe01h
    stc
    ret

section .bss
v2_backing_valid resb 256
