; Shared checked instruction-start resolution. The complex direct resolver
; owns exactly the same paging, ROM-hole, frame and interval proof.
section .text
v2_tight_resolve:
    mov ax, [v2_eip]
    mov dx, [v2_eip+2]
    jmp v2_direct_resolve_ip

; Publish stable CS limit and frame-reference address only when its direct
; pointer is resolved. Segment/mode/map/eviction/SMC expiry kills safe_end.
; Preserve ES:SI/BP/CX; AX/BX/FLAGS are the cold resolver's volatile scratch.
v2_tight_publish_code:
%ifndef V2_TEMPLATE_TRANSLATION
    ; Paging/A20 preserve the page offset. Bias belongs to this validated
    ; LINEAR page and CS,not an instruction or a physical-frame identity.
    mov ax, [v2_direct_linear_page]
    mov bx, [v2_direct_linear_page+2]
    sub ax, [v2_segment_bases+4]
    sbb bx, [v2_segment_bases+6]
    mov [v2_tight_ip_bias], ax
    mov [v2_tight_ip_bias+2], bx
    xor ax, ax
    cmp bx, 0ffffh
    jne .window_low
    mov ax, [v2_tight_ip_bias]
    neg ax                      ; nonaligned first page begins at CS:0
.window_low:
    cmp word [v2_direct_page], 0ffh
    jne .window_low_ready
    mov ax, 4096                ; owned ROM holes keep the checked branch route
.window_low_ready:
    mov [v2_tight_window_low], ax
%endif
%ifdef V2_TEMPLATE_TRANSLATION
    call v2_tx_publish_page      ; validated proof publication,not a hot gate
%endif
    mov ax, 0ffffh
    cmp word [v2_segment_limits+6], 0
    jne .limit_ready
    mov ax, [v2_segment_limits+4]
.limit_ready:
    mov [v2_tight_limit], ax
    mov ax, es
    sub ax, [v2_first_frame]
    mov al, ah
    xor ah, ah
    cmp ax, [v2_frame_count]
    jb .owned_reference
    mov ax, v2_code_device_reference
    jmp .reference_ready
.owned_reference:
    add ax, v2_frame_reference
.reference_ready:
    mov [v2_tight_reference], ax
%ifdef V2_DECODED_CACHE
    call v2_dc_publish_code
%endif
    ret
