; Owned real text firmware ABI. Actual guest STI/INTF4/IRET, full signature.
; BDA and direct text-aperture operations match the selected v1 mode3 model.
; No frame/IP/SP edit, protected callback, cached framebuffer or IRQ clear.
section .text
%ifndef V2_SHARED_DATA_ONLY
v2_bios_video:
%ifdef V2_HOST_HEARTBEAT
    call v2_heartbeat_restore
%endif
    test word [v2_cr0], 1
    jnz .vm
    test word [v2_cr0+2], 8000h
    jnz v2_mode_frontier
    test word [v2_eflags+2], 0fffeh ; RF is retained until service retirement
    jnz v2_mode_frontier
    test word [v2_eflags], 100h
    jnz v2_mode_frontier
    jmp .length
.vm:
    mov ax, [v2_eflags+2]
    and ax, 0fffeh
    cmp ax, 2
    jne v2_mode_frontier
    cmp byte [v2_cpl], 3
    jne v2_mode_frontier
    test word [v2_eflags], 100h ; exact owned escape,any IOPL;TF remains closed
    jne v2_mode_frontier
.length:
    mov bx, bp
    sub bx, [v2_instruction_start]
    cmp bx, 2
    jne v2_mode_frontier
    test word [v2_eflags+2], 2
    jnz .signature_ready        ; current mapped stub was matched in event path
    call v2_video_signature
    jc v2_step_return
.signature_ready:
%ifndef V2_CGA_PRESENTATION
    mov al, [v2_vga_graphics]
    or al, [v2_vga_rom_bound]
    jnz .adapter_rom             ; actual adapter retains its BIOS services
    cmp byte [v2_regs+1], 0bh
    je .adapter_rom              ; let the admitted card handle its palette
    cmp byte [v2_regs+1], 0fh
    ja .adapter_rom
    cmp byte [v2_regs+1], 0
    jne .text_profile
    cmp byte [v2_regs], 3
    jne .adapter_rom             ; actual ROM decides its mode inventory
.text_profile:
%endif
    mov byte [v2_video_touch_bda], 0
    mov byte [v2_video_touch_vram], 0
    cmp byte [v2_regs+1], 0fh
    ja v2_retire                   ; exact selected XT early IRET domain
    cmp byte [v2_regs+1], 2
    jne .prepare
    cmp byte [v2_regs+13], 7
    ja v2_retire                   ; raw cursor SET ignores BH>7
.prepare:
    cmp byte [v2_regs+1], 3
    je .cursor_get                ; raw original query may read outside page0
    call v2_video_bda
    jc v2_step_return
    mov al, [v2_regs+1]
    cmp al, 0
    je v2_video_mode3
    cmp al, 0fh
    je .query_mode
    cmp al, 1
    je .shape
    cmp al, 2
    je .cursor_set
    cmp al, 3
    je .cursor_get
    cmp word [es:449h], 5003h
    jne v2_mode_frontier
    cmp word [es:44ch], 1000h
    jne v2_mode_frontier
    cmp al, 4
    jne .pixels
    mov byte [v2_regs+1], 0       ; no light pen
    jmp v2_video_finish
.pixels:
    cmp al, 0ch                   ; no pixel service in mode 3
    je v2_video_finish
    cmp al, 0dh
    je v2_video_finish
    cmp al, 5
    je .page
    cmp al, 8
    je .read_cell
    cmp al, 9
    je v2_video_write_cells
    cmp al, 0ah
    je v2_video_write_cells
    xor bx, bx
    mov bl, [es:462h]
    cmp bl, 3
    ja v2_mode_frontier
    shl bx, 1
    mov ax, [v2_video_pages+bx]
    cmp [es:44eh], ax
    jne v2_mode_frontier
    mov [v2_video_page], ax
    add bx, 450h
    mov [v2_video_cursor], bx
    mov al, [v2_regs+1]
    cmp al, 6
    je v2_video_scroll
    cmp al, 7
    je v2_video_scroll
    cmp al, 0eh
    je v2_video_tty
    jmp v2_mode_frontier
.query_mode:
    mov ax, [es:449h]
    mov dl, [es:462h]
    mov [v2_regs], ax
    mov [v2_regs+13], dl
    jmp v2_video_finish
%ifndef V2_CGA_PRESENTATION
.adapter_rom:
    ; The existing owned stub has executed STI/INTF4 with the original guest
    ; INT10 frame still on the guest stack. Tail-chain original adapter code,
    ; not a native INT10 shortcut or invented register/font-pointer response.
    ; V86 keeps CPL3/paging and the actual monitor's original stack. Ordinary
    ; adapter instructions perform their own checks;no native BIOS callback.
    test word [v2_cr0], 1
    jz .adapter_ready
    test word [v2_eflags+2], 2
    jz v2_mode_frontier
.adapter_ready:
    cmp word [v2_vga_rom_end], 0
    je v2_mode_frontier
    mov ax, [v2_vga_bios_vector+2]
    mov bx, 2
    call v2_publish_real_segment
    jc v2_step_return
    mov byte [v2_vga_rom_bound], 1 ; backend choice,not a graphics-mode claim
    mov ax, [v2_vga_bios_vector]
    mov [v2_decode_ip], ax
    mov word [v2_decode_ip+2], 0
    jmp v2_retire_target
%endif
.shape:
    call v2_video_bda_write
    jc v2_step_return
    mov ax, [v2_regs+4]
    mov [es:460h], ax              ; ordered low CL, high CH on8088
    call v2_crtc_bios_shape
    mov byte [v2_video_touch_bda], 1
    jmp v2_video_finish
.cursor_set:
    call v2_video_bda_write
    jc v2_step_return
    xor bx, bx
    mov bl, [v2_regs+13]
    shl bx, 1
    mov ax, [v2_regs+8]
    mov [es:bx+450h], ax
    call v2_crtc_bios_set
    mov byte [v2_video_touch_bda], 1
    jmp v2_video_finish
.cursor_get:
    call v2_video_raw_cursor
    jc v2_step_return
    mov [v2_regs+8], dx
    mov [v2_regs+4], cx
    jmp v2_video_finish
.page:
    call v2_video_bda_write
    jc v2_step_return
    xor bx, bx
    mov bl, [v2_regs]
    cmp bl, 3
    ja v2_mode_frontier
    mov al, bl
    shl bx, 1
    mov dx, [es:bx+450h]           ; selected page's original cursor read
    mov [es:462h], al
    mov ax, [v2_video_pages+bx]
    mov [es:44eh], ax
    call v2_crtc_bios_page
    mov byte [v2_video_touch_bda], 1
    jmp v2_video_finish
.read_cell:
    call v2_video_cell
    jc v2_step_return
    mov ax, di
    mov cx, 2
    xor bx, bx
    call v2_vm_video_access
    jc v2_step_return
    mov ax, 0b800h
    mov es, ax
    mov ax, [es:di]
    mov [v2_regs], ax
    jmp v2_video_finish

; Signature and BDA are prepared before any device write. Helpers return
; errors normally: never jump across an outstanding native CALL frame.
v2_video_signature:
    mov ax, 0fe20h
    mov dx, 0fh
    call v2_resolve_ram
    jc v2_video_native_failure
    mov di, v2_video_rom
    mov cx, 9
.byte:
    mov al, [es:si]
    cmp al, [di]
    jne v2_video_bad_helper
    inc si
    inc di
    loop .byte
    clc
    ret
v2_video_bda:
    xor bx, bx
    jmp v2_video_bda_intent
v2_video_bda_write:
    mov bx, 2
v2_video_bda_intent:
    xor ax, ax
    xor dx, dx
    call v2_translate_linear
    jc .done
    cmp dx, 0ah
    jb .RAM
    cmp dx, 10h
    jae .RAM
    jmp v2_video_bad_helper
.RAM:
    mov [v2_video_bda_physical], ax
    mov [v2_video_bda_physical+2], dx
    call v2_resolve_ram
    jc v2_video_native_failure
    mov ax, es
    mov [v2_video_bda_frame], ax
    clc
.done:
    ret
v2_video_native_failure:
v2_bios_native_failure:
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    stc
    ret
v2_video_bad_helper:
v2_bios_bad_helper:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret

; Original GLaBIOS F1FA: signed BH index in DS0040,then global shape.
; Both aligned words use checked user translation in V86. Do not retain a
; frame over another resolver or publish either guest result on late failure.
v2_video_raw_cursor:
    mov al, [v2_regs+13]
    cbw
    shl ax, 1
    add ax, 50h                   ; original16-bit DS offset wrap
    xor dx, dx
    add ax, 400h
    adc dx, 0
    xor bx, bx
    call v2_translate_linear
    jc .done
    call v2_resolve_ram
    jc v2_video_native_failure
    V2_NOTE_VGA_READ si, 2       ; translated cursor may alias the aperture
    push word [es:si]
    call v2_video_bda              ; may evict position's frame
    pop dx
    jc .done
    mov cx, [es:460h]
    clc
.done:
    ret

; Requested BH0..3 cell. No allocator; DX remains row:col for position.
v2_video_cell:
    xor bx, bx
    mov bl, [v2_regs+13]
    cmp bl, 3
    ja v2_video_bad_helper
    shl bx, 1
    mov ax, [v2_video_pages+bx]
    mov [v2_video_page], ax
    add bx, 450h
    mov [v2_video_cursor], bx
    mov dx, [es:bx]
    call v2_video_clip_cursor
    call v2_video_position
    clc
    ret
v2_video_position:
    xor bx, bx
    mov bl, dh
    shl bx, 1
    mov di, [v2_video_rows+bx]
    xor ax, ax
    mov al, dl
    shl ax, 1
    add di, ax
    add di, [v2_video_page]
    ret

; Metadata only after actual stores; no allocator after the final BDA load.
v2_video_finish:
    cmp byte [v2_video_touch_bda], 0
    je .video
    mov es, [v2_video_bda_frame]
    mov ax, [v2_video_bda_physical]
    mov dx, [v2_video_bda_physical+2]
    call v2_operand_written
.video:
    call v2_video_publish_vram
    jmp v2_retire

; Publish earlier direct-device stores before any later fallible BDA/scroll
; preparation. Metadata only; no allocator/provider or guest register edits.
v2_video_publish_vram:
    cmp byte [v2_video_touch_vram], 0
    je .done
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push es
    mov ax, 0b800h
    mov es, ax
    mov cx, [v2_video_end]
    and cx, 0f000h
    add cx, 8000h
    mov ax, [v2_video_start]
    and ax, 0f000h
    add ax, 8000h
    mov dx, 0bh
.page:
    call v2_operand_written
    add ax, 1000h
    cmp ax, cx
    jbe .page
    pop es
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
.done:
    ret

; Repeat cells may cross page boundaries, but never the16KiB text aperture.
v2_video_write_cells:
    call v2_video_cell
    jc v2_step_return
    mov cx, [v2_regs+4]
    jcxz .bad
    cmp cx, 8192
    ja .bad
    mov ax, cx
    shl ax, 1
    add ax, di
    cmp ax, 4000h
    ja .bad
    mov [v2_video_start], di
    dec ax
    mov [v2_video_end], ax
    push cx
    shl cx, 1
    mov ax, di
    mov bx, 2
    call v2_vm_video_access
    pop cx
    jc v2_step_return
    mov ax, 0b800h
    mov es, ax
    mov al, [v2_regs]
    cmp byte [v2_regs+1], 9
    jne .characters
    mov ah, [v2_regs+12]
    cld
    rep stosw
    jmp .written
.characters:
    mov [es:di], al
    add di, 2
    loop .characters
.written:
    mov byte [v2_video_touch_vram], 1
    jmp v2_video_finish
.bad:
    jmp v2_mode_frontier

v2_video_scroll:
    mov cx, [v2_regs+4]
    mov dx, [v2_regs+8]
    cmp dh, 24
    jbe .row
    mov dh, 24
.row:
    cmp dl, 79
    jbe .column
    mov dl, 79
.column:
    cmp ch, dh
    ja v2_video_finish           ; empty rectangle
    cmp cl, dl
    ja v2_video_finish
    mov [v2_video_top], cx
    mov [v2_video_bottom], dx
    mov al, [v2_regs]
    mov [v2_video_lines], al
    mov al, [v2_regs+1]
    mov [v2_video_direction], al
    mov al, 20h
    mov ah, [v2_regs+13]
    mov [v2_video_fill], ax
    call v2_video_scroll_run
    jc v2_step_return
    call v2_video_page_written
    jmp v2_video_finish

; Source-first row traversal. All addresses are checked text cells; direct
; native device words cannot trigger a file provider after writes begin.
v2_video_scroll_run:
    mov dx, [v2_video_top]
    call v2_video_position
    push di
    mov dx, [v2_video_bottom]
    call v2_video_position
    mov cx, di
    pop ax
    sub cx, ax
    add cx, 2
    mov bx, 2
    call v2_vm_video_access
    jc .done
    cld
    mov ax, 0b800h
    mov es, ax
    mov al, [v2_video_top+1]
    cmp byte [v2_video_direction], 6
    je .first
    mov al, [v2_video_bottom+1]
.first:
    mov [v2_video_row], al
.row:
    mov dh, [v2_video_row]
    mov dl, [v2_video_top]
    call v2_video_position
    push di                       ; one destination address, not a RAM journal
    xor ax, ax
    mov al, [v2_video_lines]
    or ax, ax
    jz .blank
    mov bx, ax
    xor ax, ax
    mov al, [v2_video_row]
    cmp byte [v2_video_direction], 6
    jne .subtract
    add ax, bx
    jmp .bounds
.subtract:
    sub ax, bx
.bounds:
    xor bx, bx
    mov bl, [v2_video_top+1]
    cmp ax, bx
    jb .blank
    mov bl, [v2_video_bottom+1]
    cmp ax, bx
    ja .blank
    mov dh, al
    mov dl, [v2_video_top]
    call v2_video_position
    mov si, di
    pop di
    call .width
    push ds
    push es
    pop ds
    rep movsw
    pop ds
    jmp .next
.blank:
    pop di
    mov ax, [v2_video_fill]
    call .width
    rep stosw
.next:
    mov al, [v2_video_row]
    cmp byte [v2_video_direction], 6
    jne .previous
    cmp al, [v2_video_bottom+1]
    je .success
    inc byte [v2_video_row]
    jmp .row
.previous:
    cmp al, [v2_video_top+1]
    je .success
    dec byte [v2_video_row]
    jmp .row
.success:
    clc
.done:
    ret
.width:
    xor cx, cx
    mov cl, [v2_video_bottom]
    sub cl, [v2_video_top]
    inc cx
    ret

v2_video_page_written:
    mov ax, [v2_video_page]
    mov [v2_video_start], ax
    add ax, 3999
    mov [v2_video_end], ax
    mov byte [v2_video_touch_vram], 1
    ret

; Keep raw SET/GET values. Clip only at screen access, before indexing
; the row table. The teletype writes to the active page regardless of BH.
v2_video_clip_cursor:
    cmp dh, 24
    jbe .column
    mov dh, 24
.column:
    cmp dl, 79
    jbe .done
    mov dl, 79
.done:
    ret

v2_video_tty:
    mov bx, [v2_video_cursor]
    mov dx, [es:bx]
    call v2_video_clip_cursor
    mov al, [v2_regs]
    cmp al, 7
    je v2_video_finish
    cmp al, 8
    je .backspace
    cmp al, 13
    je .carriage
    cmp al, 10
    je .linefeed
    call v2_video_position
    mov ax, di
    mov cx, 1
    mov bx, 2
    call v2_vm_video_access
    jc v2_step_return
    mov ax, 0b800h
    mov es, ax
    mov al, [v2_regs]
    mov [es:di], al                ; retain the original cell attribute
    call v2_video_page_written
    call v2_video_publish_vram
    inc dl
    cmp dl, 80
    jb .cursor
    xor dl, dl
    jmp .linefeed
.backspace:
    or dl, dl
    jz v2_video_finish
    dec dl
    jmp .cursor
.carriage:
    xor dl, dl
    jmp .cursor
.linefeed:
    inc dh
    cmp dh, 25
    jb .cursor
    mov dh, 24
    mov [v2_video_position_value], dx
    mov ax, 0b800h
    mov es, ax
    mov bx, [v2_video_page]
    mov ah, [es:bx+3999]
    mov al, 20h
    mov [v2_video_fill], ax
    mov word [v2_video_top], 0
    mov word [v2_video_bottom], 184fh
    mov byte [v2_video_lines], 1
    mov byte [v2_video_direction], 6
    call v2_video_scroll_run
    jc v2_step_return
    call v2_video_page_written
    mov dx, [v2_video_position_value]
.cursor:
    push dx
    call v2_video_bda_write
    pop dx
    jc v2_step_return
    mov es, [v2_video_bda_frame]
    mov bx, [v2_video_cursor]
    mov [es:bx], dx
    call v2_crtc_bios_cursor
    mov byte [v2_video_touch_bda], 1
    jmp v2_video_finish

v2_video_mode3:
    cmp byte [v2_regs], 3
    jne v2_mode_frontier
    xor ax, ax
    mov cx, 4000h
    mov bx, 2
    call v2_vm_video_access
    jc v2_step_return
    call v2_video_bda_write
    jc v2_step_return
    call v2_video_mode_table
    jc v2_step_return
    mov al, [es:410h]
    and al, 30h
    cmp al, 30h
    je v2_mode_frontier            ; no substitute for an MDA profile
    cld
    xor ax, ax
    mov di, 449h
    mov cx, 30
    rep stosb
    mov si, v2_video_mode_pre
    mov cx, 7
    call v2_video_mode_bytes
    mov ax, 0b800h
    mov es, ax
    xor di, di
    mov ax, 0720h
    mov cx, 8192
    rep stosw                     ; actual complete16KiB text device clear
    mov es, [v2_video_bda_frame]
    mov si, v2_video_mode_post
    mov cx, 5
    call v2_video_mode_bytes
    mov byte [v2_video_touch_bda], 1
    mov byte [v2_video_touch_vram], 1
    mov word [v2_video_start], 0
    mov word [v2_video_end], 3fffh
    call v2_crtc_reset
    mov byte [v2_crtc_index], 15
    mov word [v2_regs], 0607h       ; selected original ROM final AX/shape
    jmp v2_video_finish
v2_video_mode_bytes:
    lodsw
    mov di, ax
    lodsb
    mov [es:di], al
    loop v2_video_mode_bytes
    ret

; Original real16 INT1D pointer plus10h (offset wraps) must select the
; configured sixteen-byte record. No arbitrary table or stale template.
v2_video_mode_table:
    mov ax, [es:74h]
    mov dx, [es:76h]
    mov cx, ax
    or cx, dx
    jz .default
    add ax, 10h
    mov cx, ax
    mov ax, dx
    xor dx, dx
    shl ax, 1
    rcl dx, 1
    shl ax, 1
    rcl dx, 1
    shl ax, 1
    rcl dx, 1
    shl ax, 1
    rcl dx, 1
    add ax, cx
    adc dx, 0
    cmp dx, 0fh
    jne v2_video_bad_helper
    cmp ax, 0f0b4h
    jne v2_video_bad_helper
    xor bx, bx
    call v2_translate_linear
    jc .failed
    call v2_resolve_ram
    jc v2_video_native_failure
    mov di, v2_rom_mode_table
    mov cx, 16
    V2_NOTE_VGA_READ si, 16      ; checked table translation may alias VGA
.byte:
    mov al, [es:si]
    cmp al, [di]
    jne v2_video_bad_helper
    inc si
    inc di
    loop .byte
    jmp v2_video_bda               ; final reacquire after last allocator
.default:
    clc
.failed:
    ret

%endif ; one shared careful video implementation
%ifndef V2_CHECKED_COPY
section .data
v2_video_mode_pre:
    dw 449h
    db 3
    dw 44ah
    db 80
    dw 4eah
    db 0
    dw 4ebh
    db 0b8h
    dw 44dh
    db 10h
    dw 463h
    db 0d4h
    dw 464h
    db 3
v2_video_mode_post:
    dw 462h
    db 0
    dw 465h
    db 29h
    dw 466h
    db 30h
    dw 460h
    db 7
    dw 461h
    db 6
v2_video_pages dw 0,1000h,2000h,3000h
v2_video_rows:
%assign V2_ROW 0
%rep 25
    dw V2_ROW*160
%assign V2_ROW V2_ROW+1
%endrep
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_video_bda_frame resw 1
v2_video_page resw 1
v2_video_cursor resw 1
v2_video_position_value resw 1
v2_video_top resw 1
v2_video_bottom resw 1
v2_video_row resb 1
v2_video_lines resb 1
v2_video_direction resb 1
v2_video_fill resw 1
v2_video_start resw 1
v2_video_end resw 1
v2_video_touch_bda resb 1
v2_video_touch_vram resb 1
%endif ; shared native data
