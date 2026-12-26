; Native VGA menu preservation. The read observer records actual plane bytes
; before the guest's real read. A later guest write must not change this shadow:
; VGA writes do not reload its latches. Never infer old latches from new pixels.
; ES:SI first byte,CX checked length in one native aperture. All native GPRs,
; segments and FLAGS survive. This is a cold native-device path,not guest RAM.
section .devices
v2_graphics_note_read:
    pushf
    cli
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push bp
    push ds
    push es
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    jne .done
%endif
    cmp byte [v2_vga_graphics], 0
    je .done
    mov ax, es
    sub ax, 0a000h
    cmp ax, 1000h
    jb .aperture
    cmp ax, 2000h
    jae .done
    jmp .unavailable             ; non-A000 device read:proof explicitly closed
.aperture:
    or cx, cx
    jz .unavailable
%rep 4
    shl ax, 1
%endrep
    add si, ax
    jc .unavailable
    dec cx
    add si, cx
    jc .unavailable
    mov ax, 0a000h
    mov es, ax
    mov dx, 3ceh
    in al, dx
    mov [v2_graphics_gc_index], al
    mov al, 5
    out dx, al
    inc dx
    in al, dx
    mov [v2_graphics_gc_mode], al
    test al, 10h                 ; odd/even addressing needs its own proof
    jnz .gc_unavailable
    dec dx
    mov al, 6
    out dx, al
    inc dx
    in al, dx
    and al, 0ch
    cmp al, 4                    ; selected A000 64KiB aperture
    jne .gc_unavailable
    mov dx, 3c4h
    in al, dx
    mov bl, al
    mov al, 4
    out dx, al
    inc dx
    in al, dx
    mov bh, al
    dec dx
    mov al, bl
    out dx, al                   ; sequencer index restored even on decline
    and bh, 0ch
    cmp bh, 4                    ; unchained planar,odd/even disabled
    jne .gc_unavailable
    mov dx, 3ceh
    mov al, 4
    out dx, al
    inc dx
    in al, dx
    mov [v2_graphics_read_map], al
    dec dx
    mov ah, [v2_graphics_gc_mode]
    and ah, 0f7h                 ; read mode0 exposes each plane's actual byte
    mov al, 5
    out dx, ax
    xor bx, bx
.planes:
    mov al, 4
    mov ah, bl
    out dx, ax
    mov al, [es:si]
    mov [v2_graphics_latches+bx], al
    inc bx
    cmp bx, 4
    jb .planes
    mov ah, [v2_graphics_read_map]
    mov al, 4
    out dx, ax
    mov ah, [v2_graphics_gc_mode]
    mov al, 5
    out dx, ax
    mov al, [v2_graphics_gc_index]
    out dx, al
    mov byte [v2_graphics_latches_valid], 1
    jmp .done
.gc_unavailable:
    mov dx, 3ceh
    mov al, [v2_graphics_gc_index]
    out dx, al
.unavailable:
    mov byte [v2_graphics_latches_valid], 0 ; no fabricated preservation claim
.done:
    pop es
    pop ds
    pop bp
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    popf
    retf

; Entry/exit are called only while guest execution is paused. Keep the full
;256KiB VGA image in an exclusively-created native scratch file,not the guest
;disk or RAM backing. On graphics entry the 4KiB UI allocation holds
;2KiB of transfer scratch and 2KiB of saved BIOS state. Text entry can
;use the whole allocation because there is no graphics state to retain.
; Snapshot pixels BEFORE the BIOS save,restore them AFTER the BIOS restore:
; some real VGA BIOSes borrow the tail of VRAM while saving/restoring state.
v2_graphics_menu_begin:
    push bp
    mov byte [v2_graphics_menu_active], 0
    mov byte [v2_graphics_restore_failed], 0
    mov ax, [v2_graphics_close_error]
    or ax, ax
    jnz .failed                  ; preserve ownership after an ambiguous close
    cmp byte [v2_graphics_owned_name], 0
    je .available
    call v2_graphics_remove_owned
    jc .failed
.available:
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    jne .create
%endif
    cmp byte [v2_vga_graphics], 0
    je .ok
    call v2_graphics_register_save
    test byte [v2_graphics_gc+6], 1
    jz .ok                       ; actual text card,even if sticky guest hint=1
    ; The 256-colour shift changes scanout, not unchained CPU plane access.
    test byte [v2_graphics_gc+5], 30h ; reject interleaved shift and odd/even
    jnz .unsupported
    mov al, [v2_graphics_gc+6]
    and al, 0ch
    cmp al, 4
    jne .unsupported
    mov al, [v2_graphics_seq+4]
    and al, 0ch
    cmp al, 4
    jne .unsupported
    cmp byte [v2_graphics_latches_valid], 1
    jne .unsupported
    ; The outer BDA still belongs to outer DOS;the guest's BDA is virtual.
    ; Decide from real VGA registers,not the outer BIOS's stale mode byte.
    mov cx, 7
    mov ax, 1c00h
    int 10h
    push ss
    pop ds
    cld
    cmp al, 1ch
    jne .unsupported
    or bx, bx
    jz .unsupported
    cmp bx, 32
    ja .unsupported
.create:
    mov dx, v2_graphics_name
    xor cx, cx
    mov ax, 5b00h
    int 21h
    jnc .created
    cmp ax, 80
    jne .failed
    V2_NEXT_SCRATCH_NAME v2_graphics_name,.failed
    jmp .create
.created:
    mov [v2_graphics_handle], ax
    mov byte [v2_graphics_open], 1
    mov byte [v2_graphics_owned_name], 1
    mov byte [v2_graphics_direction], 0
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .save_vga
    call v2_graphics_transfer
    jc .preserve_failure
    call v2_cga_save_outer_bda
    jmp .show_text
.save_vga:
%endif
    call v2_graphics_linear
    call v2_graphics_transfer
    pushf
    push ax
    call v2_graphics_register_restore
    call vga_mode12_restore_latches
    pop ax
    popf
    jc .preserve_failure
    push ds
    pop es
    mov bx, v2_disk_buffer+2048
    mov cx, 7
    mov ax, 1c01h
    int 10h
    push ss
    pop ds
    cld
    cmp al, 1ch
    jne .save_failed
.show_text:
    mov byte [v2_graphics_menu_active], 1
    mov ax, 3
    int 10h
    push ss
    pop ds
    cld
.ok:
    pop bp
    clc
    ret
.save_failed:
    call v2_graphics_restore_pixels
    jnc .save_refused
    mov byte [v2_graphics_restore_failed], 1
    jmp .preserve_failure
.save_refused:
    mov ax, 0fe12h
.preserve_failure:
    mov [v2_graphics_error], ax
    call v2_graphics_close
    mov ax, [v2_graphics_error]
.failed:
    pop bp
    stc
    ret
.unsupported:
    mov ax, 0fe12h               ; before any text mode or guest-state mutation
    jmp .failed

v2_graphics_menu_end:
    push bp
    cmp byte [v2_graphics_menu_active], 0
    je .ok
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .restore_vga
    call v2_graphics_restore_pixels
    jc .failed
    call v2_cga_restore_outer_bda
    jmp .close
.restore_vga:
%endif
    push ds
    pop es
    mov bx, v2_disk_buffer+2048
    mov cx, 7
    mov ax, 1c02h
    int 10h
    push ss
    pop ds
    cld
    cmp al, 1ch
    jne .bios_failed
    call v2_graphics_restore_pixels
    jc .failed
.close:
    call v2_graphics_close
    jc .close_failed
    call v2_graphics_remove_owned
    jc .failed
    mov byte [v2_graphics_menu_active], 0
.ok:
    pop bp
    clc
    ret
.bios_failed:
    mov ax, 0fe12h
.failed:
    mov [v2_graphics_error], ax
    call v2_graphics_close        ; preserve the actual image on every failure
    mov ax, [v2_graphics_error]
.close_failed:
    pop bp
    stc
    ret

; Used after the BIOS restore and after a rejected BIOS save. The snapshot
; already contains all four original planes before either BIOS call.
v2_graphics_restore_pixels:
    mov bx, [v2_graphics_handle]
    xor cx, cx
    xor dx, dx
    mov ax, 4200h
    int 21h
    jc .done
    or ax, dx
    jnz .short
    mov byte [v2_graphics_direction], 1
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .vga
    mov dx, 3d8h
    xor al, al
    out dx, al
    call v2_graphics_transfer
    pushf
    push ax
    call v2_cga_program
    pop ax
    popf
    ret
.vga:
%endif
    call v2_graphics_linear
    call v2_graphics_transfer
    pushf
    push ax
    call v2_graphics_register_restore
    call vga_mode12_restore_latches
    pop ax
    popf
.done:
    ret
.short:
    mov ax, 0ff01h
    stc
    ret

%ifdef V2_RUNTIME_CGA
; The outer BIOS owns its BDA, separate from the guest's virtual BDA.
; The shared transfer uses the first 2 KiB, leaving this state intact.
v2_cga_save_outer_bda:
    push ds
    pop es
    xor ax, ax
    mov ds, ax
    mov si, 449h
    mov di, v2_disk_buffer+2048
    mov cx, 15
    rep movsw
    push ss
    pop ds
    ret

v2_cga_restore_outer_bda:
    xor ax, ax
    mov es, ax
    mov si, v2_disk_buffer+2048
    mov di, 449h
    mov cx, 15
    rep movsw
    ret
%endif

v2_graphics_remove_owned:
    call v2_graphics_delete_snapshot
    jnc .removed
    cmp ax, 2
    jne .failed
.removed:
    mov byte [v2_graphics_owned_name], 0
    clc
    ret
.failed:
    stc
    ret

v2_graphics_delete_snapshot:
    mov dx, v2_graphics_name
    mov ah, 41h
    int 21h
    cld
    ret

v2_graphics_close:
    cmp byte [v2_graphics_open], 0
    je .ok
    mov bx, [v2_graphics_handle]
    mov ah, 3eh
    int 21h
    jnc .closed
    mov [v2_graphics_close_error], ax
    ret
.closed:
    mov byte [v2_graphics_open], 0
.ok:
    clc
.done:
    ret

; Main finalizer may close a still-owned handle once. A previous close error
; remains an explicit cleanup failure;never retry an ambiguous close or claim
; that file ownership disappeared. Preserve the recovery image on disk.
v2_graphics_cleanup_entry:
    call v2_graphics_menu_cleanup
    retf
v2_graphics_menu_cleanup:
    mov ax, [v2_graphics_close_error]
    or ax, ax
    jnz .known_failure
    jmp v2_graphics_close
.known_failure:
    stc
    ret

; Save actual sequencer/GC values and both selected indexes. BIOS1Ch owns
; the remaining VGA palette/attribute/CRTC/BDA state. No card model number.
v2_graphics_register_save:
    mov dx, 3c4h
    in al, dx
    mov [v2_graphics_seq_selected], al
    xor bx, bx
.seq:
    mov al, bl
    out dx, al
    inc dx
    in al, dx
    mov [v2_graphics_seq+bx], al
    dec dx
    inc bx
    cmp bx, 5
    jb .seq
    mov al, [v2_graphics_seq_selected]
    out dx, al
    mov dx, 3ceh
    in al, dx
    mov [v2_graphics_gc_selected], al
    xor bx, bx
.gc:
    mov al, bl
    out dx, al
    inc dx
    in al, dx
    mov [v2_graphics_gc+bx], al
    dec dx
    inc bx
    cmp bx, 9
    jb .gc
    mov al, [v2_graphics_gc_selected]
    out dx, al
    ret
v2_graphics_register_restore:
    mov dx, 3c4h
    xor bx, bx
.seq:
    mov al, bl
    mov ah, [v2_graphics_seq+bx]
    out dx, ax
    inc bx
    cmp bx, 5
    jb .seq
    mov al, [v2_graphics_seq_selected]
    out dx, al
    mov dx, 3ceh
    xor bx, bx
.gc:
    mov al, bl
    mov ah, [v2_graphics_gc+bx]
    out dx, ax
    inc bx
    cmp bx, 9
    jb .gc
    mov al, [v2_graphics_gc_selected]
    out dx, al
    ret
v2_graphics_linear:
    mov dx, 3c4h
    mov ax, 0604h
    out dx, ax
    mov dx, 3ceh
    mov ax, 0000h
    out dx, ax
    inc ax
    out dx, ax
    mov ax, 0003h
    out dx, ax
    mov ax, 0005h
    out dx, ax
    mov ax, 0506h
    out dx, ax
    mov ax, 0ff08h
    out dx, ax
    ret

v2_graphics_transfer:
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .vga
    mov byte [v2_graphics_chunks], 16 ; preserve the whole CGA aperture, including independent upper RAM
    mov word [v2_graphics_offset], 0
    jmp .chunk
.vga:
%endif
    mov byte [v2_graphics_plane], 0
.plane:
    mov byte [v2_graphics_chunks], 32
    mov word [v2_graphics_offset], 0
    cmp byte [v2_graphics_direction], 0
    jne .write_plane
    mov dx, 3ceh
    mov al, 4
    mov ah, [v2_graphics_plane]
    out dx, ax
    jmp .chunk
.write_plane:
    mov cl, [v2_graphics_plane]
    mov ah, 1
    shl ah, cl                  ; cold menu only,never a CPU execution hot path
    mov al, 2
    mov dx, 3c4h
    out dx, ax
.chunk:
    cmp byte [v2_graphics_direction], 0
    jne .read_file
    mov si, [v2_graphics_offset]
    push ds
    pop es
    mov ax, 0a000h
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .copy_from_card
    mov ax, 0b800h
.copy_from_card:
%endif
    mov ds, ax
    mov di, v2_disk_buffer
    mov cx, 1024
    cld
    rep movsw
    push ss
    pop ds
    mov ah, 40h
    jmp .file
.read_file:
    mov ah, 3fh
.file:
    mov bx, [v2_graphics_handle]
    mov cx, 2048
    mov dx, v2_disk_buffer
    int 21h
    push ss
    pop ds
    cld
    jc .failed
    cmp ax, 2048
    jne .short
    cmp byte [v2_graphics_direction], 0
    je .next
    mov di, [v2_graphics_offset]
    mov ax, 0a000h
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .copy_to_card
    mov ax, 0b800h
.copy_to_card:
%endif
    mov es, ax
    mov si, v2_disk_buffer
    mov cx, 1024
    rep movsw
.next:
    add word [v2_graphics_offset], 2048
    dec byte [v2_graphics_chunks]
    jnz .chunk
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    jne .complete
%endif
    inc byte [v2_graphics_plane]
    cmp byte [v2_graphics_plane], 4
    jb .plane
.complete:
    clc
.failed:
    ret
.short:
    mov ax, 0ff01h
    stc
    ret

%define vga_latch_values v2_graphics_latches
%define .text .devices
%include "src/host/vga_mode12_latches.inc"
%undef .text
%undef vga_latch_values
section .data
v2_graphics_name db 'XT386.UI$',0
v2_graphics_read_pointer dw v2_graphics_note_read,0
v2_graphics_cleanup_pointer dw v2_graphics_cleanup_entry,0
section .bss
v2_graphics_latches resb 4
v2_graphics_latches_valid resb 1
v2_graphics_gc_index resb 1
v2_graphics_gc_mode resb 1
v2_graphics_read_map resb 1
v2_graphics_menu_active resb 1
v2_graphics_open resb 1
v2_graphics_owned_name resb 1
v2_graphics_restore_failed resb 1
v2_graphics_handle resw 1
v2_graphics_error resw 1
v2_graphics_close_error resw 1
v2_graphics_direction resb 1
v2_graphics_plane resb 1
v2_graphics_chunks resb 1
v2_graphics_offset resw 1
v2_graphics_seq_selected resb 1
v2_graphics_gc_selected resb 1
v2_graphics_seq resb 5
v2_graphics_gc resb 9
section .devices
