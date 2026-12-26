; W1 text overlay and host XT keyboard backend. Native DOS/BIOS only;
; not guest keyboard firmware, a Windows injector, or an AT8042 backend.
section .devices
v2_ui_install:
    pushf
    push es
    cli
    xor ax, ax
    mov es, ax
    mov ax, [es:24h]
    mov [cs:v2_ui_old_irq], ax
    mov ax, [es:26h]
    mov [cs:v2_ui_old_irq+2], ax
    mov [cs:v2_ui_data_segment], ds
    mov word [es:24h], v2_ui_irq
    mov ax, cs
    mov [es:26h], ax
    mov byte [v2_ui_installed], 1
    pop es
    popf
    retf
v2_ui_finish:
    pushf
    cli
    push es
    cmp byte [v2_ui_installed], 0
    je .done
    xor ax, ax
    mov es, ax
    cmp word [es:24h], v2_ui_irq
    jne .foreign
    mov ax, cs
    cmp [es:26h], ax
    jne .foreign
    mov ax, [cs:v2_ui_old_irq]
    mov [es:24h], ax
    mov ax, [cs:v2_ui_old_irq+2]
    mov [es:26h], ax
    mov byte [v2_ui_installed], 0
.done:
    pop es
    popf
    xor ax, ax
    retf
.foreign:
    pop es
    popf
    mov ax, 0fe02h             ; do not overwrite another vector owner
    stc
    retf

; An XT port60 read does not acknowledge the keyboard. All ordinary scan
; packets chain unchanged to the old BIOS. Only our two hotkeys and their
; breaks are consumed here. Deliver the Delete chord to the guest while
; keeping it out of the host BIOS. The outer BIOS owns its modifier state.
v2_ui_irq:
    pushf
    push ax
    push ds
    push es
    mov ds, [cs:v2_ui_data_segment]
    in al, 60h
    cmp al, 81h
    je .escape_break
    cmp al, 0d3h
    je .delete_break
    cmp al, 1
    je .hotkey
    cmp al, 53h
    jne .chain
.hotkey:
    xor ax, ax
    mov es, ax
    mov al, [es:417h]
    and al, 0ch
    cmp al, 0ch
    jne .chain
    in al, 60h
    cmp al, 1
    jne .delete
    cmp byte [v2_ui_escape_held], 0
    jne .consume              ; one request per physical make/break pair
    mov byte [v2_ui_escape_held], 1
    cmp byte [v2_ui_requested], 0
    jne .consume
    mov byte [v2_ui_requested], 1
    jmp .consume
.delete:
    mov byte [v2_ui_delete_held], 1
    jmp short .guest_delete
.escape_break:
    cmp byte [v2_ui_escape_held], 0
    je .chain
    mov byte [v2_ui_escape_held], 0
    jmp .consume
.delete_break:
    cmp byte [v2_ui_delete_held], 0
    je .chain
    mov byte [v2_ui_delete_held], 0
.guest_delete:
    cmp byte [v2_ui_menu_keyboard], 0
    jne .consume
    push bx
    xor bh, bh
    mov bl, [v2_keyboard_host_tail]
    mov ah, bl
    add ah, 4
    cmp ah, [v2_keyboard_host_head]
    je .delete_full
    mov [v2_keyboard_host_queue+bx], al
    mov word [v2_keyboard_host_queue+bx+2], 0
    mov [v2_keyboard_host_tail], ah
    jmp short .delete_saved
.delete_full:
    add word [v2_keyboard_rejected_count], 1
    adc word [v2_keyboard_rejected_count+2], 0
.delete_saved:
    pop bx
.consume:
    in al, 61h
    mov ah, al
    or al, 80h
    out 61h, al
    mov al, ah
    out 61h, al
    mov al, 20h
    out 20h, al
    pop es
    pop ds
    pop ax
    popf
    iret
.chain:
    ; The XT latch remains readable until the original IRQ1 handler pulses
    ; port 61h. Keep its BIOS word with this physical event when it advances
    ; the standard XT keyboard ring. The host still owns BDA modifier flags.
    in al, 60h
    cmp byte [v2_ui_menu_keyboard], 0
    je .record_scan
    test al, 80h
    jz .chain_only              ; menu keys belong to outer BIOS input
.record_scan:
    push bx
    push bp
    mov bp, sp
    xor bx, bx
    mov es, bx
    mov bx, [es:41ch]
    cmp bx, 1eh
    jb .unrecorded
    cmp bx, 3ch
    ja .unrecorded
    test bl, 1
    jnz .unrecorded
    push bx                     ; old outer BIOS tail
    xor bh, bh
    mov bl, [v2_keyboard_host_tail]
    mov ah, bl
    add ah, 4
    cmp ah, [v2_keyboard_host_head]
    je .queue_full
    mov [v2_keyboard_host_queue+bx], al
    mov word [v2_keyboard_host_queue+bx+2], 0
    mov [v2_keyboard_host_tail], ah
    push bx                     ; slot offset, also valid if the BIOS nests
    mov bx, [ss:bp+2]
    mov es, [ss:bp+4]
    mov ds, [ss:bp+6]
    mov ax, [ss:bp+8]
    push word [ss:bp+10]
    popf
    mov bp, [ss:bp]
    pushf
    call far [cs:v2_ui_old_irq]

    push ax
    push bx
    push ds
    push es
    push bp
    mov bp, sp
    mov ds, [cs:v2_ui_data_segment]
    cmp byte [v2_ui_menu_keyboard], 0
    jne .scan_saved
    xor ax, ax
    mov es, ax
    ; Ctrl+Break can reset both host offsets before appending a null
    ; marker. Consume only that marker, never rewind to a stale tail.
    mov bx, [ss:bp+10]
    cmp byte [v2_keyboard_host_queue+bx], 46h
    jne .normal_tail
    test byte [es:417h], 4
    jz .normal_tail
    mov bx, [es:41ah]
    cmp bx, 1eh
    jne .normal_tail
    cmp word [es:41ch], 20h
    jne .normal_tail
    cmp word [es:41eh], 0
    jne .normal_tail
    mov [es:41ch], bx
    jmp .scan_saved
.normal_tail:
    mov bx, [ss:bp+12]          ; old tail, at which BIOS writes a new word
    lea ax, [bx+2]
    cmp ax, 3eh
    jb .compare_tail
    mov ax, 1eh
.compare_tail:
    cmp [es:41ch], ax
    jne .scan_saved             ; empty, full, or nonstandard BIOS change
    mov ax, [es:bx+400h]
    mov [es:41ch], bx           ; only take the new BIOS word, not older keys
    mov bx, [ss:bp+10]
    mov [v2_keyboard_host_queue+bx+2], ax
.scan_saved:
    pop bp
    pop es
    pop ds
    pop bx
    pop ax
    add sp, 16                  ; remove saved IRQ wrapper frame
    iret
.queue_full:
    add word [v2_keyboard_rejected_count], 1
    adc word [v2_keyboard_rejected_count+2], 0
    pop bx
.unrecorded:
    pop bp
    pop bx
.chain_only:
    pop es
    pop ds
    pop ax
    popf
    jmp far [cs:v2_ui_old_irq]
v2_ui_old_irq dw 0,0
v2_ui_data_segment dw 0

; Called at the256-retirement host-input boundary, never in an ISR/provider.
; AL0 resume,2 reset,3 clean shutdown; CF1 actual native failure.
v2_ui_service:
    xor ax, ax
    cmp byte [v2_disk_active], 0
    jne .defer                    ; leave request pending while disk owns the buffer
    xchg al, [v2_ui_requested]
    cmp al, 1
    je .menu
.defer:
    clc
    retf
.menu:
    mov byte [v2_ui_menu_keyboard], 1
    call v2_ui_menu
    mov byte [v2_ui_menu_keyboard], 0
    retf

v2_ui_menu:
    mov word [v2_ui_error], 0
    mov byte [v2_ui_result], 0
    call v2_graphics_menu_begin
    jnc .graphics_ready
    mov [v2_ui_last_error], ax
    cmp byte [v2_graphics_restore_failed], 0
    jne .display_failure
    inc word [v2_ui_refused]
    mov ax, 0e07h                ; BIOS teletype BEL, no screen character
    xor bx, bx
    int 10h
    xor ax, ax                   ; resume at the original guest boundary
    ret
.display_failure:
    stc
    ret
.graphics_ready:
    cmp byte [v2_graphics_menu_active], 0
    jne .home                    ; graphics snapshot already switched to text
    mov ah, 3
    xor bx, bx
    int 10h
    mov [v2_ui_cursor], dx
    mov [v2_ui_cursor_shape], cx
    mov ax, 0100h
    mov cx, 2000h
    int 10h
    mov ax, 0b800h
    mov ds, ax
    xor si, si
    push ss
    pop es
    mov di, v2_disk_buffer
    mov cx, 2000
    cld
    rep movsw
    push ss
    pop ds
.home:
    call v2_ui_clear
    mov si, v2_ui_title
    call v2_ui_puts
    mov si, v2_ui_home
    call v2_ui_puts
    xor ah, ah
    int 16h
    cmp al, '1'
    je .insert
    cmp al, '2'
    je .eject
    cmp al, '3'
    je .reset
    cmp al, '4'
    je .shutdown
%ifdef V2_EXTERNAL_ROM
    cmp al, '5'
    je .settings
%endif
    cmp al, 27
    jne .home
    jmp .restore
%ifdef V2_EXTERNAL_ROM
.settings:
    call v2_settings_show
    jmp .home
%endif
.insert:
    mov byte [v2_media_failure_stage], 0
    call v2_ui_choose
    jnc .home
    cmp byte [v2_media_failure_stage], 3
    jae .failed               ; ambiguous/failed close ownership is fatal
    mov [v2_ui_last_error], ax
    call v2_ui_clear
    mov si, v2_ui_rejected
    call v2_ui_puts
    mov dx, [v2_ui_last_error]
    mov cx, 4
.error_digit:
%rep 4
    rol dx, 1
%endrep
    mov bx, dx
    and bx, 15
    mov al, [v2_ui_hex+bx]
    call v2_ui_char
    loop .error_digit
    mov si, v2_ui_retry
    call v2_ui_puts
    xor ah, ah
    int 16h
    jmp .home
.eject:
    call v2_media_eject
    jc .failed
    jmp .home
.reset:
    call v2_ui_clear
    mov si, v2_ui_reset_confirm
    call v2_ui_puts
    xor ah, ah
    int 16h
    or al, 20h
    cmp al, 'y'
    jne .restore
    mov byte [v2_ui_result], 2
    jmp .restore
.shutdown:
    mov byte [v2_ui_result], 3
    jmp .restore
.failed:
    mov [v2_ui_error], ax
.restore:
    cmp byte [v2_graphics_menu_active], 0
    je .restore_text
    call v2_graphics_menu_end
    jnc .graphics_restored
    mov [v2_ui_last_error], ax
    stc
    ret
.graphics_restored:
    cmp byte [v2_ui_result], 3
    jne .result
    mov ax, 3                    ; clean shutdown returns visible outer DOS
    int 10h
    push ss
    pop ds
    cld
    jmp .result
.restore_text:
    mov si, v2_disk_buffer
    mov ax, 0b800h
    mov es, ax
    xor di, di
    mov cx, 2000
    cld
    rep movsw
    mov ax, 0100h
    mov cx, [v2_ui_cursor_shape]
    int 10h
    mov ah, 2
    xor bx, bx
    mov dx, [v2_ui_cursor]
    int 10h
.result:
    ; The guest and its devices did not run in the menu. The next outer PIT
    ; sample establishes a new host origin without advancing guest clocks.
    mov byte [v2_pit_source_valid], 0
    mov ax, [v2_ui_error]
    or ax, ax
    jnz .error
    mov al, [v2_ui_result]
    clc
    ret
.error:
    stc
    ret

; Native outer-DOS bounded find,9 files per page; preserves caller's DTA.
; No image copy, names are8.3; the configured folder is validated separately.
v2_ui_choose:
    mov ah, 2fh
    int 21h
    mov [v2_ui_old_dta], bx
    mov [v2_ui_old_dta+2], es
    mov dx, v2_ui_dta
    mov ah, 1ah
    int 21h
    mov si, v2_floppy_folder
    mov di, v2_ui_path
    push ds
    pop es
    mov cx, 113                ; reserve separator,8.3 name and NUL
.folder:
    lodsb
    or al, al
    jz .folder_end
    jcxz .path_error
    stosb                     ; ES set below before entry
    loop .folder
.path_error:
    mov ax, 0ff03h
    jmp .failure
.folder_end:
    cmp di, v2_ui_path
    je .path_error
    cmp byte [di-1], '\'
    je .separator
    cmp byte [di-1], '/'
    je .separator
    mov byte [di], '\'
    inc di
.separator:
    mov [v2_ui_name_at], di
    mov si, v2_ui_mask
.mask:
    lodsb
    mov [di], al
    inc di
    or al, al
    jnz .mask
    mov byte [v2_ui_floor], 0
.page:
    mov word [v2_ui_file_count], 0
    mov byte [v2_ui_more], 0
    mov dx, v2_ui_path
    xor cx, cx
    mov ah, 4eh
    int 21h
    cld
    jc .find_end
.found:
    ; Retain only the lowest nine names strictly after the previous page.
    ; DOS supplies uppercase 8.3 names. Ignore bytes after the terminator.
    mov si, v2_ui_dta+30
    mov di, v2_ui_floor
    call .compare_name
    jbe .next_file
    mov di, v2_ui_names
    mov cx, [v2_ui_file_count]
.position:
    jcxz .insert_name
    mov si, v2_ui_dta+30
    push di
    call .compare_name
    pop di
    jb .insert_name
    add di, 13
    loop .position
.insert_name:
    cmp word [v2_ui_file_count], 9
    jb .grow
    mov byte [v2_ui_more], 1
    jcxz .next_file
    dec cx                     ; the old ninth name falls off this page
    jmp short .shift
.grow:
    inc word [v2_ui_file_count]
.shift:
    ; Swap the candidate down the list. DOS uses the first 21 DTA bytes
    ; for its search state. The filename at +30 is result data only.
    inc cx
.shift_slot:
    push cx
    mov si, v2_ui_dta+30
    mov cx, 13
.shift_byte:
    mov al, [si]
    xchg al, [di]
    mov [si], al
    inc si
    inc di
    loop .shift_byte
    pop cx
    loop .shift_slot
.next_file:
    mov ah, 4fh
    int 21h
    cld
    jnc .found
.find_end:
    cmp ax, 18
    je .list
    cmp ax, 2
    jne .failure
.list:
    call v2_ui_clear
    mov si, v2_ui_title
    call v2_ui_puts
    mov si, v2_ui_select
    call v2_ui_puts
    mov bp, v2_ui_names
    mov bx, [v2_ui_file_count]
    mov dl, '1'
.line:
    or bx, bx
    jz .wait
    mov al, dl
    call v2_ui_char
    mov al, ' '
    call v2_ui_char
    mov si, bp
    call v2_ui_puts
    mov al, 10
    call v2_ui_char
    add bp, 13
    inc dl
    dec bx
    jmp .line
.wait:
    xor ah, ah
    int 16h
    cmp al, 27
    je .cancel
    and al, 0dfh
    cmp al, 'N'
    jne .number
    cmp byte [v2_ui_more], 0
    je .wait
    push ds
    pop es
    mov si, v2_ui_names+8*13
    mov di, v2_ui_floor
    mov cx, 13
    cld
    rep movsb
    jmp .page
.number:
    ; AND above changes ASCII digit bit5; restore it for the numeric range.
    or al, 20h
    sub al, '1'
    jb .wait
    xor ah, ah
    cmp ax, [v2_ui_file_count]
    jae .wait
    mov bx, 13
    mul bx                    ; cold UI only, native8086
    mov si, v2_ui_names
    add si, ax
    mov di, [v2_ui_name_at]
    mov cx, 13
.select_name:
    lodsb
    mov [di], al
    inc di
    loop .select_name
    mov dx, v2_ui_path
    call v2_media_insert
    jc .failure
.cancel:
    xor ax, ax
.failure:
    mov [v2_ui_choose_error], ax
    push ds
    mov dx, [v2_ui_old_dta]
    mov ds, [v2_ui_old_dta+2]
    mov ah, 1ah
    int 21h
    pop ds
    mov ax, [v2_ui_choose_error]
    or ax, ax
    jz .ok
    stc
    ret
.ok:
    clc
    ret

.compare_name:
    mov al, [si]
    cmp al, [di]
    jne .compared
    test al, al
    jz .compared
    inc si
    inc di
    jmp .compare_name
.compared:
    ret

v2_ui_clear:
    push ds
    pop es
    mov ax, 0b800h
    mov es, ax
    xor di, di
    mov ax, 1720h
    mov cx, 2000
    cld
    rep stosw
    mov word [v2_ui_cell], 0
    ret
v2_ui_puts:
    lodsb
    or al, al
    jz .done
    call v2_ui_char
    jmp v2_ui_puts
.done:
    ret
v2_ui_char:
    push ax
    push bx
    push dx
    push es
    mov bx, [v2_ui_cell]
    cmp al, 10
    jne .print
.newline:
    add bx, 2
    mov ax, bx
    xor dx, dx
    push cx
    mov cx, 160
    div cx                    ; cold text layout, not guest execution
    pop cx
    or dx, dx
    jnz .newline
    jmp .cell
.print:
    cmp bx, 4000
    jae .done
    mov dx, 0b800h
    mov es, dx
    mov ah, 1fh
    mov [es:bx], ax
    add bx, 2
.cell:
    mov [v2_ui_cell], bx
.done:
    pop es
    pop dx
    pop bx
    pop ax
    ret

section .data
v2_ui_install_pointer dw v2_ui_install,0
v2_ui_finish_pointer dw v2_ui_finish,0
v2_ui_service_pointer dw v2_ui_service,0
v2_ui_title db 'XT386 - Ctrl+Alt+Esc menu',10,10,0
v2_ui_home db '1 Insert floppy',10,'2 Eject floppy',10,'3 Reset guest',10,'4 Clean shutdown',10
%ifdef V2_EXTERNAL_ROM
db '5 Settings',10
%endif
db 'Esc Return to guest',10,10,'F10 belongs to the guest.',0
v2_ui_reset_confirm db 'Reset the guest? Unsaved work will be lost.',10,'Press Y to reset or any other key to resume.',0
v2_ui_select db 'Choose 1..9, N next page, Esc back',10,10,0
v2_ui_mask db '*.IMG',0
v2_ui_rejected db 'Image not inserted. Current disk kept. DOS error ',0
v2_ui_retry db 10,'Press a key to return.',0
v2_ui_hex db '0123456789ABCDEF'
section .bss
v2_ui_installed resw 1
v2_ui_requested resb 1
v2_ui_menu_keyboard resb 1
v2_ui_escape_held resb 1
v2_ui_delete_held resb 1
v2_ui_result resb 1
v2_ui_more resb 1
v2_ui_cell resw 1
v2_ui_cursor resw 1
v2_ui_cursor_shape resw 1
v2_ui_error resw 1
v2_ui_last_error resw 1
v2_ui_refused resw 1
v2_ui_choose_error resw 1
v2_ui_old_dta resd 1
v2_ui_name_at resw 1
v2_ui_file_count resw 1
; All 4096 disk-buffer bytes can be live during a VGA menu. The menu
; only runs between guest instructions, so its 43+13 search bytes can
; share the 70-byte interrupt delivery scratch frame.
v2_ui_dta equ v2_ve_frame
v2_ui_floor equ v2_ui_dta+43
v2_ui_names resb 9*13
v2_ui_path equ v2_input_name  ; the startup floppy has already been opened
section .devices
