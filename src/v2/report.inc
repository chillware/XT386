; The final report is built after guest resources have been released.
; DOS console output keeps its normal redirection. The log uses its own
; handle so /VERBOSE can write to both destinations.
%ifdef V2_EXTERNAL_ROM
; After guest cleanup the buffer is shared by the log and the report data.
v2_log_capacity equ 2560
v2_report_buffer equ v2_disk_buffer+v2_log_capacity
%else
v2_log_capacity equ 4096
%endif
section .text
v2_exit_summary:
    mov dx, [v2_exit_hint]
    cmp dx, v2_created_message
    jne .hint
    cmp word [v2_program_status], 0
    jne .error
.hint:
    or dx, dx
    jnz .print
    cmp word [v2_program_status], 0
    jne .error
    mov dx, v2_halted_message
    cmp word [v2_stop], V2_HALT
    je .print
    mov dx, v2_normal_message
    jmp short .print
.error:
    cmp word [v2_program_status], 2
    jne .dos
    mov dx, v2_unsupported_guest
    call v2_report_emit
    mov ax, [v2_segments+2]
    call v2_hex_word
    mov dx, v2_report_colon
    call v2_report_emit
    mov ax, [v2_eip+2]
    call v2_hex_word
    mov ax, [v2_eip]
    call v2_hex_word
    mov dx, v2_report_stop
    call v2_report_emit
    mov ax, [v2_stop]
    call v2_hex_word
    mov dx, v2_details_message
    jmp short .print
.dos:
    mov dx, v2_host_error
    call v2_report_emit
    mov ax, [v2_program_error]
    or ax, ax
    jnz .code
    mov ax, [v2_cleanup_error]
.code:
    push ax
    call v2_hex_word
    pop ax
    mov dx, v2_check_files
    cmp ax, 8
    jne .print
    mov dx, v2_check_memory
.print:
    jmp v2_report_emit

v2_report_open:
    mov byte [v2_reporting], 1
    mov dx, v2_log_name
    xor cx, cx
    mov ax, 5b00h
    int 21h
    jc .exists
    mov [v2_log_handle], ax
    mov bx, ax
    mov cx, v2_log_header_size
    mov dx, v2_log_header
    mov ah, 40h
    int 21h
    jc .error
    cmp ax, v2_log_header_size
    jne .error
    ret
.exists:
    cmp ax, 80
    jne .error
    mov dx, v2_log_name
    mov ax, 3d02h
    int 21h
    jc .error
    mov [v2_log_handle], ax
    mov bx, ax
    mov cx, v2_log_header_size
    mov dx, v2_disk_buffer
    mov ah, 3fh
    int 21h
    jc .error
    cmp ax, v2_log_header_size
    jne .error
    push ds
    pop es
    mov si, v2_disk_buffer
    mov di, v2_log_header
    mov cx, v2_log_header_size
    cld
    repe cmpsb
    jne .error
    mov bx, [v2_log_handle]
    xor cx, cx
    xor dx, dx
    mov ax, 4202h
    int 21h
    jc .error
    ; Start a fresh line even if power failed midway through the last report.
    mov word [v2_disk_buffer], 0a0dh
    mov word [v2_log_used], 2
    ret
.error:
    mov byte [v2_log_error], 1
.done:
    ret

; DX points at a DOS function 09h string. The report loop uses SI and CX
; across calls. Preserve the formatter registers while buffering its output.
v2_report_emit:
    cmp byte [v2_reporting], 0
    je .console
    cmp byte [v2_log_error], 0
    jne .verbose
    push ax
    push bx
    push cx
    push dx
    push si
    mov si, dx
    mov bx, [v2_log_used]
.next:
    lodsb
    cmp al, '$'
    je .buffered
    mov [v2_disk_buffer+bx], al
    inc bx
    cmp bx, v2_log_capacity
    jb .next
    mov [v2_log_used], bx
    call v2_report_flush
    xor bx, bx
    cmp byte [v2_log_error], 0
    je .next
.buffered:
    mov [v2_log_used], bx
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
.verbose:
    cmp byte [v2_verbose], 0
    je .done
.console:
    mov ah, 9
    int 21h
.done:
    ret

v2_report_flush:
    xor cx, cx
    xchg cx, [v2_log_used]
    jcxz .done
    mov bx, [v2_log_handle]
    mov dx, v2_disk_buffer
    mov ah, 40h
    int 21h
    jc .error
    cmp ax, cx
    je .done
.error:
    mov byte [v2_log_error], 1
.done:
    ret

v2_report_finish:
    cmp byte [v2_log_error], 0
    jne .close
    call v2_report_flush
.close:
    mov bx, [v2_log_handle]
    cmp bx, 0ffffh
    je .failed
    mov ah, 3eh
    int 21h
    jc .failed
    cmp byte [v2_log_error], 0
    je .done
.failed:
    mov dx, v2_log_failed_message
    mov ah, 9
    int 21h
.done:
    ret

section .data
v2_log_name db 'XT386.LOG',0
v2_log_header db 'XT386 diagnostic log',13,10
v2_log_header_size equ $-v2_log_header
v2_log_handle dw 0ffffh
v2_verbose_key db '/VERBOSE',0
v2_halted_message db 'Guest halted with interrupts disabled.',13,10,'$'
v2_normal_message db 'XT386 ended normally.',13,10,'$'
v2_created_message db 'XT386 created the disk image.',13,10,'$'
v2_host_error db 'Host DOS error $'
v2_check_files db 'h. Check the file paths, write access and free disk space.',13,10,'$'
v2_check_memory db 'h. Free conventional memory and start XT386 again.',13,10,'$'
v2_unsupported_guest db 'Unsupported guest operation at $'
v2_report_colon db ':$'
v2_report_stop db ', stop $'
v2_details_message db 'h. See XT386.LOG for the register dump.',13,10,'$'
v2_log_failed_message db 'Could not save XT386.LOG. Check disk space, write access and any existing file.',13,10,'$'
section .bss
v2_exit_hint resw 1
v2_log_used resw 1
v2_verbose resb 1
v2_reporting resb 1
v2_log_error resb 1
section .text
