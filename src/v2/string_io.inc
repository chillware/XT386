; Checked element-at-a-time INS/OUTS. Native8086,no device callback shortcut.
section .text
v2_string_io:
    mov word [v2_string_next], v2_retire
v2_string_io_element:
    mov al, [v2_opcode]
    and al, 0feh
    mov [v2_string_kind], al
    ; Scalar and string I/O share the IOPL and TSS check. Run it
    ; before any address or device effect, again for each REP element.
    mov byte [v2_string_io_width], 1
    test byte [v2_opcode], 1
    jz .port
    mov byte [v2_string_io_width], 2
    cmp byte [v2_operand32], 0
    je .port
    mov byte [v2_string_io_width], 4
.port:
    mov ax, [v2_regs+8]
    mov [v2_string_io_port], ax
    mov word [v2_string_io_byte], 0
.permission:
    mov ax, [v2_string_io_port]
    add ax, [v2_string_io_byte]
    jc v2_mode_frontier           ; preceding port permissions already checked
    call v2_vm_io_permission
    jc v2_step_return
    inc word [v2_string_io_byte]
    xor ax, ax
    mov al, [v2_string_io_width]
    cmp [v2_string_io_byte], ax
    jb .permission
    cmp byte [v2_string_io_width], 1
    je .memory
    mov ax, [v2_string_io_port]
    xor cx, cx
    mov cl, [v2_string_io_width]
    dec cx
    add cx, ax
%ifndef V2_CGA_PRESENTATION
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .vga_range
    V2_CGA_WIDE_RANGE .memory
    jmp .empty_range
.vga_range:
%endif
    cmp ax, 3b0h
    jb .empty_range
    cmp cx, 3dfh
    jbe .memory
%endif
.empty_range:
    call v2_empty_io_range
    jc v2_mode_frontier
.memory:
    mov al, [v2_string_io_width]
    mov [v2_operand_width], al
    cmp byte [v2_string_kind], 6eh
    je .source
    call v2_string_destination_offset
    mov [v2_immediate], ax
    mov [v2_immediate+2], dx
    mov byte [v2_data_segment], 0
    mov byte [v2_operand_write], 2
    jmp .prepare
.source:
    call v2_string_source
    mov byte [v2_operand_write], 0
.prepare:
    call v2_operand_ready         ; final allocating helper BEFORE device effect
    jc v2_step_return
    cmp byte [v2_string_kind], 6eh
    jne .input
    call v2_operand_read
    mov [v2_string_io_value], ax
    mov [v2_string_io_value+2], dx
.input:
    mov word [v2_string_io_byte], 0
.effect:
    mov ax, [v2_string_io_port]
    add ax, [v2_string_io_byte]
    cmp byte [v2_string_kind], 6eh
    je .output
    call v2_io_read_effect
    jc v2_step_return
    mov bx, [v2_string_io_byte]
    mov [v2_string_io_value+bx], al
    jmp .next
.output:
    mov bx, [v2_string_io_byte]
    mov cl, [v2_string_io_value+bx]
    mov [v2_io_output_value], cl
    mov byte [v2_io_string_source], 1
    call v2_io_write_effect       ; consumes latch,NEVER publishes guest EAX
    jc v2_step_return
.next:
    inc word [v2_string_io_byte]
    xor ax, ax
    mov al, [v2_string_io_width]
    cmp [v2_string_io_byte], ax
    jb .effect
    cmp byte [v2_string_kind], 6eh
    je .advance
    mov ax, [v2_string_io_value]
    mov dx, [v2_string_io_value+2]
    mov [v2_operand_value], ax
    mov [v2_operand_value+2], dx
    call v2_operand_store        ; reacquires prepared frames after volatile I/O
.advance:
    xor ax, ax
    mov al, [v2_string_io_width]
    test word [v2_eflags], 0400h
    jz .delta
    neg ax
.delta:
    cwd
    mov bx, 28
    cmp byte [v2_string_kind], 6eh
    jne .index
    mov bx, 24
.index:
    cmp byte [v2_address32], 0
    je .index16
    add [v2_regs+bx], ax
    adc [v2_regs+bx+2], dx
    jmp .complete
.index16:
    add [v2_regs+bx], ax
.complete:
    jmp word [v2_string_next]

%ifndef V2_CHECKED_COPY
section .bss
v2_string_io_width resb 1
v2_string_io_port resw 1
v2_string_io_byte resw 1
v2_string_io_value resd 1
%endif
