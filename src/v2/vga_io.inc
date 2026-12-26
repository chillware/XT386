; Checked wide VGA/UART I/O. Native8086,ordered8-bit ISA transactions.
; Every guest byte's TSS permission passes BEFORE any device action.
v2_port_wide:
    mov byte [v2_vga_io_width], 2
    cmp byte [v2_operand32], 0
    je .port
    mov byte [v2_vga_io_width], 4
.port:
    test byte [v2_opcode], 8
    jnz .dx
    V2_FETCH8 v2_step_return     ; port immediate is always8bits
    xor ah, ah
    jmp .range
.dx:
    mov ax, [v2_regs+8]
.range:
    mov [v2_vga_io_port], ax
    xor cx, cx
    mov cl, [v2_vga_io_width]
    dec cx
    add cx, ax
    jc v2_mode_frontier         ; port-space wrap is outside this domain
    mov word [v2_vga_io_index], 0
.permission:
    mov ax, [v2_vga_io_port]
    add ax, [v2_vga_io_index]
    call v2_vm_io_permission
    jc v2_step_return
    inc word [v2_vga_io_index]
    xor ax, ax
    mov al, [v2_vga_io_width]
    cmp [v2_vga_io_index], ax
    jb .permission
    mov ax, [v2_vga_io_port]
    mov byte [v2_wide_io_effect], 1
    xor cx, cx
    mov cl, [v2_vga_io_width]
    dec cx
    add cx, ax
%ifndef V2_CGA_PRESENTATION
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .vga_range
    V2_CGA_WIDE_RANGE .range_ready
    jmp .uart_range
.vga_range:
%endif
    cmp ax, 03b0h
    jb .empty_range
    cmp cx, 03dfh
    ja .uart_range
    mov byte [v2_wide_io_effect], 0
    jmp .range_ready
.uart_range:
    cmp byte [v2_uart_binding], 0
    je .empty_range
    cmp ax, 03f8h
    jb .empty_range
    cmp cx, 03ffh
    jbe .range_ready
%endif
.empty_range:
    call v2_empty_io_range
    jc v2_mode_frontier       ; keep mixed and unsupported device widths closed
.range_ready:
    mov word [v2_vga_io_index], 0
    test byte [v2_opcode], 2
    jnz .output
.input:
    mov bx, [v2_vga_io_index]
    mov dx, [v2_vga_io_port]
    add dx, bx
    cmp byte [v2_wide_io_effect], 0
    je .video_input
    mov ax, dx
    call v2_io_read_effect       ; checked main/cold-segment effect bridge
    jc v2_step_return
    mov bx, [v2_vga_io_index]
    jmp .input_byte
.video_input:
    in al, dx
.input_byte:
    mov [v2_vga_io_value+bx], al
    inc word [v2_vga_io_index]
    xor ax, ax
    mov al, [v2_vga_io_width]
    cmp [v2_vga_io_index], ax
    jb .input
    mov ax, [v2_vga_io_value]
    mov [v2_regs], ax
    cmp byte [v2_vga_io_width], 4
    jne .done
    mov ax, [v2_vga_io_value+2]
    mov [v2_regs+2], ax
    jmp .done
.output:
    mov bx, [v2_vga_io_index]
    mov ax, [v2_vga_io_port]
    add ax, bx
    mov cl, [v2_regs+bx]
    cmp byte [v2_wide_io_effect], 0
    je .video_output
    mov [v2_io_output_value], cl
    mov byte [v2_io_string_source], 1 ; explicit byte,not guest AL again
    call v2_io_write_effect      ; earlier byte effects survive a later failure
    jc v2_step_return
    jmp .output_byte
.video_output:
    call v2_vga_out             ; same actual effect as byte fast/careful paths
.output_byte:
    inc word [v2_vga_io_index]
    xor ax, ax
    mov al, [v2_vga_io_width]
    cmp [v2_vga_io_index], ax
    jb .output
.done:
    jmp v2_retire
