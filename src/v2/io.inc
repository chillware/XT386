; Selected virtual KBC/A20 protocol, not host-port passthrough or IRQ1.
; Original IN/OUT + IBM SEP85.
%ifndef V2_SHARED_DATA_ONLY
section .text
v2_io_reset:
    mov byte [v2_io_string_source], 0
%ifndef V2_CGA_PRESENTATION
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    jne .text_ready
%endif
    cmp byte [v2_vga_graphics], 0
    je .text_ready
    ; A guest reset from graphics must really restore the owned host card,
    ; not merely relabel it text and let heartbeat corrupt the framebuffer.
    pushf
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push bp
    push ds
    push es
    mov ax, 3
    int 10h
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
.text_ready:
%endif
    call v2_dma_reset
    call v2_crtc_reset
    call v2_keyboard_event_reset
    call v2_pic_reset
    call v2_uart_reset
    call v2_pit_reset
    mov word [v2_nmi_raw], 0       ; selected post-BIOS policy, no NMI sources
    cmp byte [v2_cmos_memory_initialized], 0
    jne .cmos_ready              ; a guest reset retains its configuration
    mov ax, [v2_conventional_kib]
    mov [v2_cmos_config_memory], ax
    mov ax, [v2_extended_kib]
    mov [v2_cmos_config_memory+2], ax
    mov byte [v2_cmos_diagnostic], 0 ; healthy initial virtual POST
    mov byte [v2_cmos_memory_initialized], 1
.cmos_ready:
    mov byte [v2_pic_read_isr], 0 ; initialized selected PIC reads IRR
    mov byte [v2_pic_mask], 0     ; selected post-BIOS profile,not rawchip reset
    mov byte [v2_portB], 40h      ; selected keyboardclockreleased,speaker/gateoff
    mov byte [v2_kbc_command], 4
    mov byte [v2_kbc_pending], 0
    mov byte [v2_kbc_full], 0
    mov byte [v2_kbc_response], 0
    mov byte [v2_kbc_id_remaining], 0
    mov word [v2_key_parameter], 0
    mov word [v2_key_repeat], 2bh
    mov byte [v2_kbc_last], 0
    mov byte [v2_kbc_output], 0c3h
    mov byte [v2_vga_graphics], 0 ; selected owned post-BIOS text profile
%ifdef MZ_LAYOUT_ENABLED
    mov byte [v2_graphics_latches_valid], 0 ; new native card read required
%endif
    mov byte [v2_vga_rom_bound], 0 ; new guest starts in the legacy text profile
    ret

v2_port_in:
    cmp byte [v2_opcode], 0e4h
    jne .dx
    V2_FETCH8 v2_step_return
    xor ah, ah
    jmp .port
.dx:
    mov ax, [v2_regs+8]
.port:
    call v2_vm_io_permission
    jc v2_step_return
    call v2_io_read_effect
    jc v2_step_return
    mov [v2_regs], al
    jmp v2_retire
%include "src/v2/vga_io.inc"
%endif ; one cold I/O decoder, never entered with a direct frame cursor

%ifndef V2_CHECKED_COPY
section .bss
v2_pic_read_isr resb 2
v2_io_string_source resb 1
v2_io_output_value resb 1
v2_pic_mask resb 2
v2_vga_graphics resb 1
v2_vga_rom_bound resb 1
v2_vga_io_width resb 1
v2_vga_io_index resw 1
v2_vga_io_port resw 1
v2_vga_io_value resb 4
v2_wide_io_effect resb 1
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .data
%ifdef V2_CGA_PRESENTATION
v2_cga_claimed_ports dw 03b4h,03b5h,03bah,03d4h,03d5h,03d8h,03d9h,03dah
v2_cga_claimed_ports_end:
%endif
v2_nmi_metadata db 'V2NM0001'
dw v2_nmi_raw
v2_pic_metadata db 'V2PC0001'
dw v2_pic_mask,v2_pic_read_isr
v2_postbios_metadata db 'V2PB0001'
dw v2_portB,v2_pit0_low,v2_pit0_phase,v2_pit0_reload
%endif ; shared native data
section .text

%ifndef V2_SHARED_DATA_ONLY
; AX=decoded port from the existing byte OUT path. No guest publication yet.
v2_port_controller_out:
    call v2_io_write_effect
    jc v2_step_return
    jmp v2_retire
%endif ; shared cold I/O implementation

%ifndef V2_CHECKED_COPY
section .bss
v2_nmi_raw resw 1               ; upper byte0 for stop-only word reporting
v2_cmos_config_memory resw 2      ; base and expansion config, separate from POST
v2_cmos_memory_initialized resb 1
v2_cmos_diagnostic resb 1         ; battery-backed diagnostic configuration byte
v2_portB resb 1
v2_kbc_command resb 1
v2_kbc_pending resb 1
v2_kbc_full resb 1
v2_kbc_response resb 1
v2_kbc_id_remaining resb 1
v2_key_parameter resb 1
v2_key_leds resb 1
v2_key_repeat resb 1
v2_key_disabled resb 1
v2_kbc_last resb 1
v2_kbc_output resb 1
%endif ; shared native data
