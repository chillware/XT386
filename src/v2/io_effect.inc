; The existing device effects,shared by careful decode and tight byte I/O.
; AX=port,guest AL supplies OUT. CF0:AL read/result or committed OUT.
; CF1:explicit frontier,with any earlier device effect retained. No retirement
; or exception delivery here. Callers check IOPL/TSS before a single effect.
; AX/BX/CX/DX/SI/DI/ES/FLAGS scratch;BP/DS/SS survive. Only the existing
; selected presentation backend may touch its already-supported host ports.
section .text
v2_io_read_effect:
    cmp ax, 40h
    je .pit
    cmp ax, 43h
    je .pit
    cmp ax, 20h
    je .pic_program
    cmp ax, 21h
    je .pic_program
    cmp ax, 0a0h
    je .pic_program
    cmp ax, 0a1h
    je .pic_program
    cmp ax, 61h
    je .portB
    cmp ax, 64h
    je .status
    cmp ax, 92h
    je .a20
    cmp ax, 60h
    jne .unclaimed
    cmp byte [v2_kbc_full], 1
    jne .key_data
    mov al, [v2_kbc_response]
    cmp byte [v2_kbc_id_remaining], 0
    je .single_reply
    cmp byte [v2_kbc_id_remaining], 0ffh
    jne .identify
    mov byte [v2_kbc_id_remaining], 0
    mov ah, 0aah                 ; keyboard reset BAT follows ACK
    jmp .next_id_byte
.identify:
    dec byte [v2_kbc_id_remaining]
    mov ah, 0abh
    jnz .next_id_byte
    mov ah, 083h
.next_id_byte:
    mov [v2_kbc_response], ah
    jmp .result
.single_reply:
    mov byte [v2_kbc_full], 0
    jmp .result
.key_data:
    mov al, [v2_keyboard_data]    ; stable selected scan latch
    cmp byte [v2_keyboard_output_full], 1
    jne .result
    mov byte [v2_keyboard_output_full], 0
    mov byte [v2_keyboard_read], 1 ; read acknowledges data, not IRQ/PIC
%ifdef MZ_LAYOUT_ENABLED
    test word [v2_cr0], 1
    jnz .result
    mov byte [v2_keyboard_guest_direct], 1
%endif
    jmp .result
.unclaimed:
    cmp ax, 71h
    je .cmos_read
    call v2_dma_match
    jc .other_input
    call v2_dma_in
    jc .frontier
    jmp .result
.other_input:
%ifndef V2_CGA_PRESENTATION
    cmp ax, 03b0h
    jb .legacy_video
    cmp ax, 03dfh
    ja .legacy_video
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    jne v2_cga_in
%endif
    mov dx, ax
    in al, dx                  ; actual owned host VGA,not a synthetic reply
    jmp .result
.legacy_video:
%endif
%ifdef V2_SPLIT_CORE
    call v2_crtc_in_cs_in
%else
    call v2_crtc_in
%endif
    jnc .result
    call v2_uart_match
    jc .unclaimed_bus
    call v2_uart_in
    ret                         ; retain actual serial clock-source failures
.unclaimed_bus:
    cmp ax, 100h
    jae v2_empty_io_read
    cmp ax, 42h
    je v2_pit2_read
    call v2_absent_pos_match    ; retain the legacy low-port POS behavior
    jc .frontier
    mov al, 0ffh
    jmp .result
.status:
    mov al, [v2_kbc_command]
    and al, 4
    or al, 10h                  ; selected unlocked switch, not IBF
    or al, [v2_kbc_last]
    or al, [v2_kbc_full]
    or al, [v2_keyboard_output_full]
    jmp .result
.a20:
    mov al, [v2_a20]
    shl al, 1
    jmp .result
.pit:
    jmp v2_pit_bus_read
.pic_program:
    jmp v2_pic_read
.portB:
    test byte [v2_portB], 1
    jz .portB_value
    cmp byte [v2_pit2_ready], 0
    je .portB_value
    call v2_pit_sync
    jc .read_return
.portB_value:
    mov al, [v2_portB]
    jmp .result
.read_return:
    ret
.cmos_read:
    ; IBM AT Sep 1985, System Board pp. 1-59–60, 1-64–66.
    ; CMOS configuration and POST memory words, in KiB. POST keeps the
    ; actual provisioned size even when software edits the configuration.
    ; Bit 7 at port 70h controls NMI independently of the selected index.
    mov bl, [v2_nmi_raw]
    and bl, 7fh
    cmp bl, 0eh
    jae .configuration
    push bx
    call v2_clock_native
    pop bx
%ifdef V2_SPLIT_CORE
    call v2_rtc_read_cs_in
%else
    call v2_rtc_read
%endif
    jmp .result
.configuration:
    je .cmos_diagnostic
    cmp bl, 30h
    je .cmos_post_low
    cmp bl, 31h
    je .cmos_post_high
    sub bl, 15h
    cmp bl, 3
    ja .frontier
    xor bh, bh
    mov al, [v2_cmos_config_memory+bx]
    jmp .result
.cmos_diagnostic:
    mov al, [v2_cmos_diagnostic]
    jmp .result
.cmos_post_low:
    mov al, [v2_extended_kib]
    jmp .result
.cmos_post_high:
    mov al, [v2_extended_kib+1]
.result:
    clc
    ret

.frontier:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret

v2_io_write_effect:
    cmp byte [v2_io_string_source], 0
    jne .value_ready
    mov cl, [v2_regs]
    mov [v2_io_output_value], cl
.value_ready:
    mov byte [v2_io_string_source], 0
    cmp ax, 20h
    je .pic_program
    cmp ax, 21h
    je .pic_program
    cmp ax, 0a0h
    je .pic_program
    cmp ax, 0a1h
    je .pic_program
    cmp ax, 61h
    je .portB
    cmp ax, 40h
    je .pit_control
    cmp ax, 42h
    je .pit_control
    cmp ax, 43h
    je .pit_control
    cmp ax, 64h
    jne .check_packet
    ; The AT controller pulses each selected low output bit. Bit 0 resets
    ; the guest independently of an unread reply or latched keyboard scan.
    mov cl, [v2_io_output_value]
    and cl, 0f1h
    cmp cl, 0f0h
    jne .check_packet
    mov word [v2_stop], V2_GUEST_RESET
    stc                         ; unwind even a tight or string OUT immediately
    ret
.check_packet:
    cmp byte [v2_keyboard_phase], 0
    je .available
    cmp ax, 60h
    jne .controller_command
    ; A pending controller input consumes its own byte without reading OBF.
    cmp byte [v2_kbc_pending], 0
    jne .available
    jmp .frontier
.controller_command:
    cmp ax, 64h
    jne .available
    ; Commands without a reply can coexist with an unread keyboard byte.
    mov cl, [v2_io_output_value]
    cmp cl, 60h
    je .available
    cmp cl, 0d1h
    je .available
    cmp cl, 0adh
    je .available
    cmp cl, 0aeh
    jne .frontier
.available:
    cmp ax, 70h
    je .nmi
    cmp ax, 71h
    je .cmos_config_write
    cmp ax, 92h
    je .a20
    cmp ax, 60h
    je .data
    cmp ax, 64h
    jne .unassigned
    cmp byte [v2_kbc_pending], 0
    jne .frontier
    cmp byte [v2_kbc_full], 0
    jne .frontier
    mov al, [v2_io_output_value]
    cmp al, 0ffh
    je .command_done
    cmp al, 20h
    je .read_command
    cmp al, 60h
    je .pending
    cmp al, 0d1h
    je .pending
    cmp al, 0d0h
    je .read_output
    cmp al, 0aah
    jne .not_test
    or byte [v2_kbc_command], 4
    mov al, 55h
    jmp .respond
.not_test:
    cmp al, 0adh
    je .disable
    cmp al, 0aeh
    jne .frontier
    and byte [v2_kbc_command], 0efh
    jmp .command_done
.disable:
    or byte [v2_kbc_command], 10h
    jmp .command_done
.pending:
    mov [v2_kbc_pending], al
    jmp .command_done
.read_command:
    mov al, [v2_kbc_command]
    jmp .respond
.read_output:
    mov al, [v2_kbc_output]
    and al, 0cdh
    or al, 20h                  ; synchronous input consumed, no IBF
    cmp byte [v2_a20], 0
    je .gate_ready
    or al, 2
.gate_ready:
    test byte [v2_kbc_command], 10h
    jz .respond
    and al, 0bfh
.respond:
    mov [v2_kbc_response], al
    mov byte [v2_kbc_full], 1
.command_done:
    mov byte [v2_kbc_last], 8
    jmp .success
.data:
    mov al, [v2_io_output_value]
    cmp byte [v2_kbc_pending], 60h
    je .command_data
    cmp byte [v2_kbc_pending], 0d1h
    jne .keyboard_command
    mov ah, al
    and ah, 0c1h
    cmp ah, 0c1h                ; no reset/serial-line implementation
    jne .frontier
    mov [v2_kbc_output], al
    and al, 2
    shr al, 1
    call v2_set_a20             ; valid0/1, no provider call
    jmp .data_done
.keyboard_command:
    cmp byte [v2_kbc_pending], 0
    jne .frontier
    cmp byte [v2_kbc_full], 0
    jne .frontier
    cmp byte [v2_keyboard_output_full], 0
    jne .frontier
    test byte [v2_kbc_command], 10h
    jnz .frontier
    ; IBM 101/102-key commands to system: unsupported input returns FE;
    ; Read ID returns ACK then AB,83 low byte first with translation off.
    ; This idle selected controller serializes replies through normal OBF.
    mov ah, [v2_key_parameter]
    mov byte [v2_key_parameter], 0
    cmp ah, 0edh
    jne .repeat
    and al, 7
    mov [v2_key_leds], al
    jmp .ack
.repeat:
    cmp ah, 0f3h
    jne .new_command
    and al, 7fh
    mov [v2_key_repeat], al
    jmp .ack
.new_command:
    cmp al, 0eeh                 ; echo without ACK
    je .keyboard_reply
    cmp al, 0edh
    je .parameter
    cmp al, 0f3h
    jne .id
.parameter:
    mov [v2_key_parameter], al
    jmp .ack
.id:
    cmp al, 0f2h
    jne .defaults
    mov byte [v2_kbc_id_remaining], 2
    jmp .ack
.defaults:
    cmp al, 0ffh
    jne .scanning
    mov byte [v2_kbc_id_remaining], 0ffh
    mov byte [v2_key_leds], 0
    mov al, 0f6h
.scanning:
    cmp al, 0f4h
    je .enable
    cmp al, 0f5h
    je .disable_scanning
    cmp al, 0f6h
    jne .keyboard_resend
    mov byte [v2_key_repeat], 2bh
.enable:
    mov byte [v2_key_disabled], 0
    jmp .ack
.disable_scanning:
    mov word [v2_key_repeat], 012bh
.ack:
    mov al, 0fah
    jmp .keyboard_reply
.keyboard_resend:
    mov al, 0feh
.keyboard_reply:
    mov [v2_kbc_response], al
    mov byte [v2_kbc_full], 1
    jmp .data_done
.command_data:
    test al, 0e3h
    jnz .frontier
    mov [v2_kbc_command], al
.data_done:
    mov byte [v2_kbc_pending], 0
    mov byte [v2_kbc_last], 0
    jmp .success
.a20:
    mov al, [v2_io_output_value]
    test al, 0fdh
    jnz .frontier
    shr al, 1
    call v2_set_a20
    jmp .success
.nmi:
    mov al, [v2_io_output_value]
    mov [v2_nmi_raw], al         ; bit7 disables NMI; low bits select CMOS
    jmp .success
.cmos_config_write:
    mov bl, [v2_nmi_raw]
    and bl, 7fh
    cmp bl, 0eh
    je .cmos_diagnostic_write
    sub bl, 15h
    cmp bl, 3
    ja .frontier
    xor bh, bh
    mov al, [v2_io_output_value]
    mov [v2_cmos_config_memory+bx], al
    jmp .success
.cmos_diagnostic_write:
    mov al, [v2_io_output_value]
    mov [v2_cmos_diagnostic], al
    jmp .success
.pic_program:
    jmp v2_pic_write
.portB:
    mov al, [v2_io_output_value]
    mov ah, al
    xor ah, [v2_portB]
    test ah, 40h                ; keyboard clock-inhibit stays closed
    jnz .frontier
    test ah, 3
    jz .portB_publish
    call v2_pit2_portb_write
    jc .write_return
    mov al, [v2_io_output_value]
.portB_publish:
    mov [v2_portB], al          ; actual outputlatch,not a probe constant
    test al, 80h                ; IBM XT8255 PB7:clear/disable keyboard source
    jz .success
    mov byte [v2_keyboard_output_full], 0
    cmp byte [v2_keyboard_phase], 0
    je .success
    mov byte [v2_keyboard_read], 1 ; explicit discard/ack,not a PIC EOI
    jmp .success
.write_return:
    ret
.pit_control:
    jmp v2_pit_bus_write
.unassigned:
    call v2_dma_match
    jc .other_output
    call v2_dma_out
    jc .frontier
    jmp .success
.other_output:
%ifndef V2_CGA_PRESENTATION
    cmp ax, 03b0h
    jb .legacy_video
    cmp ax, 03dfh
    ja .legacy_video
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    jne v2_cga_out
%endif
    mov cl, [v2_io_output_value]
    call v2_vga_out
    jmp .success
.legacy_video:
%endif
%ifdef V2_SPLIT_CORE
    call v2_crtc_out_cs_in
%else
    call v2_crtc_out
%endif
    jnc .success
    call v2_uart_match
    jc .unclaimed_bus
    jmp v2_uart_out
.unclaimed_bus:
    cmp ax, 100h
    jae v2_empty_io_write
    call v2_absent_pos_match
    jc .frontier

.success:
    clc
    ret
.frontier:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret

; AX=already permitted/range-checked port,CL=data. All callers preflight the
; complete logical transfer before ANY native port action. BP/DS/SS survive.
v2_vga_out:
%ifdef V2_HOST_HEARTBEAT
    call v2_heartbeat_restore   ; remove old text overlay BEFORE card changes
%endif
    mov dx, ax
    mov al, cl
    out dx, al
    cmp dx, 03cfh
    jne .done
    mov dx, 03ceh
    in al, dx                  ; read actual index;do not guess reserved masks
    and al, 0fh                ; selected IBM VGA write-index decoding
    cmp al, 6
    jne .done
    test cl, 1
    jz .done
    mov byte [v2_vga_graphics], 1 ; sticky until an actual BIOS text-mode reset
.done:
    clc
    ret

%ifdef V2_RUNTIME_CGA
v2_cga_in:
    call v2_cga_port
    jc v2_empty_io_read
    mov dx, ax
    in al, dx
    clc
    ret

v2_cga_out:
    call v2_cga_port
    jc v2_empty_io_write
    call v2_heartbeat_restore
    mov dx, ax
    mov al, [v2_io_output_value]
    out dx, al
    cmp dx, 3d8h
    jae .mode
    test dl, 1                  ; even/odd 6845 index/data aliases at 3D0–3D7
    jnz .data
    and al, 31
    mov [v2_cga_index], al
    jmp v2_empty_io_write
.data:
    xor bx, bx
    mov bl, [v2_cga_index]
    cmp bl, 16
    jae v2_empty_io_write
    mov [v2_cga_crtc+bx], al
    jmp v2_empty_io_write
.mode:
    cmp dx, 3d8h
    jne .color
    mov [v2_cga_mode], al
    and al, 2
    mov [v2_vga_graphics], al
    jmp v2_empty_io_write
.color:
    cmp dx, 3d9h
    jne v2_empty_io_write
    mov [v2_cga_color], al
    jmp v2_empty_io_write

v2_cga_port:
    cmp ax, 3d0h
    jb .empty
    cmp ax, 3dfh
    ja .empty
    clc
    ret
.empty:
    stc
    ret
%endif

; Read-only hosted census hooks attach at these two actual bus-cycle
; entries. AX is the exact byte port, including the lanes of wide I/O.
v2_empty_io_read:
    mov al, 0ffh
    clc
    ret
v2_empty_io_write:
    clc
    ret

; A wide unclaimed operation must not take even one byte from a device.
; AX = first byte, CX = last byte, wrap already excluded. Preserve AX/CX.
; CF clear if the whole span is an empty ISA slot.
v2_empty_io_range:
    cmp ax, 100h
    jb .claimed
    cmp byte [v2_uart_binding], 0
    je .video
    cmp ax, 3ffh
    ja .video
    cmp cx, 3f8h
    jae .claimed
.video:
%ifndef V2_CGA_PRESENTATION
%ifdef V2_RUNTIME_CGA
    cmp word [v2_host_cga], 0
    je .vga_range
    cmp ax, 3dfh
    ja .empty
    cmp cx, 3d0h
    jae .claimed
    jmp .empty
.vga_range:
%endif
    cmp ax, 3dfh
    ja .empty
    cmp cx, 3b0h
    jae .claimed
%else
    push bx
    mov bx, v2_cga_claimed_ports
.probe:
    cmp ax, [bx]
    ja .next
    cmp cx, [bx]
    jae .cga_claimed
.next:
    add bx, 2
    cmp bx, v2_cga_claimed_ports_end
    jb .probe
    pop bx
    jmp .empty
.cga_claimed:
    pop bx
    jmp .claimed
%endif
.empty:
    clc
    ret
.claimed:
    stc
    ret

; Preserve the low POS probe behavior of the selected ISA machine.
v2_absent_pos_match:
    cmp ax, 94h
    je .empty
    cmp ax, 96h
    je .empty
    stc
    ret
.empty:
    clc
    ret
