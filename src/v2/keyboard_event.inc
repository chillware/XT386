; Guest IRQ1 byte latch and BIOS word delivery. Cooked host fixtures keep the
; original make/break packet. Native XT scans each publish exactly one byte.
section .text
v2_keyboard_event_reset:
    mov word [v2_keyboard_phase], 0
    mov word [v2_keyboard_output_full], 0
    mov word [v2_keyboard_word], 0
    mov word [v2_keyboard_frontier], 0
    mov word [v2_keyboard_rejected], 0
    mov word [v2_keyboard_rejected_count], 0
    mov word [v2_keyboard_rejected_count+2], 0
    mov word [v2_keyboard_irqs], 0
    mov word [v2_keyboard_irqs+2], 0
%ifdef MZ_LAYOUT_ENABLED
    mov word [v2_keyboard_host_head], 0
    mov word [v2_keyboard_raw_current], 0
%endif
    ret

; Cold256-retirement boundary only. Preserve all native decoder/clock state.
v2_keyboard_poll:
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
%ifdef MZ_LAYOUT_ENABLED
    cmp byte [v2_ui_requested], 0
    je .ui_ready
    cmp byte [v2_pit_active], 0
    je .open_menu
    call v2_pit_sync             ; account through the guest's pause boundary
    jc .done
.open_menu:
    call v2_heartbeat_restore
    call far [v2_ui_service_pointer]
    jc .ui_error
    cmp al, 2
    je .ui_reset
    cmp al, 3
    je .ui_shutdown
.ui_ready:
%endif
    ; A non-BIOS IRQ1 consumer acknowledges output by reading60h, then
    ; completes PIC service independently. Neither action alone completes
    ; this BIOS-word frontend's make/break packet. Advance only here, at
    ; the ordinary cold sample; never clear a PIC request or in-service bit.
    cmp byte [v2_keyboard_read], 1
    jne .host_poll
    test byte [v2_irq_inservice], 2
    jnz .host_poll
    mov al, [v2_keyboard_phase]
    ; ICW1 cleared the old edge. Reading its retained byte consumes that
    ; phase even though no PIC acceptance can advance it.
    test al, 1
    jz .phase_ready
    cmp al, [v2_pic_state+P_KEY_HOLD]
    jne .phase_ready
    inc al
    mov [v2_keyboard_phase], al
    mov byte [v2_pic_state+P_KEY_HOLD], 0
.phase_ready:
    cmp al, 2
%ifdef MZ_LAYOUT_ENABLED
    jne .check_break
    cmp byte [v2_keyboard_raw_current], 0
    jne .complete_byte
    jmp .post_release
.check_break:
%else
    je .post_release
%endif
    cmp byte [v2_keyboard_phase], 4
    jne .host_poll
.complete_byte:
    mov byte [v2_keyboard_phase], 0
    mov word [v2_keyboard_output_full], 0
%ifdef MZ_LAYOUT_ENABLED
    mov byte [v2_keyboard_raw_current], 0
%endif
    V2_COLD_WORK_SET
    jmp .host_poll
.post_release:
    test byte [v2_portB], 80h
    jnz .host_poll             ; PB7 holds the source clear until released
    cmp byte [v2_key_disabled], 0
    jne .host_poll
    test byte [v2_kbc_command], 10h
    jnz .host_poll             ; inhibited interface cannot publish a new byte
    mov al, [v2_keyboard_word+1]
    or al, 80h
    mov [v2_keyboard_data], al
    mov byte [v2_keyboard_phase], 3
    mov word [v2_keyboard_output_full], 1 ; full1/read0, not a raw8042 clock
    V2_COLD_WORK_SET
.host_poll:
    mov ah, 1
    int 16h
    push ss
    pop ds
    cld
%ifdef MZ_LAYOUT_ENABLED
    jnz .have_input
    mov bl, [v2_keyboard_host_head]
    cmp bl, [v2_keyboard_host_tail]
    je .done
.have_input:
%else
    jz .done
%endif
%ifndef MZ_LAYOUT_ENABLED
    cmp ax, 4400h
    je .exit
    cmp ax, 5800h
    je .exit
%endif
    cmp byte [v2_keyboard_phase], 0
    jne .done
    test byte [v2_irq_inservice], 2
    jnz .done
    cmp byte [v2_key_parameter], 0
    jne .done
    cmp byte [v2_kbc_pending], 0
    jne .done
    cmp byte [v2_kbc_full], 0
    jne .done
    cmp byte [v2_key_disabled], 0
    jne .done
    test byte [v2_kbc_command], 10h
    jnz .done
    test byte [v2_portB], 80h
    jnz .done                  ; no new byte while XT clear is asserted
%ifdef MZ_LAYOUT_ENABLED
    xor bh, bh
    mov bl, [v2_keyboard_host_head]
    cmp bl, [v2_keyboard_host_tail]
    jne .publish_raw
%endif
    test ah, 80h
    jnz .unknown
%ifdef MZ_LAYOUT_ENABLED
    cmp ah, 54h
    jb .consume_word
    test word [v2_cr0], 1
    jnz .unknown
    cmp byte [v2_keyboard_guest_direct], 0
    jne .unknown
.consume_word:
%endif
    xor ah, ah
    int 16h
    push ss
    pop ds
    mov [v2_keyboard_word], ax
    mov [v2_keyboard_data], ah
.publish_byte:
    mov byte [v2_keyboard_phase], 1
    mov word [v2_keyboard_output_full], 1
    V2_COLD_WORK_SET             ; poll is called only by the checked sample
    jmp .done
%ifdef MZ_LAYOUT_ENABLED
.publish_raw:
    mov ax, [v2_keyboard_host_queue+bx+2]
    mov [v2_keyboard_word], ax
    mov al, [v2_keyboard_host_queue+bx]
    mov [v2_keyboard_data], al
    mov byte [v2_keyboard_raw_current], 1
    add bl, 4
    mov [v2_keyboard_host_head], bl
    jmp .publish_byte
%endif
.unknown:
    ; Consume one unsupported BIOS word without creating a guest packet.
    mov [v2_keyboard_rejected], ax
    add word [v2_keyboard_rejected_count], 1
    adc word [v2_keyboard_rejected_count+2], 0
    xor ah, ah
    int 16h
    jmp .done
.exit:
    xor ah, ah
    int 16h
    push ss
    pop ds
    mov word [v2_stop], 20         ; native F10/F12, never a guest packet
%ifdef MZ_LAYOUT_ENABLED
    jmp .done
.ui_error:
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    jmp .done
.ui_reset:
    mov word [v2_stop], V2_GUEST_RESET
    jmp .done
.ui_shutdown:
    mov word [v2_stop], 20
%endif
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
    ret

; Called only after exact CS:IP/base recognition by the actual INT decoder.
; CF1 balanced failure, guest CPU/PIC not republished. Actual BDA commits
; precede packet acknowledgement. BP is the caller's fetch cursor throughout.
v2_keyboard_event_service:
    cmp byte [v2_operand32], 0
    jne .outside
    cmp byte [v2_address32], 0
    jne .outside
    test word [v2_eflags], 100h
    jnz .outside
    test word [v2_cr0], 1
    jnz .vm
    cmp word [v2_eflags+2], 0
    jne .outside
    jmp .length
.vm:
    cmp word [v2_eflags+2], 2
    jne .outside
    cmp byte [v2_cpl], 3
    jne .outside
    ; The decoder verified the current mapped ROM. OUT and IRET keep their own privilege checks.
.length:
    mov bx, bp
    sub bx, [v2_instruction_start]
    cmp bx, 2
    jne .outside
    test byte [v2_irq_inservice], 2
    jz .completed_callback
    cmp byte [v2_keyboard_phase], 2
    je .signature
    cmp byte [v2_keyboard_phase], 4
    jne .outside
    jmp .signature
.completed_callback:
    ; Windows can call the saved BIOS routine after the V86 monitor has
    ; read the packet and completed the PIC service. The exact owned stub
    ; has already been matched. There is no byte to enqueue or acknowledge.
    ; Its remaining instructions send a non-specific master EOI. Permit the
    ; empty callback only with IF clear and no master bit in service, so the
    ; actual OUT cannot end another interrupt. Pending requests stay pending.
    test word [v2_eflags+2], 2
    jz .outside
    test word [v2_eflags], 0200h
    jnz .outside
    cmp byte [v2_irq_inservice], 0
    jne .outside
    cmp byte [v2_keyboard_output_full], 0
    jne .outside
    mov al, [v2_keyboard_phase]
    test al, al
    jnz .consumed_callback
    cmp byte [v2_keyboard_read], 0
    jne .outside
    jmp .completed
.consumed_callback:
    ; The next cold sample may still owe a break or packet-state cleanup.
    ; Acknowledge nothing here; the independent read and EOI are already done.
    cmp byte [v2_keyboard_read], 1
    jne .outside
    cmp al, 2
    je .completed
    cmp al, 4
    jne .outside
.completed:
    mov al, 1                    ; the VM may own a separate keyboard port
    clc
    ret
.signature:
    test word [v2_eflags+2], 2
    jnz .matched                ; event decoder matched current mapped stub
    mov ax, 0ffb0h
    mov dx, 0fh
    call v2_resolve_ram
    jc .native_error
    mov di, v2_keyboard_irq_rom
    mov cx, 9
.byte:
    mov al, [es:si]
    cmp al, [di]
    jne .outside
    inc si
    inc di
    loop .byte
.matched:
    cmp byte [v2_keyboard_phase], 4
    je .release
%ifdef MZ_LAYOUT_ENABLED
    test word [v2_cr0], 1
    jnz .raw_word
    mov byte [v2_keyboard_guest_direct], 0
.raw_word:
    cmp byte [v2_keyboard_raw_current], 0
    je .commit_word
    ; The real-mode firmware owns BDA modifier flags when DOS uses its
    ; IRQ1 handler. A guest which installs its own IRQ1 receives the byte
    ; directly. V86 monitors own modifier and reset policy themselves.
    test word [v2_cr0], 1
    jnz .raw_cooked
    mov al, [v2_keyboard_data]
    and al, 7fh
    mov cl, 4
    cmp al, 1dh
    je .modifier
    mov cl, 8
    cmp al, 38h
    je .modifier
    mov cl, 2
    cmp al, 2ah
    je .modifier                 ; left Shift
    mov cl, 1
    cmp al, 36h
    je .modifier                 ; right Shift
    mov cl, 40h
    cmp al, 3ah
    je .modifier                 ; Caps Lock
    mov cl, 20h
    cmp al, 45h
    je .modifier                 ; Num Lock
    mov cl, 10h
    cmp al, 46h
    je .modifier                 ; Scroll Lock
    cmp byte [v2_keyboard_data], 53h
    jne .raw_cooked
    call v2_video_bda
    jc .prepared_failure
    mov al, [es:417h]
    and al, 0ch
    cmp al, 0ch
    jne .raw_cooked
    call v2_video_bda_write
    jc .prepared_failure
    mov word [es:472h], 1234h
    call .bda_written
    mov word [v2_stop], V2_GUEST_RESET
    stc
    ret
.modifier:
    push cx
    call v2_video_bda_write
    pop cx
    jc .prepared_failure
    cmp cl, 10h
    jae .lock
    test byte [v2_keyboard_data], 80h
    jnz .modifier_up
    or [es:417h], cl
    jmp short .modifier_done
.modifier_up:
    not cl
    and [es:417h], cl
    jmp short .modifier_done
.lock:
    test byte [v2_keyboard_data], 80h
    jnz .lock_up
    test [es:418h], cl
    jnz .raw_cooked             ; repeat make while held cannot re-toggle
    or [es:418h], cl
    xor [es:417h], cl
    jmp short .modifier_done
.lock_up:
    not cl
    and [es:418h], cl
.modifier_done:
    call .bda_written
.raw_cooked:
    cmp word [v2_keyboard_word], 0
    je .finish_make             ; modifier, break, or scan without a BIOS word
.commit_word:
%endif
    call v2_video_bda             ; shared translated USER firmware BDA RAM
    jc .prepared_failure
    mov bx, [es:41ah]
    mov di, [es:41ch]
    cmp bx, 1eh
    jb .bad_ring
    cmp bx, 3ch
    ja .bad_ring
    test bl, 1
    jnz .bad_ring
    cmp di, 1eh
    jb .bad_ring
    cmp di, 3ch
    ja .bad_ring
    test di, 1
    jnz .bad_ring
    mov si, di
    add di, 2
    cmp di, 3eh
    jb .space
    mov di, 1eh
.space:
    cmp di, bx
    je .finish_make             ; full BIOS ring discards the new make
    push si
    push di
    call v2_video_bda_write       ; last allocator before actual word+tail
    pop di
    pop si
    jc .prepared_failure
    mov ax, [v2_keyboard_word]
    mov [es:si+400h], ax          ; native8088 ordered low/high word bytes
    mov [es:41ch], di            ; actual word, then actual tail, never reverse
    call .bda_written
    jmp short .finish_make
.bda_written:
    mov ax, [v2_video_bda_physical]
    mov dx, [v2_video_bda_physical+2]
    jmp v2_operand_written       ; alias/SMC/dirty metadata, no allocator
.finish_make:
%ifdef MZ_LAYOUT_ENABLED
    cmp byte [v2_keyboard_raw_current], 0
    jne .release                ; no synthetic break for a physical byte
%endif
    test byte [v2_portB], 80h
    jnz .held_release
    cmp byte [v2_key_disabled], 0
    jne .held_release
    test byte [v2_kbc_command], 10h
    jnz .held_release
    mov al, [v2_keyboard_word+1]
    or al, 80h
    mov [v2_keyboard_data], al
    mov byte [v2_keyboard_phase], 3
    mov word [v2_keyboard_output_full], 1
.ok:
    xor al, al                   ; owned packet serviced, CF clear
    ret
.held_release:
    mov word [v2_keyboard_output_full], 100h ; full0/ack1;BDA already committed
    jmp .ok                     ; cold poll posts release after actual EOI
.release:
    mov byte [v2_keyboard_phase], 0
    mov word [v2_keyboard_output_full], 0
%ifdef MZ_LAYOUT_ENABLED
    mov byte [v2_keyboard_raw_current], 0
%endif
    jmp .ok
.bad_ring:
    mov word [v2_keyboard_frontier], 2
    jmp .outside
.outside:
    mov word [v2_stop], V2_FRONTIER
    stc
    ret
.prepared_failure:
    stc
    ret                         ; keep original page/native first cause
.native_error:
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    stc
    ret

section .data
v2_keyboard_metadata db 'V2KE0001'
dw v2_keyboard_phase,v2_keyboard_data,v2_keyboard_word
dw v2_keyboard_frontier,v2_keyboard_rejected,v2_keyboard_irqs
section .bss
v2_keyboard_phase resb 1
v2_keyboard_data resb 1
; Adjacent bytes: word0 clears both;word1 publishes full1/read0. These are
; output-buffer state, distinct from controller-command responses and PIC.
v2_keyboard_output_full resb 1
v2_keyboard_read resb 1
v2_keyboard_word resw 1
v2_keyboard_frontier resw 1
v2_keyboard_rejected resw 1
v2_keyboard_rejected_count resd 1
v2_keyboard_irqs resd 1
%ifdef MZ_LAYOUT_ENABLED
v2_keyboard_host_head resb 1
v2_keyboard_host_tail resb 1
v2_keyboard_raw_current resb 1
v2_keyboard_guest_direct resb 1
; Byte offsets advance by four and wrap naturally. The producer publishes a
; physical scan and the BIOS word, if any, taken from the original handler.
v2_keyboard_host_queue resb 256
%endif
section .text
