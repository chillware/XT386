; Standalone v2 MZ execution prototype. One configuration, native8086.
; Current CPU slice is explicitly incomplete; no original DOS readiness claim.
cpu 8086
bits 16
%ifndef V2_DATA_PARAS
%define V2_DATA_PARAS 0
%endif
%ifndef V2_RESIDENT_PARAS
%define V2_RESIDENT_PARAS 0
%endif
%ifndef V2_SINGLE_BACKING
%define V2_BANKED_BACKING 1
%endif
%ifdef V2_TEMPLATE_TRANSLATION
%define V2_DOS_HEADROOM_PARAS 256
%else
%define V2_DOS_HEADROOM_PARAS 0
%endif
%define V2_HOST_HEARTBEAT 1
%define V2_HOST_BREAK_STOP 23
; Phase D is retained only with the explicit builder opt-in. Delivery155 stays
; the interpreter. No decoded/translated cache is selected by default.
%ifndef V2_TX_PARAS
%define V2_TX_PARAS 0
%endif
%ifndef V2_DEVICE_PARAS
%define V2_DEVICE_PARAS 0
%endif
%ifndef V2_COLD_PARAS
%define V2_COLD_PARAS 0
%endif
; The decoded-cache experiment is retained in source/history, not selected:
; native141 regressed on cold DIR. The default interpreter reserves no arena.
%define MZ_LAYOUT_ENABLED 1
%define MZ_DATA_PARAS V2_DATA_PARAS
%ifndef V2_CGA_PRESENTATION
%ifndef V2_TEMPLATE_TRANSLATION
%define V2_RUNTIME_CGA 1
%endif
%endif
section .text start=0 vstart=0 align=1
section .cold follows=.text vstart=0 align=16
section .translator follows=.cold vstart=0 align=16
section .devices follows=.translator vstart=0 align=16
section .data follows=.devices vstart=0 align=16
section .bss vfollows=.data valign=2
%ifdef V2_STARTUP_OVERLAP
section .startup follows=.data vstart=0 align=1
v2_startup_begin:
%ifndef V2_STARTUP_PARAS
%define V2_STARTUP_PARAS 0
%endif
%endif

%ifdef V2_EXTERNAL_ROM
%define V2_REPORT_PTR(label) (v2_report_buffer+label-v2_report_image)
%else
%define V2_REPORT_PTR(label) label
%endif

%include "src/v2/cold_links.inc"
V2_BIND_MAIN
section .text
v2_start:
    mov dx, es                     ; DOS-provided actual PSP
    mov ax, cs
    add ax, strict word V2_DATA_PARAS
    cli
    mov ss, ax
    mov sp, v2_stack_top
    mov ds, ax
    mov es, ax
    sti
    cld
    xor ax, ax
%ifdef V2_STARTUP_OVERLAP
    ; DOS loaded the one-time command body at the first bytes of the
    ; physical page table. It stays executable until command dispatch.
    mov di, v2_bss_begin+4096
    mov cx, v2_stack_top-v2_bss_begin-4096
%else
    mov di, v2_bss_begin
    mov cx, v2_stack_top-v2_bss_begin
%endif
    rep stosb
    mov [v2_psp], dx
    call v2_cold_link_init
%ifndef V2_TEMPLATE_TRANSLATION
    call v2_flat32_link_init
%endif
    mov ax, cs
    mov [v2_fixed_callback_pointer+2], ax
    mov [v2_mouse_queue_reset_pointer+2], ax
    add ax, strict word V2_DEVICE_PARAS
    mov [v2_mouse_host_begin_pointer+2], ax
    mov [v2_mouse_host_finish_pointer+2], ax
%ifndef V2_STARTUP_OVERLAP
    mov [v2_fixed_load_pointer+2], ax
%endif
    mov [v2_fixed_finish_pointer+2], ax
    mov [v2_fixed_service_pointer+2], ax
%ifndef V2_STARTUP_OVERLAP
    mov [v2_command_pointer+2], ax
%endif
    mov [v2_floppy_service_pointer+2], ax
    mov [v2_media_describe_pointer+2], ax
    mov [v2_ui_install_pointer+2], ax
    mov [v2_ui_finish_pointer+2], ax
    mov [v2_ui_service_pointer+2], ax
%ifdef V2_EXTERNAL_ROM
    mov [v2_report_load_pointer+2], ax
%endif
    mov [v2_graphics_read_pointer+2], ax
    mov [v2_graphics_cleanup_pointer+2], ax
%ifdef V2_RUNTIME_CGA
    mov [v2_cga_program_pointer+2], ax
%endif
    call boot_critical_install
    call v2_host_break_install
    call v2_clock_native
    mov [v2_start_ticks], dx
    mov [v2_start_ticks+2], cx
    ; Release DOS's initial maximum allocation before requesting actual arenas.
    mov es, [v2_psp]
    mov bx, strict word V2_RESIDENT_PARAS
    mov ah, 4ah
    int 21h
    jc v2_native_failed
%ifdef V2_STARTUP_OVERLAP
    mov ax, cs
    add ax, strict word V2_STARTUP_PARAS
    mov [v2_command_pointer+2], ax
    mov [v2_fixed_load_pointer+2], ax
%endif
%ifdef V2_EXTERNAL_ROM
    mov [v2_rom_open_pointer+2], ax
    call far [v2_rom_open_pointer]
    jnc .rom_ready
    call v2_rom_close
    call v2_host_break_swap
    call boot_critical_restore
    mov dx, v2_rom_required
    mov ah, 9
    int 21h
    mov ax, 4c01h
    int 21h
.rom_ready:
%endif
    call far [v2_command_pointer]
    jc v2_native_failed
    or al, al
    jnz v2_cleanup
    push es
    xor ax, ax
    mov es, ax
    mov al, [es:449h]           ; outer DOS video mode before any guest changes
    mov [v2_host_initial_mode], al
    pop es
%ifdef V2_RUNTIME_CGA
    call v2_select_display_host
    jc v2_unsupported_display
%endif
%ifdef V2_BANKED_BACKING
%ifdef V2_MANY_BACKING_FILES
    ; DOS owns the expanded job file table. Allocate it before sizing frames.
    call v2_backing_prepare_handles
    jc v2_native_failed
%endif
%endif
%ifdef V2_TEMPLATE_TRANSLATION
    ; Only the explicit retained experiment owns the96KiB code arena.
    mov bx, 6144
    mov ah, 48h
    int 21h
    jc v2_native_failed
    mov [v2_cache_owner], ax
    call v2_tx_init
%endif
    mov bx, 0ffffh
    mov ah, 48h
    int 21h
    jnc v2_bad_query
    cmp ax, 8
    jne v2_native_failed
    mov [v2_largest_paras], bx
    cmp bx, 3*256+V2_DOS_HEADROOM_PARAS
    jb v2_insufficient
%if V2_DOS_HEADROOM_PARAS
    sub bx, V2_DOS_HEADROOM_PARAS
%endif
    xor bl, bl
    cmp bx, 128*256
    jbe .frame_size
    mov bx, 128*256
.frame_size:
    mov ax, bx
    mov al, ah
    xor ah, ah
    mov [v2_frame_count], ax
    mov ah, 48h
    int 21h
    jc v2_native_failed
    mov [v2_frames_owner], ax
    mov [v2_first_frame], ax
    call far [v2_fixed_load_pointer]
    jc v2_native_failed
%ifdef V2_STARTUP_OVERLAP
    call v2_discard_startup
%endif
    call far [v2_mouse_host_begin_pointer] ; reserve opaque state before guest frames fill
    jc v2_native_failed
    ; A single pathname from the actual PSP, no substituted guest image.
    mov es, [v2_psp]
    xor cx, cx
    mov cl, [es:80h]
    mov si, 81h
.spaces:
    cmp cx, 0
    je .hard_boot
    cmp byte [es:si], ' '
    jne .name
    inc si
    dec cx
    jmp .spaces
.name:
    cmp cx, 127
    ja v2_bad_input
    mov di, v2_input_name
.copy:
    mov al, [es:si]
    inc si
    cmp al, ' '
    je .terminated
    mov [di], al
    inc di
    loop .copy
.terminated:
    mov byte [di], 0
    mov dx, v2_input_name
    mov ax, 3d00h
    int 21h
    jc v2_native_failed
    mov [v2_input_handle], ax
    mov bx, ax
    xor cx, cx
    xor dx, dx
    mov ax, 4202h
    int 21h
    jc v2_native_failed
    call far [v2_media_describe_pointer]
    jc v2_native_failed
    mov [v2_sectors_per_track], al
    mov [v2_disk_last_cylinder], ah
    mov [v2_media_type], bl
.geometry:
    mov ax, [v2_input_handle]
    mov [v2_boot_handle], ax
    jmp .boot_read
.hard_boot:
    cmp byte [v2_hdd_count], 1
    jne v2_bad_input
    mov ax, [v2_hdd_handle]
    mov [v2_boot_handle], ax
    mov byte [v2_boot_drive], 80h
    ; Drive A remains installed while empty; boot selection follows media.
.boot_read:
    ; The boot sector read shares the fixed handle when booting drive 80h.
    ; Forget the previous guest's position before any reset boot seek.
    cmp byte [v2_boot_drive], 80h
    jne .boot_handle_ready
    mov byte [v2_fixed_position_valid], 0
.boot_handle_ready:
    mov bx, [v2_boot_handle]
    xor cx, cx
    xor dx, dx
    mov ax, 4200h
    int 21h
    jc v2_native_failed
    or ax, dx
    jnz v2_bad_input
    mov bx, [v2_boot_handle]
    mov dx, v2_boot_sector
    mov cx, 512
    mov ah, 3fh
    int 21h
    jc v2_native_failed
    cmp ax, 512
    jne v2_bad_input
    cmp word [v2_boot_sector+510], 0aa55h
    jne v2_bad_input
    cmp byte [v2_boot_drive], 80h
    jne .boot_sector_ready
    mov word [v2_fixed_file_position], 512
    mov word [v2_fixed_file_position+2], 0
    mov byte [v2_fixed_position_valid], 1
.boot_sector_ready:
    jmp .backing_first
.guest_reset:
    call v2_heartbeat_restore
    cmp word [v2_input_handle], 0ffffh
    je .reset_fixed
    mov ax, [v2_input_handle]
    mov byte [v2_boot_drive], 0
    jmp .reset_selected
.reset_fixed:
    cmp byte [v2_hdd_count], 1
    jne v2_bad_input
    mov ax, [v2_hdd_handle]
    mov byte [v2_boot_drive], 80h
.reset_selected:
    mov [v2_boot_handle], ax
    mov byte [v2_resetting], 1
    jmp .boot_read
.backing_first:
    cmp byte [v2_resetting], 0
    jne .guest_initialize
%ifdef V2_DEMAND_ROM
%ifndef V2_EXTERNAL_ROM
    call v2_rom_open
    jc v2_native_failed
%endif
%endif
    call v2_backing_create
    jc v2_native_failed
.guest_initialize:
    mov byte [v2_media_changed], 0
    call v2_memory_discard
    call v2_lazy_discard
    call v2_cpu_boot_state
    call v2_core_discard
    cmp word [v2_stop], V2_RUN
    jne .inventory_ready
    call v2_uart_bios_inventory
    jc v2_native_failed
.inventory_ready:
    cmp word [v2_stop], V2_RUN
    jne .timing_not_started
    mov ax, [v2_clock_previous]
    mov dx, [v2_clock_previous+2]
    mov [v2_guest_start_ticks], ax
    mov [v2_guest_start_ticks+2], dx
    mov word [v2_guest_timing_started], 1
%ifdef V2_STOP_AT_RETIRED
    call v2_measure_reset
%endif
.timing_not_started:
%ifdef V2_RUNTIME_CGA
    call v2_cga_cold_display
%endif
    ; Selected text-platform initial display, direct device aperture. W2's
    ; complete VGA state/UI ownership is not claimed by this text prototype.
    mov ax, 0b8h
.video:
    mov bx, ax
    mov bh, bl
    xor bl, bl
    mov es, bx
    call v2_initial_page
    inc ax
    cmp ax, 0bch
    jb .video
    cmp byte [v2_ui_installed], 0
    jne .execute
    call far [v2_ui_install_pointer]
    cmp byte [v2_host_break_requested], 0
    je .execute
    mov word [v2_stop], V2_HOST_BREAK_STOP
    jmp .check_host_break
.execute:
    call v2_step
.stopped:
    cmp word [v2_stop], V2_RUN
    je .execute
    cmp word [v2_stop], V2_GUEST_RESET
    je .guest_reset
    call v2_clock_account       ; reconcile even a nonretiring checked stop
    cmp word [v2_stop], V2_HALT
    jne .not_halted
    test word [v2_eflags], 0200h
    jz v2_cleanup              ; no NMI source in this machine
    ; HLT already retired. No guest instructions can run down a pacing
    ; budget here. Only an eligible, unmasked request releases the CPU.
    mov word [v2_stop], V2_RUN
    mov word [v2_clock_pace], 0
.halt_wait:
    call v2_pic_select
    jnc .wake
    call v2_clock_sample       ; includes keyboard, menu, PIT and reset
    cmp word [v2_stop], V2_RUN
    jne .stopped
    cmp word [v2_serial_active], 0 ; active and due are adjacent bytes
    je .halt_wait
    call v2_serial_poll
    cmp word [v2_stop], V2_RUN
    jne .stopped
    jmp .halt_wait
.wake:
    mov byte [v2_work_pending], 1
    jmp .execute               ; normal entry owns the PIC acknowledgement
.not_halted:
    cmp word [v2_stop], 20       ; actual W1 clean shutdown,not guest F10
    je v2_cleanup
%ifdef V2_STOP_AT_RETIRED
    cmp word [v2_stop], 22
    je v2_cleanup
%endif
    cmp word [v2_stop], V2_NATIVE_ERROR
    jne .check_host_break
    mov ax, [v2_native_error]    ; preserve the host provider's first error
    jmp v2_native_failed
.check_host_break:
    cmp word [v2_stop], V2_HOST_BREAK_STOP
    jne .guest_fault
    mov word [v2_exit_hint], v2_host_break_message
    mov word [v2_program_status], 1
    jmp v2_cleanup
.guest_fault:
    mov word [v2_program_status], 2
    jmp v2_cleanup
v2_bad_query:
    ; Unexpected success owns a real DOS block and must release it.
    mov [v2_frames_owner], ax
    mov ax, 0fe02h
    jmp v2_native_failed
%ifdef V2_RUNTIME_CGA
v2_unsupported_display:
    mov word [v2_exit_hint], v2_display_unsupported_message
%endif
v2_bad_input:
    mov ax, 0ff03h
    jmp v2_native_failed
v2_insufficient:
    mov ax, 8
v2_native_failed:
    mov [v2_program_error], ax
    mov word [v2_program_status], 1
v2_cleanup:
%ifdef V2_STARTUP_OVERLAP
    ; Also discard the startup image when argument parsing or setup failed.
    call v2_discard_startup
%endif
    mov ax, [v2_retired]
    mov dx, [v2_retired+2]
    call v2_memory_window_finish_cs_in
    cmp word [v2_guest_timing_started], 0
    je .timing_done
    call v2_clock_native
    sub dx, [v2_guest_start_ticks]
    sbb cx, [v2_guest_start_ticks+2]
    mov [v2_run_ticks], dx
    mov [v2_run_ticks+2], cx
.timing_done:
    call far [v2_graphics_cleanup_pointer]
    jnc .graphics_files_restored
    call v2_cleanup_failed
.graphics_files_restored:
    call far [v2_ui_finish_pointer]
    jnc .ui_restored
    call v2_cleanup_failed
.ui_restored:
    call v2_heartbeat_restore
    call far [v2_mouse_host_finish_pointer] ; restore driver while reserved frames still live
    jnc .mouse_restored
    call v2_cleanup_failed
.mouse_restored:
    cmp word [v2_program_status], 0
    je .host_video_restored
    cmp word [v2_guest_timing_started], 0
    je .host_video_restored
    cmp byte [v2_vga_graphics], 0
    jne .restore_host_video
%ifdef V2_RUNTIME_CGA
    test byte [v2_cga_mode], 2  ; direct CGA graphics can leave the BIOS BDA unchanged
    jnz .restore_host_video
%endif
    jmp short .host_video_restored
.restore_host_video:
    xor ax, ax
    mov al, [v2_host_initial_mode]
    int 10h
    push ss
    pop ds
    cld
.host_video_restored:
    call v2_backing_finish
    jnc .backing_restored
    call v2_cleanup_failed
.backing_restored:
%ifdef V2_DEMAND_ROM
    call v2_rom_close
    jnc .input
    call v2_cleanup_failed
%endif
.input:
    call far [v2_fixed_finish_pointer]
    jnc .primary
    call v2_cleanup_failed
.primary:
    mov bx, [v2_input_handle]
    cmp bx, 0ffffh
    je .frames
    mov ah, 3eh
    int 21h
    jc .input_failed
    mov word [v2_input_handle], 0ffffh
    jmp .frames
.input_failed:
    call v2_cleanup_failed
.frames:
    mov ax, [v2_frames_owner]
    or ax, ax
    jz .cache
    mov es, ax
    mov ah, 49h
    int 21h
    jc .frame_failed
    mov word [v2_frames_owner], 0
    jmp .cache
.frame_failed:
    call v2_cleanup_failed
.cache:
    mov ax, [v2_cache_owner]
    or ax, ax
    jz .restored
    mov es, ax
    mov ah, 49h
    int 21h
    jc .cache_failed
    mov word [v2_cache_owner], 0
    jmp .restored
.cache_failed:
    call v2_cleanup_failed
.restored:
    call v2_host_break_swap
    call boot_critical_restore
    call v2_clock_native
    sub dx, [v2_start_ticks]
    sbb cx, [v2_start_ticks+2]
    mov [v2_ticks], dx
    mov [v2_ticks+2], cx
    cld
    call v2_exit_summary
%ifdef V2_EXTERNAL_ROM
    call far [v2_report_load_pointer]
    jc .report_unavailable
%endif
    call v2_report_open
%ifdef V2_STOP_AT_RETIRED
    call v2_measure_report
%endif
    mov si, V2_REPORT_PTR(v2_report_fields)
.field:
    lodsw
    or ax, ax
    jz .exit
    mov dx, ax
    call v2_report_emit
    lodsw
    mov bx, ax
    lodsb
    cmp al, 1
    jne .wide
    xor ax, ax
    mov al, [bx]
    call v2_hex_word
    jmp .newline
.wide:
    cmp al, 4
    jne .word
    cmp bx, v2_retired
    jne .dword
    mov ax, [v2_retired_upper]
    or ax, ax
    jz .dword
    push bx
    call v2_hex_word
    pop bx
.dword:
    push bx
    mov ax, [bx+2]
    call v2_hex_word
    pop bx
.word:
    mov ax, [bx]
    call v2_hex_word
.newline:
    mov dx, v2_newline
    call v2_report_emit
    jmp .field
.exit:
    cmp word [v2_ui_refused], 0
    je .refusal_reported
    mov dx, V2_REPORT_PTR(v2_label_ui_refused)
    call v2_report_emit
    mov ax, [v2_ui_refused]
    call v2_hex_word
    mov dx, v2_newline
    call v2_report_emit
.refusal_reported:
    mov dx, V2_REPORT_PTR(v2_label_fetched)
    call v2_report_emit
    xor cx, cx
    mov cl, [v2_stop_bytes_read]
    cmp cx, 15
    jbe .fetched_count
    mov cx, 15
.fetched_count:
    mov si, v2_stop_bytes
    jcxz .fetched_done
.fetched:
    lodsb
    call v2_hex_byte
    loop .fetched
.fetched_done:
    mov dx, v2_newline
    call v2_report_emit
    mov dx, V2_REPORT_PTR(v2_label_byte_policy)
    call v2_report_emit
    test byte [v2_stop_byte_policy], 1
    jz .unavailable
    mov dx, V2_REPORT_PTR(v2_label_byte_modified)
    call v2_report_emit
.unavailable:
    test byte [v2_stop_byte_policy], 2
    jz .policy_done
    mov dx, V2_REPORT_PTR(v2_label_byte_unavailable)
    call v2_report_emit
.policy_done:
    call v2_report_finish
%ifdef V2_EXTERNAL_ROM
    jmp short .return_status
.report_unavailable:
    mov dx, v2_log_failed_message
    call v2_report_emit
.return_status:
%endif
    mov ax, [v2_program_status]
    mov ah, 4ch
    int 21h
v2_cleanup_failed:
    cmp word [v2_cleanup_error], 0
    jne .recorded
    mov [v2_cleanup_error], ax
.recorded:
    mov word [v2_program_status], 1
    ret
v2_hex_byte:
    xor ah, ah
    mov bx, ax
    and bx, 15
    mov dl, [v2_hex_digits+bx]
    mov [v2_hex_byte_buffer+1], dl
    shr ax, 1
    shr ax, 1
    shr ax, 1
    shr ax, 1
    mov bx, ax
    mov dl, [v2_hex_digits+bx]
    mov [v2_hex_byte_buffer], dl
    mov dx, v2_hex_byte_buffer
    jmp v2_report_emit
v2_hex_word:
    mov di, v2_hex_buffer+3
    mov cx, 4
.digit:
    mov bx, ax
    and bx, 15
    mov bl, [v2_hex_digits+bx]
    mov [di], bl
    dec di
    shr ax, 1
    shr ax, 1
    shr ax, 1
    shr ax, 1
    loop .digit
    mov dx, v2_hex_buffer
    jmp v2_report_emit

%ifdef V2_RUNTIME_CGA
%include "src/v2/cga_host.inc"
%endif
%include "src/v2/memory.inc"
%include "src/v2/provider.inc"
%include "src/v2/lazy.inc"
%include "src/v2/platform.inc"
%include "src/v2/state.inc"
%include "src/v2/core_pair.inc"
%include "src/v2/graphics_menu.inc"
%include "src/v2/fixed_disk.inc"
%include "src/v2/heartbeat.inc"
%include "src/v2/measurement.inc"
%ifdef V2_STARTUP_OVERLAP
section .data
v2_startup_live db 1
section .text
v2_discard_startup:
    cmp byte [v2_startup_live], 0
    je .done
    push ds
    pop es
    xor ax, ax
    mov di, v2_bss_begin
    mov cx, 2048
    cld
    rep stosw
    mov byte [v2_startup_live], 0
.done:
    ret
%endif
%include "src/v2/report.inc"
%include "src/boot3_critical.inc"
%include "src/v2/host_break.inc"
section .text
v2_code_end:
section .data
v2_metadata db 'V2MZ0001'
dw v2_start,v2_code_end,V2_DATA_PARAS,v2_data_end,v2_bss_begin,v2_stack_bottom,v2_stack_top
dw v2_arch_begin,v2_arch_end,v2_step,v2_retire,v2_stop,v2_native_error
dw v2_frame_count,v2_first_frame,v2_physical_frames,v2_frame_pages,v2_frame_dirty,v2_backing_valid
dw v2_clock_countdown,v2_clock_pending,v2_irq_inservice,v2_interrupt_shadow
v2_allocation_metadata db 'V2AL0001'
%ifdef V2_TEMPLATE_TRANSLATION
dw 6144
%else
dw 0
%endif
v2_headroom_metadata db 'V2HR0001'
dw V2_DOS_HEADROOM_PARAS
v2_hex_digits db '0123456789ABCDEF'
v2_hex_buffer db '0000$'
v2_hex_byte_buffer db '00$'
v2_newline db 13,10,'$'
%ifdef V2_EXTERNAL_ROM
%ifdef V2_RUNTIME_CGA
v2_display_unsupported_message db 'Unsupported display adapter. Select a CGA or VGA host and restart XT386.',13,10,'$'
%endif
v2_ui_legacy_owner dw 0        ; retained report field, no separate DOS block
%endif
%include "src/v2/report_fields.inc"
%ifdef V2_STARTUP_OVERLAP
section .startup
v2_startup_end:
section .data
%endif
%ifdef V2_STARTUP_OVERLAP
align 16, db 0
%endif
v2_data_end:
section .bss
; Includes earlier module BSS, all of it zeroed before the first CALL.
v2_bss_begin equ v2_maps_begin
%ifdef V2_RUNTIME_CGA
v2_host_cga resw 1
v2_cga_index resb 1
v2_cga_mode resb 1
v2_cga_color resb 1
v2_cga_crtc resb 16
%endif
v2_psp resw 1
%ifndef V2_DECODED_CACHE
v2_cache_owner resw 1
%endif
v2_frames_owner resw 1
v2_largest_paras resw 1
v2_host_last_tick resd 1
v2_start_ticks resd 1
v2_ticks resd 1
v2_guest_start_ticks resd 1
v2_run_ticks resd 1
v2_guest_timing_started resw 1
v2_host_initial_mode resb 1
v2_program_status resw 1
v2_program_error resw 1
v2_cleanup_error resw 1
v2_input_name resb 128
v2_boot_handle resw 1
v2_boot_drive resb 1
v2_resetting resb 1
resb ($-$$)&1
v2_stack_bottom:
resb 2048
v2_stack_top:

