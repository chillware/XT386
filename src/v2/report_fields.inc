; The diagnostic table is only used after the guest and its providers have
; stopped. Release builds reload it into the upper part of the disk buffer.
%ifdef V2_EXTERNAL_ROM
section .startup
db 'V2RP0001'
dw v2_report_end-v2_report_image
v2_report_image:
%endif
; Labels are separate from the packed walking table.
v2_label_status db 'STATUS=$'
v2_label_stop db 'STOP=$'
v2_label_error db 'DOSERR=$'
v2_label_cleanup db 'CLEANUPERR=$'
v2_label_mouse_merges db 'MOUSE_MERGES=$'
v2_label_frames db 'FRAME_COUNT=$'
%ifdef V2_RUNTIME_CGA
v2_label_display_host db 'DISPLAY_HOST=$'
%ifndef V2_EXTERNAL_ROM
v2_display_unsupported_message db 'Unsupported display adapter. Select a CGA or VGA host and restart XT386.',13,10,'$'
%endif
%endif
v2_label_largest db 'LARGEST_PARAS=$'
v2_label_backing_fills db 'RAM_BACKING_FILLS=$'
v2_label_dirty_spills db 'RAM_DIRTY_SPILLS=$'
v2_label_zero_fills db 'RAM_ZERO_FILLS=$'
v2_label_touched_pages db 'RAM_DISTINCT_PAGES=$'
v2_label_windows db 'RAM_WINDOWS=$'
v2_label_window_end db 'RAM_WINDOW_END=$'
v2_label_window_length db 'RAM_WINDOW_LENGTH=$'
v2_label_window_distinct db 'RAM_WINDOW_DISTINCT=$'
v2_label_window_total db 'RAM_WINDOW_DISTINCT_SUM=$'
v2_label_window_max db 'RAM_WINDOW_MAX=$'
v2_label_window_partial db 'RAM_PARTIAL_INSTRUCTIONS=$'
v2_label_window_partial_distinct db 'RAM_PARTIAL_DISTINCT=$'
v2_label_cache db 'CACHE_OWNER=$'
v2_label_owner db 'FRAME_OWNER=$'
v2_label_ui_owner db 'UI_OWNER=$'
%ifndef V2_EXTERNAL_ROM
v2_ui_legacy_owner dw 0        ; retained report field, no separate DOS block
%endif
v2_label_ui_hook db 'UI_HOOKED=$'
v2_label_ui_error db 'UI_LAST_ERROR=$'
v2_label_ui_refused db 'UI_REFUSED=$'
v2_label_scratch db 'SCRATCH_HANDLE=$'
v2_label_native db 'NATIVEERR=$'
v2_label_pit_reason db 'PIT_SOURCE_REASON=$'
v2_label_pit_host_flags db 'PIT_SOURCE_HOST_FLAGS=$'
v2_label_pit_deferred db 'PIT_SOURCE_DEFERRED=$'
v2_label_pit_defer_run db 'PIT_SOURCE_DEFER_RUN=$'
v2_label_pit_last_tick db 'PIT_SOURCE_LAST_BIOS_TICK=$'
v2_label_pit_last_mod db 'PIT_SOURCE_LAST_MOD=$'
v2_label_pit_accepted_tick db 'PIT_SOURCE_ACCEPTED_TICK=$'
v2_label_pit_accepted_phase db 'PIT_SOURCE_ACCEPTED_PHASE=$'
v2_label_retired db 'STEPS=$'
v2_label_ticks db 'TICKS=$'
v2_label_ip db 'EIP=$'
v2_label_flags db 'EFLAGS=$'
v2_label_fetched db 'FETCHED=$'
v2_label_byte_policy db 'FETCH_POLICY=REREAD_CURRENT',13,10,'$'
v2_label_byte_modified db 'FETCH_BYTES=re-read after modification',13,10,'$'
v2_label_byte_unavailable db 'FETCH_BYTES=unavailable resident bytes',13,10,'$'
v2_label_cs db 'CS=$'
v2_label_ss db 'SS=$'
v2_label_irq_count db 'IRQCOUNT=$'
v2_label_folded db 'FOLDED=$'
v2_label_due db 'CLOCKDUE=$'
v2_label_pace db 'IRQPACE=$'
v2_label_adapt_spacing db 'ADAPT_IRQ_SPACING=$'
v2_label_adapt_last db 'ADAPT_HANDLER_STEPS=$'
v2_label_adapt_samples db 'ADAPT_HANDLERS=$'
v2_label_adapt_saturated db 'ADAPT_SATURATED=$'
v2_label_irq_state db 'IRQSTATE=$'
v2_label_keyboard_phase db 'KEY_PHASE_DATA=$'
v2_label_keyboard_buffer db 'KEY_FULL_READ=$'
v2_label_keyboard_word db 'KEY_WORD=$'
v2_label_keyboard_frontier db 'KEY_FRONTIER=$'
v2_label_keyboard_irqs db 'KEY_IRQS=$'
v2_label_nmi db 'NMICTL=$'
v2_label_run_ticks db 'RUN_TICKS=$'
v2_label_heartbeats db 'HEARTBEATS=$'
v2_label_heartbeat_last db 'HEARTBEAT_RETIRED=$'
v2_label_heartbeat_rate db 'HEARTBEAT_IPS=$'
v2_label_regs db 'EAX=$', 'ECX=$', 'EDX=$', 'EBX=$', 'ESP=$', 'EBP=$', 'ESI=$', 'EDI=$'
v2_report_fields:
dw V2_REPORT_PTR(v2_label_status),v2_program_status
db 2
dw V2_REPORT_PTR(v2_label_stop),v2_stop
db 2
dw V2_REPORT_PTR(v2_label_error),v2_program_error
db 2
dw V2_REPORT_PTR(v2_label_cleanup),v2_cleanup_error
db 2
dw V2_REPORT_PTR(v2_label_mouse_merges),v2_mouse_merges
db 4
dw V2_REPORT_PTR(v2_label_largest),v2_largest_paras
db 2
dw V2_REPORT_PTR(v2_label_frames),v2_frame_count
db 2
%ifdef V2_RUNTIME_CGA
dw V2_REPORT_PTR(v2_label_display_host),v2_host_cga
db 2
%endif
dw V2_REPORT_PTR(v2_label_backing_fills),v2_backing_fills
db 4
dw V2_REPORT_PTR(v2_label_dirty_spills),v2_dirty_spills
db 4
dw V2_REPORT_PTR(v2_label_zero_fills),v2_zero_fills
db 4
dw V2_REPORT_PTR(v2_label_touched_pages),v2_touched_pages
db 4
dw V2_REPORT_PTR(v2_label_windows),v2_memory_window_completed
db 4
dw V2_REPORT_PTR(v2_label_window_end),v2_memory_window_last_end
db 4
dw V2_REPORT_PTR(v2_label_window_length),v2_memory_window_last_length
db 4
dw V2_REPORT_PTR(v2_label_window_distinct),v2_memory_window_last_distinct
db 2
dw V2_REPORT_PTR(v2_label_window_total),v2_memory_window_total_distinct
db 4
dw V2_REPORT_PTR(v2_label_window_max),v2_memory_window_maximum
db 2
dw V2_REPORT_PTR(v2_label_window_partial),v2_memory_window_partial_instructions
db 4
dw V2_REPORT_PTR(v2_label_window_partial_distinct),v2_memory_window_partial_distinct
db 2
dw V2_REPORT_PTR(v2_label_cache),v2_cache_owner
db 2
dw V2_REPORT_PTR(v2_label_owner),v2_frames_owner
db 2
dw V2_REPORT_PTR(v2_label_ui_owner),v2_ui_legacy_owner
db 2
dw V2_REPORT_PTR(v2_label_ui_hook),v2_ui_installed
db 2
dw V2_REPORT_PTR(v2_label_ui_error),v2_ui_last_error
db 2
dw V2_REPORT_PTR(v2_label_scratch),v2_backing_handle
db 2
dw V2_REPORT_PTR(v2_label_native),v2_native_error
db 2
dw V2_REPORT_PTR(v2_label_pit_reason),v2_pit_source_reason
db 1
dw V2_REPORT_PTR(v2_label_pit_host_flags),v2_pit_source_host_flags
db 2
dw V2_REPORT_PTR(v2_label_pit_deferred),v2_pit_source_deferred
db 4
dw V2_REPORT_PTR(v2_label_pit_defer_run),v2_pit_source_defer_run
db 2
dw V2_REPORT_PTR(v2_label_pit_last_tick),v2_pit_now_tick
db 4
dw V2_REPORT_PTR(v2_label_pit_last_mod),v2_pit_now_mod
db 2
dw V2_REPORT_PTR(v2_label_pit_accepted_tick),v2_pit_source_tick
db 4
dw V2_REPORT_PTR(v2_label_pit_accepted_phase),v2_pit_source_phase
db 2
dw V2_REPORT_PTR(v2_label_retired),v2_retired
db 4
dw V2_REPORT_PTR(v2_label_irq_count),v2_irq_acceptances
db 4
dw V2_REPORT_PTR(v2_label_folded),v2_clock_folded
db 4
dw V2_REPORT_PTR(v2_label_due),v2_clock_due
db 4
dw V2_REPORT_PTR(v2_label_pace),v2_clock_pace
db 2
dw V2_REPORT_PTR(v2_label_adapt_spacing),v2_clock_adapt_spacing
db 2
dw V2_REPORT_PTR(v2_label_adapt_last),v2_clock_adapt_last
db 4
dw V2_REPORT_PTR(v2_label_adapt_samples),v2_clock_adapt_samples
db 4
dw V2_REPORT_PTR(v2_label_adapt_saturated),v2_clock_adapt_saturated
db 4
dw V2_REPORT_PTR(v2_label_irq_state),v2_clock_pending
db 2
; Stop-only source state: retain the actual failed keyboard admission facts.
; These report fields neither sample the hot path nor change IRQ ownership.
dw V2_REPORT_PTR(v2_label_keyboard_phase),v2_keyboard_phase
db 2
dw V2_REPORT_PTR(v2_label_keyboard_buffer),v2_keyboard_output_full
db 2
dw V2_REPORT_PTR(v2_label_keyboard_word),v2_keyboard_word
db 2
dw V2_REPORT_PTR(v2_label_keyboard_frontier),v2_keyboard_frontier
db 2
dw V2_REPORT_PTR(v2_label_keyboard_irqs),v2_keyboard_irqs
db 4
dw V2_REPORT_PTR(v2_label_nmi),v2_nmi_raw
db 2
dw V2_REPORT_PTR(v2_label_run_ticks),v2_run_ticks
db 4
dw V2_REPORT_PTR(v2_label_ticks),v2_ticks
db 4
dw V2_REPORT_PTR(v2_label_heartbeats),v2_heartbeat_updates
db 4
dw V2_REPORT_PTR(v2_label_heartbeat_last),v2_heartbeat_last
db 4
dw V2_REPORT_PTR(v2_label_heartbeat_rate),v2_heartbeat_rate
db 4
dw V2_REPORT_PTR(v2_label_ip),v2_eip
db 4
dw V2_REPORT_PTR(v2_label_flags),v2_eflags
db 4
dw V2_REPORT_PTR(v2_label_cs),v2_segments+2
db 2
dw V2_REPORT_PTR(v2_label_ss),v2_segments+4
db 2
%assign I 0
%rep 8
dw V2_REPORT_PTR(v2_label_regs+I*5),v2_regs+I*4
db 4
%assign I I+1
%endrep
dw 0
%ifdef V2_EXTERNAL_ROM
times ($-v2_report_image) % 2 db 0
v2_report_end:
section .data
%endif
