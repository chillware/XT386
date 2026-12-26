; Owned F000:FE00 CD-F3 ABI, not an Intel INT-F3 shortcut at arbitrary code.
; File-backed floppy reads and verification. Writes remain protected.
; Real/owned reflectedVM service. The guest23byte stub updates savedCF and executes
; ordinary IRET. No native frame/IP/SP edits, pending/ISR clear or guest patch.
; Source I/O precedes frame preparation; no fallible call inside guest copy.
section .text
%ifndef V2_SHARED_DATA_ONLY
; The preflight/source/prepare sequence has already completed. Frame 0
; denotes an open-bus span. Advance through the buffer without a store or
; dirty mark for that span. Both floppy and fixed reads use this publication.
%macro V2_DISK_PUBLISH_BUFFER 0
    mov si, v2_disk_buffer
    mov di, [v2_disk_address]
    and di, 0fffh
    mov cx, [v2_disk_first_count]
    cld
    cmp word [v2_disk_first_frame], 0
    jne %%first_present
    add si, cx
    jmp %%next
%%first_present:
    mov es, [v2_disk_first_frame]
    rep movsb
%%next:
    mov cx, [v2_disk_complete]
    sub cx, [v2_disk_first_count]
    jz %%mark_first
    cmp word [v2_disk_last_frame], 0
    je %%mark_first
    mov es, [v2_disk_last_frame]
    xor di, di
    rep movsb
    mov ax, [v2_disk_last]
    mov dx, [v2_disk_last+2]
    call v2_operand_written
%%mark_first:
    cmp word [v2_disk_first_frame], 0
    je %%done
    mov es, [v2_disk_first_frame]
    mov ax, [v2_disk_first]
    mov dx, [v2_disk_first+2]
    call v2_operand_written
%%done:
%endmacro

v2_bios_disk:
    cmp byte [v2_disk_active], 0
    jne .ownership
    test word [v2_cr0], 1
    jnz .vm
    test word [v2_cr0+2], 8000h
    jnz .frontier
    test word [v2_eflags+2], 0fffeh ; RF clears only at successful retirement
    jnz .frontier
    test word [v2_eflags], 100h
    jnz .frontier
    jmp .length_check
.vm:
    mov ax, [v2_eflags+2]
    and ax, 0fffeh
    cmp ax, 2
    jne .frontier
    cmp byte [v2_cpl], 3
    jne .frontier
    test word [v2_eflags], 100h ; exact owned escape,any IOPL;TF remains closed
    jne .frontier
.length_check:
    mov bx, bp
    sub bx, [v2_instruction_start]
    cmp bx, 2
    jne .frontier
    mov byte [v2_disk_active], 1
    mov word [v2_disk_status_address], 441h
%ifdef MZ_LAYOUT_ENABLED
    ; Only the native MZ loader owns configured file-backed fixed drives.
    ; Bare CPU helper fixtures keep their existing floppy-only inventory.
    cmp byte [v2_hdd_count], 0
    je .legacy_drive
    cmp byte [v2_regs+8], 80h
    jae v2_bios_fixed_disk
.legacy_drive:
    cmp byte [v2_regs+8], 0
    jne .missing
    cmp byte [v2_regs+1], 1
    je .status
    call far [v2_floppy_service_pointer]
    jc .native_error
    cmp byte [v2_fixed_action], 0
    je .returned
%endif
    cmp byte [v2_regs+8], 0
    jne .missing
    mov al, [v2_regs+1]
    or al, al
    jz .success
    cmp al, 1
    je .status
    cmp al, 6
    jae .missing
    cmp al, 2
    je .validate
%ifdef MZ_LAYOUT_ENABLED
    cmp al, 4
    je .validate
%endif
    jmp .frontier
.status:
    mov ax, [v2_disk_status_address]
    xor dx, dx
    xor bx, bx
    call v2_translate_linear
    jc .native_error
    call v2_resolve_ram
    jc .native_error
    mov al, [es:si]
    mov ah, al
    mov [v2_regs], ax           ; selected AH1 returns AL=AH=status
    and word [v2_eflags], 0fffeh
    or al, al
    jz .returned
    or word [v2_eflags], 1
    jmp .returned
.missing:
    mov al, 1
    call v2_disk_status_store
    jc .native_error
    mov byte [v2_regs+1], 1
    or word [v2_eflags], 1
    jmp .returned
.validate:
    xor ax, ax
    mov al, [v2_regs]
    cmp al, 1
    jb .invalid_count
    cmp al, [v2_sectors_per_track]
    ja .invalid_count
    mov cl, 9
.length:
    shl ax, 1
    dec cl
    jnz .length
    mov [v2_disk_left], ax
    cmp byte [v2_regs+9], 1
    ja .invalid_sector
    xor ax, ax
    mov al, [v2_regs+4]
    and ax, 0c0h
    shl ax, 1
    shl ax, 1
    mov al, [v2_regs+5]
    xor bx, bx
    mov bl, [v2_disk_last_cylinder]
    cmp ax, bx
    ja .invalid_sector
    shl ax, 1
    xor bx, bx
    mov bl, [v2_regs+9]
    add ax, bx
    mov bx, ax
    shl ax, 1
    shl ax, 1
    shl ax, 1
    add ax, bx                 ; (C*2+H)*9, no native DIV/MUL
    cmp byte [v2_sectors_per_track], 18
    jne .other_track
    shl ax, 1
    jmp .track
.other_track:
%ifdef MZ_LAYOUT_ENABLED
    cmp byte [v2_sectors_per_track], 21
    jne .standard_track
    mov ax, 21
    mul bx                    ; DMF: at most 159 * 21 sectors
    jmp .track
.standard_track:
    cmp byte [v2_sectors_per_track], 15
    jne .track
    mov ax, bx
%rep 4
    shl ax, 1
%endrep
    sub ax, bx                ; (C*2+H)*15 for1.2MiB media
%endif
.track:
    xor bx, bx
    mov bl, [v2_regs+4]
    and bl, 3fh
    cmp bl, 1
    jb .invalid_sector
    xor cx, cx
    mov cl, [v2_regs]
    add cx, bx
    dec cx
    cmp cl, [v2_sectors_per_track]
    ja .invalid_sector         ; no head/track crossing in selected profile
    dec bx
    add ax, bx
    mov dx, ax
    mov cl, 7
.seek_high:
    shr dx, 1
    dec cl
    jnz .seek_high
    mov [v2_disk_offset+2], dx
    mov cl, 9
.seek_low:
    shl ax, 1
    dec cl
    jnz .seek_low
    mov [v2_disk_offset], ax
%ifdef MZ_LAYOUT_ENABLED
    cmp byte [v2_regs+1], 4
    je .verify
%endif
    ; Check the full ES:BX range before source I/O. The explicit file-copy
    ; backend translates the buffer page by page without DMA wrapping.
    mov ax, [v2_regs+12]
    xor dx, dx
    add ax, [v2_disk_left]
    adc dx, 0
    sub ax, 1
    sbb dx, 0
    cmp dx, [v2_segment_limits+2]
    ja .invalid_buffer
    jb .segment
    cmp ax, [v2_segment_limits]
    ja .invalid_buffer
.segment:
    mov ax, [v2_regs+12]
    xor dx, dx
    add ax, [v2_segment_bases]
    adc dx, [v2_segment_bases+2]
    jc .frontier
    mov [v2_disk_address], ax
    mov [v2_disk_address+2], dx
    ; A high linear buffer may be an ordinary physical RAM mapping.
    ; Keep the conventional real-mode fast path and check every other page.
    add ax, [v2_disk_left]
    adc dx, 0
    jc .frontier
    cmp dx, 0ah
    jae .bus_preflight
    test word [v2_cr0], 1
    jz .begin_read
.bus_preflight:
    call v2_disk_preflight       ; all USER write permissions before source I/O
    jc .native_error
.begin_read:
    call v2_scalar_clear         ; one request boundary, never per host call
    mov byte [v2_floppy_seeked], 0
.next:
    ; Several complete sectors may share one destination page. A sector
    ; that itself crosses a page retains the checked split copy below.
    mov ax, [v2_disk_address]
    and ax, 0fffh
    neg ax
    add ax, 4096
    and ax, 0fe00h
    jnz .batch_limit
    mov ax, 512
.batch_limit:
    cmp ax, [v2_disk_left]
    jbe .batch_ready
    mov ax, [v2_disk_left]
.batch_ready:
    mov [v2_disk_io_count], ax
.source:
    call v2_disk_source
    jc .native_error
    and ax, 0fe00h             ; only complete sectors on a CF0 short read
    mov [v2_disk_complete], ax
    or ax, ax
    jz .short
    cmp word [v2_disk_direct_frame], 0
    jne .advanced              ; full sectors already in the resident page
    call v2_disk_prepare
    jc .native_error
    V2_DISK_PUBLISH_BUFFER
.advanced:
    mov ax, [v2_disk_complete]
    add [v2_disk_address], ax
    adc word [v2_disk_address+2], 0
    add [v2_disk_offset], ax
    adc word [v2_disk_offset+2], 0
    sub [v2_disk_left], ax
    cmp ax, [v2_disk_io_count]
    jne .short
    cmp word [v2_disk_left], 0
    je .success
    jmp .next
.invalid_buffer:
    mov al, 9
    jmp .verify_error
.invalid_count:
    mov al, 1
    jmp .verify_error
.invalid_sector:
    mov al, 4
.verify_error:
%ifdef MZ_LAYOUT_ENABLED
    cmp byte [v2_regs+1], 2
    jne .store_error
    mov byte [v2_regs], 0        ; rejected before transferring any sector
.store_error:
    call v2_disk_status_store
    jc .native_error
    mov al, [v2_disk_status]
    mov byte [v2_regs+1], al
    or word [v2_eflags], 1
    jmp .returned
.verify:
    ; Raw image verification is an extent check. The mounted format has
    ; no per-sector checksum or magnetic error status to inspect.
%else
    jmp .frontier
%endif
.success:
    xor al, al
    call v2_disk_status_store
    jc .native_error
    mov byte [v2_regs+1], 0
    and word [v2_eflags], 0fffeh
.returned:
    mov byte [v2_disk_active], 0
    jmp v2_retire              ; private instruction, guest stub still runs
.short:
    mov ax, 0ff02h
.native_error:
    mov byte [v2_disk_active], 0
    cmp word [v2_stop], V2_RUN
    jne .stopped                ; preserve an actual paging/domain first cause
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
.stopped:
    jmp v2_step_return
.ownership:
    mov ax, 0fe02h
    mov [v2_native_error], ax
    mov word [v2_stop], V2_NATIVE_ERROR
    jmp v2_step_return          ; preserve an already-active owner
.frontier:
    mov byte [v2_disk_active], 0
    jmp v2_mode_frontier

; Source read through the actual admitted read-only outerDOS handle. Returned
; CF1 is native error/no transferable count; CF0/AX may be short. Device buffer
; partial bytes remain, never a fake whole-sector guest commit.
v2_disk_source:
    cmp byte [v2_provider_active], 0
    jne .ownership
    cmp word [v2_input_handle], 0ffffh
    je .ownership
    cmp byte [v2_floppy_seeked], 0
    jne .positioned
    mov bx, [v2_input_handle]
    mov cx, [v2_disk_offset+2]
    mov dx, [v2_disk_offset]
    mov ax, 4200h
    mov byte [v2_provider_active], 1
    int 21h
    mov byte [v2_provider_active], 0
    cld
    jc .done
    cmp ax, [v2_disk_offset]
    jne .mismatch
    cmp dx, [v2_disk_offset+2]
    jne .mismatch
    mov byte [v2_floppy_seeked], 1
.positioned:
    mov bx, [v2_input_handle]
    jmp v2_disk_read_batch
.done:
    ret
.mismatch:
    mov ax, 0ff02h
    stc
    ret
.ownership:
    mov ax, 0fe02h
    stc
    ret

; BX is the already positioned outer file. Direct reads are only for an
; ordinary, nonpaged, resident destination entirely inside one page. The
; existing disk buffer holds its old bytes, permitting the same complete
; sector publication on short reads and no guest changes on DOS errors.
v2_disk_read_batch:
    mov word [v2_disk_direct_frame], 0
    cmp byte [v2_provider_active], 0
    jne .read_owner
    test word [v2_cr0+2], 8000h
    jnz .scratch
    push bx
    mov ax, [v2_disk_address]
    mov dx, [v2_disk_address+2]
    call v2_map_physical
    jc .no_frame
    cmp dx, 0ah
    jb .ordinary
    cmp dx, 10h
    jb .no_frame
.ordinary:
    mov si, ax
    and si, 0fffh
    mov cx, [v2_disk_io_count]
    add cx, si
    cmp cx, 4096
    ja .no_frame
    call v2_physical_lookup
    jc .no_frame
    mov [v2_disk_direct_frame], es
    mov [v2_disk_direct_offset], si
    mov [v2_disk_direct_physical], ax
    mov [v2_disk_direct_physical+2], dx
    mov cx, [v2_disk_io_count]
    shr cx, 1
    mov di, v2_disk_buffer
    push ds
    push es
    push ds
    pop es
    pop ds
    cld
    rep movsw                   ; preserve original bytes, not future data
    pop ds
    pop bx
    mov dx, [v2_disk_direct_offset]
    mov cx, [v2_disk_io_count]
    mov ah, 3fh
    push ds
    mov byte [v2_provider_active], 1
    mov ds, [v2_disk_direct_frame]
    int 21h
    pop ds
    mov byte [v2_provider_active], 0
    cld
    jc .restore_all
    cmp ax, [v2_disk_io_count]
    ja .bad_count
    mov cx, ax
    and cx, 0fe00h
    clc
    jmp .restore_tail
.bad_count:
    mov ax, 0ff02h
.restore_all:
    xor cx, cx
    stc
.restore_tail:
    pushf
    push ax
    push cx
    mov si, v2_disk_buffer
    add si, cx
    mov di, [v2_disk_direct_offset]
    add di, cx
    mov es, [v2_disk_direct_frame]
    neg cx
    add cx, [v2_disk_io_count]
    shr cx, 1
    rep movsw
    pop cx
    jcxz .read_done
    mov ax, [v2_disk_direct_physical]
    mov dx, [v2_disk_direct_physical+2]
    call v2_operand_written
.read_done:
    pop ax
    popf
    ret
.no_frame:
    pop bx
.scratch:
    mov cx, [v2_disk_io_count]
    mov dx, v2_disk_buffer
    mov ah, 3fh
    mov byte [v2_provider_active], 1
    int 21h
    mov byte [v2_provider_active], 0
    cld
    jc .read_failed
    cmp ax, [v2_disk_io_count]
    ja .scratch_count
    clc
.read_failed:
    ret
.scratch_count:
    mov ax, 0ff02h
    stc
    ret
.read_owner:
    mov ax, 0fe02h
    stc
    ret

; One or two destination pages, after source I/O. The last allocating call
; precedes both pointer lookups. Never pin, retain a stale pointer or allocate
; between the first and last copied byte.
v2_disk_prepare:
    mov ax, [v2_disk_address]
    mov dx, [v2_disk_address+2]
    add ax, [v2_disk_complete]
    adc dx, 0
    sub ax, 1
    sbb dx, 0
    call v2_disk_bus_write
    jc .done
    mov [v2_disk_last], ax
    mov [v2_disk_last+2], dx
    mov bx, [v2_disk_address]
    and bx, 0fffh
    neg bx
    add bx, 4096
    cmp bx, [v2_disk_complete]
    jbe .length
    mov bx, [v2_disk_complete]
.length:
    mov [v2_disk_first_count], bx
    mov ax, [v2_disk_address]
    mov dx, [v2_disk_address+2]
    call v2_disk_bus_write
    jc .done
    mov [v2_disk_first], ax
    mov [v2_disk_first+2], dx
    call .resolve_destination
    jc .done
    mov ax, [v2_disk_complete]
    cmp ax, [v2_disk_first_count]
    je .first
    mov ax, [v2_disk_last]
    mov dx, [v2_disk_last+2]
    call .resolve_destination
    jc .done
    mov ax, [v2_disk_first]
    mov dx, [v2_disk_first+2]
    call .resolve_destination
    jc .done
.first:
    mov ax, [v2_disk_first]
    mov dx, [v2_disk_first+2]
    call .lookup_destination
    jc .ownership
    mov [v2_disk_first_frame], es
    mov ax, [v2_disk_complete]
    cmp ax, [v2_disk_first_count]
    je .done
    mov ax, [v2_disk_last]
    mov dx, [v2_disk_last+2]
    call .lookup_destination
    jc .ownership
    mov [v2_disk_last_frame], es
.done:
    ret
.ownership:
    mov ax, 0fe02h
    stc
    ret
.resolve_destination:
    call v2_operand_rom
    jz .skip_resolve
    jmp v2_resolve_ram
.skip_resolve:
    clc
    ret
.lookup_destination:
    call v2_operand_rom
    jz .unattached
    jmp v2_physical_lookup
.unattached:
    push ax
    xor ax, ax
    mov es, ax
    pop ax
    ret

; Selected BDA last-floppy-status byte. No dirty store for an identical byte.
v2_disk_status_store:
    mov [v2_disk_status], al
    mov ax, [v2_disk_status_address]
    xor dx, dx
    xor bx, bx
    call v2_translate_linear
    jc .done
    call v2_resolve_ram
    jc .done
    mov al, [v2_disk_status]
    cmp [es:si], al
    je .unchanged
    mov ax, [v2_disk_status_address]
    xor dx, dx
    call v2_disk_bus_write
    jc .done
    call v2_operand_rom
    jz .unchanged
    mov [v2_disk_first], ax
    mov [v2_disk_first+2], dx
    call v2_resolve_ram
    jc .done
    mov al, [v2_disk_status]
    mov [es:si], al
    mov ax, [v2_disk_first]
    mov dx, [v2_disk_first+2]
    call v2_operand_written
.unchanged:
    clc
.done:
    ret
%endif ; single careful-firmware body,complex caller re-decodes before entry

%ifndef V2_CHECKED_COPY
section .data
v2_input_handle dw 0ffffh      ; loader owns open/close; reset retains binding
v2_disk_last_cylinder db 79
v2_disk_status_address dw 441h
%endif ; shared native data
%ifndef V2_CHECKED_COPY
section .bss
v2_disk_active resb 1
v2_disk_status resb 1
v2_disk_left resw 1
v2_disk_io_count resw 1
v2_disk_direct_frame resw 1
v2_disk_direct_offset resw 1
v2_disk_direct_physical resd 1
v2_floppy_seeked resb 1
v2_disk_complete resw 1
v2_disk_first_count resw 1
v2_disk_address resd 1
v2_disk_offset resd 1
v2_disk_last resd 1
v2_disk_first resd 1            ; mapped physical copy identity,not linear progress
v2_disk_probe resd 1            ; cold preflight cursor,not CPU span staging
v2_disk_first_frame resw 1
v2_disk_last_frame resw 1
; Config and boot finish before guest entry. Disk services hold disk_active
; until the complete transfer or failure. The modal host UI borrows it only
; at a guest boundary, and its outer DOS media actions do not use this buffer.
v2_disk_buffer resb 4096
%endif ; shared native data
