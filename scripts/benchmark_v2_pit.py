import struct

PIT_HZ = 1193182
HOST_HZ = 16000000
DAY_TICKS = 0x1800B0
UNROLL = 24

FORMS = (
    ('empty', '', 0),
    ('MOV-r16-imm', 'mov ax,1234h', 1),
    ('MOV-r16-r16', 'mov ax,bx', 1),
    ('ADD-r16-r16', 'add ax,dx', 1),
    ('SUB-r16-r16', 'sub ax,dx', 1),
    ('AND-r16-r16', 'and ax,bx', 1),
    ('OR-r16-r16', 'or ax,bx', 1),
    ('XOR-r16-r16', 'xor ax,dx', 1),
    ('CMP-r16-r16', 'cmp ax,bx', 1),
    ('TEST-r16-r16', 'test ax,bx', 1),
    ('INC-r16', 'inc ax', 1),
    ('DEC-r16', 'dec ax', 1),
    ('SHL-r16-1', 'shl ax,1', 1),
    ('NOP', 'nop', 1),
    ('MOV-r16-m16', 'mov ax,[si]', 1),
    ('MOV-m16-r16', 'mov [di],ax', 1),
    ('ADD-r16-m16', 'add ax,[si]', 1),
    ('ADD-m16-r16', 'add [di],ax', 1),
    ('CMP-m16-r16', 'cmp [di],ax', 1),
    ('MOV-m16-imm', 'mov word [di],1234h', 1),
    ('INC-m16', 'inc word [di]', 1),
    ('PUSH-POP-r16', 'push ax\npop ax', 2),
    ('CALL-RET-near', 'call near subroutine', 2),
    ('JMP-short', 'jmp short $+2', 1),
    ('JZ-not-taken', 'jz short $+2', 1),
    ('JNZ-taken', 'jnz short $+2', 1),
    ('MOV-r8-imm', 'mov al,34h', 1),
    ('MOV-r8-m8', 'mov al,[si]', 1),
    ('MOV-m8-r8', 'mov [di],al', 1),
    ('MOV-sreg-r16', 'mov ds,ax', 1),
    ('PUSH-POP-sreg', 'push ds\npop ds', 2),
)

def source(form, iterations):
    name, operation, count = form
    assert form in FORMS and 1 <= iterations <= 65535
    # One resident code page, non-alias data/stack pages, no IRQs or input.
    # Entry is the normal cold disk boot, no injected CPU/RAM snapshot.
    return f'''cpu 386
bits 16
org 7c00h
cli
xor ax,ax
mov ss,ax
mov sp,7000h
mov ax,2000h
mov ds,ax
mov es,ax
mov bx,1234h
mov dx,1
mov si,100h
mov di,200h
mov word [si],1234h
mov word [di],5678h
mov cx,{iterations}
or ax,ax
again:
%rep {UNROLL}
{operation}
%endrep
dec cx
jz short done
jmp near again
done: hlt
subroutine: ret
times 510-($-$$) db 0
dw 0aa55h
'''

def expected_retired(form, iterations):
    # 15 setup instructions; N*(24*body+DEC+JZ), N-1 JMPs, HLT.
    return 15 + iterations * (UNROLL * form[2] + 3)

def stamp(raw):
    if len(raw) != 12 or raw[:4] != b'PIT0':
        raise ValueError('Incomplete actual PIT0 sample')
    ticks, counter, flags = struct.unpack('<IHH', raw[4:])
    if not 0 <= ticks < DAY_TICKS:
        raise ValueError('BIOS tick count outside one day')
    return dict(BDA_ticks=ticks, PIT0_latched_count=counter, entry_FLAGS=flags)

def elapsed(before, after):
    """Conservative interval, assuming unchanged standard BIOS PIT mode3.

    Mode3 counts by two and has two indistinguishable half-periods. An IRQ0
    can also be pending while the atomic sample sees the previous BDA tick.
    Thus phase is [-65536,+65536] around the estimate for a difference, plus
    a small explicit latch/read skew allowance; don't invent phase precision.
    """
    a, b = stamp(before), stamp(after)
    ticks = (b['BDA_ticks'] - a['BDA_ticks']) % DAY_TICKS
    if ticks >= DAY_TICKS // 2:
        raise ValueError('Ambiguous day interval')
    phase = lambda s: ((65536 - s['PIT0_latched_count']) & 65535) // 2
    estimate = ticks * 65536 + phase(b) - phase(a)
    # Up to one unobserved IRQ plus one half-cycle per endpoint; interval
    # difference uncertainty is conservatively two complete PIT periods.
    uncertainty = 2 * 65536 + 256
    return dict(PIT_counts_estimate=estimate,
                PIT_counts_min=max(0, estimate-uncertainty),
                PIT_counts_max=estimate+uncertainty,
                host_clocks_estimate=estimate*HOST_HZ/PIT_HZ,
                host_clocks_uncertainty=uncertainty*HOST_HZ/PIT_HZ,
                qualification='Outer BIOS standard mode3 assumed; raw samples retained. Two-PIT-period plus256-count bound covers phase/pendingIRQ/latch skew. Includes outer EXEC/setup/report/file IO,not just guest loop. No IRQ cleared or PIT reprogrammed.')
