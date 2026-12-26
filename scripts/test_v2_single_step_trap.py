"""Single step must trap after the instruction following POPF or IRET."""

import argparse
from pathlib import Path
import struct

from test_v2_exception_frames import BOOT, TRANSITIONS, assemble
from test_v2_release_differential import Release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('exe', 'rom', 'nasm', 'out'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None)
    args = parser.parse_args()
    args.out.mkdir()
    release = Release(args)
    real = """cpu 386
bits 16
org 7c00h
    cli
    xor ax,ax
    mov ds,ax
    mov ss,ax
    mov sp,9000h
    mov word [4],handler
    mov word [6],ax
    push 102h
times 3fh-($-$$) db 90h
    popf
    nop
    hlt
handler:
    mov bp,sp
    mov ax,[bp]
    mov dx,[bp+4]
    mov [5000h],ax
    mov [5002h],dx
    pushf
    pop word [5004h]
    inc byte [5006h]
    cmp ax,7c41h
    je done
    iret
done: hlt
times 510-($-$$) db 0
dw 0aa55h
"""
    ram = release.cold(assemble(args, 'real', real))['effective_RAM']
    assert struct.unpack_from('<HHHB', ram, 0x5000) == (0x7c41, 0x102, 2, 1)
    print('PASS real POPF, one trap, live TF clear')
    for mode, transition in TRANSITIONS.items():
        setup = ''
        if mode == 'kernel':
            setup = 'push 102h'
            transition = 'times 0ffh-($-$$) db 90h\n    popfd'
        elif mode == 'vm':
            transition = transition.replace('20002h', '20102h')
        else:
            transition = transition.replace('push 2\n', 'push 102h\n')
        source = BOOT.format(transition=transition, instruction='nop',
                             divisor=1, vector=1, setup=setup)
        source = source.replace('handler:', '''handler:
    mov eax,dr6
    pushfd
    pop dword [ss:500ch]''')
        ram = release.cold(assemble(args, mode, source))['effective_RAM']
        sp, dr6, _, live = struct.unpack_from('<4I', ram, 0x5000)
        ip, cs, flags = struct.unpack_from('<3I', ram, sp)
        assert (ip, cs, flags) == (0x7d01, {'kernel': 8, 'user': 27, 'vm': 0}[mode],
                                   0x20102 if mode == 'vm' else 0x102), (mode, ip, cs, flags)
        assert dr6 & 0x4000 and not live & 0x100, (mode, dr6, live)
        print('PASS', mode, 'post-instruction #DB, DR6.BS and live flags')


if __name__ == '__main__':
    main()
