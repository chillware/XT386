"""Cold protected-mode exception frames from a public boot sector."""

import argparse
from pathlib import Path
import struct

from test_v2_release_differential import Release
from test_v2_exception_frames import BOOT, TRANSITIONS, assemble


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('exe', 'rom', 'nasm', 'out'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None)
    args = parser.parse_args()
    args.out.mkdir()
    release = Release(args)
    failures = []
    for vector, instruction, setup, error in (
            (12, 'mov ax,[bp]', 'mov ebp,0ffffh', 0),
            (13, 'mov ds,ax', 'mov ax,38h', 0x38),
            (11, 'mov ds,ax', 'mov ax,30h', 0x30),
            (12, 'mov ss,ax', 'mov ax,30h', 0x30),
            (7, 'db 0dbh,0e3h', 'mov eax,15h\n    mov cr0,eax', None),
            (7, 'wait', 'mov eax,1bh\n    mov cr0,eax', None),
            (10, 'int 11', 'mov word [1008h],38h', 0x38)):
        modes = ['user'] if vector == 10 else ['kernel', 'user', 'vm'] if vector == 7 else ['kernel']
        if error == 0:
            modes = ['vm']
        for mode in modes:
            name = f'{mode}-{vector}-{instruction.split()[0]}'
            source = BOOT.format(transition=TRANSITIONS[mode], instruction=instruction,
                                 divisor=0, vector=vector, setup=setup)
            if error == 0:
                name += '-ss-limit'
            elif vector in (11, 12):
                source = source.replace('gdtr: dw 47', 'dq 00cf12000000ffffh\ngdtr: dw 55')
            if vector == 10:
                # Bad SS0 on a ring transition. Deliver #TS at the same CPL.
                source = source.replace('dw handler,8', 'dw handler,1bh')
                source = source.replace('idt_end:', 'dw finish,8,0ee00h,0\nidt_end:')
                source = source.replace('    cli\n    hlt', '    mov word [ss:1008h],10h\n    int 11\nfinish: cli\n    hlt')
            try:
                got = release.cold(assemble(args, name, source))
            except RuntimeError as exc:
                failures.append((name, str(exc)))
                continue
            if error == 0:
                assert got['GP_delivery']['count'] == 1 and got['GP_delivery']['depth'] == 0
            ram = got['effective_RAM']
            stack = struct.unpack_from('<I', ram, 0x5000)[0]
            expected = [] if error is None else [error]
            expected += [0x7d00, {'kernel': 8, 'user': 0x1b, 'vm': 0}[mode],
                         0x30002 if mode == 'vm' else 0x10002]
            if mode != 'kernel' and vector != 10:
                expected.extend([0x8800, 0x23 if mode == 'user' else 0])
            if mode == 'vm':
                expected.extend([0] * 4)
            assert stack == (0x8800 if vector == 10 else 0x9000) - len(expected) * 4, (name, hex(stack))
            frame = struct.unpack_from('<' + 'I' * len(expected), ram, stack)
            assert list(frame) == expected, (name, frame, expected)
            print('PASS', name, 'fault frame and error code')
    assert not failures, failures


if __name__ == '__main__':
    main()
