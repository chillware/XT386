"""CPL3 denial through an untouched second directory and page table."""

import argparse
from itertools import product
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
    for error, instruction, access in ((7, 'mov [400123h],eax', 5), (5, 'mov eax,[400123h]', 3)):
        for directory, leaf in product((32, 0), repeat=2):
            pde = 0x12007 | directory
            pte = 0x18000 | leaf | access
            setup = f"""mov dword [10000h],11007h
    mov dword [10004h],{pde}
    mov dword [12000h],{pte}
    mov edi,11000h
    mov ecx,32
    mov eax,7
    cld
.page:
    stosd
    add eax,1000h
    loop .page
    mov eax,10000h
    mov cr3,eax
    mov eax,80000011h
    mov cr0,eax
    mov ax,23h
    mov ds,ax
    mov eax,12345678h"""
            name = f'pf-{error}-{directory}-{leaf}'
            source = BOOT.format(transition=TRANSITIONS['user'], instruction=instruction,
                                 setup=setup, vector=14, divisor=0)
            got = release.cold(assemble(args, name, source))
            ram = got['effective_RAM']
            assert got['state']['cr2'] == 0x400123
            assert struct.unpack_from('<II', ram, 0x5000) == (0x8fe8, 0x12345678)
            assert struct.unpack_from('<6I', ram, 0x8fe8) == (error, 0x7d00, 0x1b, 0x10002, 0x8800, 0x23)
            assert ram[0x18123:0x18127] == bytes(4)
            assert struct.unpack_from('<I', ram, 0x12000)[0] == pte
            assert struct.unpack_from('<I', ram, 0x10004)[0] == pde
            print('PASS', name, 'CR2, frame, registers, memory and A/D policy')


if __name__ == '__main__':
    main()
