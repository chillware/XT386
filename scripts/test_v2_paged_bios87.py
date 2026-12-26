"""Cold V86 BIOS 87h table mappings, including split and rejected spans."""
import argparse
from pathlib import Path
import struct
import subprocess
import time

from build_v2 import NASM
from test_v2_release_differential import Release, boot_sector
from test_v2_upper_memory import move_table
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def sector(out, offset, leaf, base):
    # Use the original INT 15h ROM stub. The V86 return frame is at 0000:8800.
    code = f"""bits 16
org 7c00h
cli
mov ax,0ffffh
mov es,ax
mov si,table
mov di,{0x2010 + offset}
mov cx,{8 if offset else 24}
rep movsw
%if {offset}
    mov di,4010h
    mov cx,16
    rep movsw
%endif
mov dword [9000h],0a007h
mov dword [0a000h+7*4],7007h
mov dword [0a000h+8*4],8007h
mov dword [0a000h+0ffh*4],0ff007h
mov dword [0a000h+{base >> 12}*4],{0x102007 if offset else leaf}
%if {offset}
    mov dword [0a000h+{(base >> 12)+1}*4],{leaf}
%endif
mov word [8800h],returned
mov word [8802h],0
mov word [8804h],3002h
lgdt [gdtr]
lidt [idtr]
mov eax,9000h
mov cr3,eax
mov eax,80000011h
mov cr0,eax
jmp 8:protected
protected:
mov ax,10h
mov ss,ax
mov sp,frame
mov eax,8700h
mov cx,1
mov si,{offset}
iretd
frame: dd 0fe40h,0f000h,23002h,8800h,0,{base >> 4},0,0,0
gdtr: dw 23
dd gdt
idtr: dw 0
dd 0
gdt: dq 0,00009a000000ffffh,000092000000ffffh
table: db {','.join(map(str,move_table(0x7c00,0x130000)))}
returned: db 0fh,0bh
"""
    source = out / 'program.asm'
    source.write_text(code, encoding='ascii')
    binary = out / 'program.bin'
    subprocess.run([NASM, '-f', 'bin', '-o', binary, source], check=True, timeout=10)
    return boot_sector(binary.read_bytes()), 0x7c00 + binary.stat().st_size - 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--rom', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--deadline-epoch', type=float, required=True)
    parser.set_defaults(map=None, nasm=NASM)
    args = parser.parse_args()
    release = Release(args)
    args.out.mkdir()
    for name, offset, leaf, base, success in [
        ('high', 0, 0x102007, 0xd0000, True),
        ('split', 0xff0, 0x104007, 0xd0000, True),
        ('low-rom', 0, 0xfe007, 0x50000, False),
        ('split-readonly', 0xff0, 0x104005, 0xd0000, None),
        ('split-absent', 0xff0, 0, 0xd0000, None),
        ('split-rom', 0xff0, 0xff007, 0xd0000, False),
    ]:
        out = args.out / name
        out.mkdir()
        boot, return_ip = sector(out, offset, leaf, base)
        cold = owned_removable_firmware(initial(boot, release.rom, 18))
        left = release.deadline - time.time()
        assert left > 0
        g = run(release.executable, boot.ljust(1474560, b'\0'), initial_RAM=cold,
                extra_files={r'C:\TOOLS\GLABIOS.ROM': release.rom}, host_clock=lambda: 0,
                seconds=min(left, 15), native_guard=20000000)
        state, ram = g['state'], g['effective_RAM']
        (out / 'report.txt').write_text(g['report'])
        print(name, g['stop'], hex(state['EIP']), hex(state['registers'][0]), hex(state['EFLAGS']))
        assert state['CPL'] == 3 and state['A20'] == 1, state
        if success is None:
            # Empty IDT. A failed page fault delivery ends in shutdown.
            assert g['stop'] == 5 and state['cr2'] == base+4096, state
            assert state['EIP'] == 0xfe40 and state['registers'][0] == 0x8700
            assert not ram[0xa000+4*((base >> 12)+1)] & 0x40
        else:
            assert state['EIP'] == return_ip
            assert state['registers'][0] == (0 if success else 0x200)
            assert state['EFLAGS'] & 0x41 == (0x40 if success else 1)
        assert ram[0x130000:0x130002] == (boot[:2] if success else bytes(2))
        first = 0x102000 + offset
        actual = ram[first:first+16] + ram[0x104000:0x104020] if offset else ram[first:first+48]
        expected = bytearray(move_table(0x7c00,0x130000))
        if success:
            expected[8:16] = struct.pack('<HIBB', 0xffff, base+offset, 0, 0)
            expected[21] = expected[29] = 0x93
            expected[32:48] = bytes.fromhex('ffff00000f9b0000ffff000000930000')
            for page in range(base >> 12, ((base+offset+47) >> 12)+1):
                assert ram[0xa000+4*page] & 0x60 == 0x60
        assert actual == expected, (actual.hex(),expected.hex())


if __name__ == '__main__':
    main()
