"""Check the CGA host's unbound pages through CPU and disk write routes."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from common import ROOT
from v2_cga_ports_fixture import CgaPorts
from v2_harness import run
from v2_hosted_pit_clock import HostedPitClock


MARKER = 0x51C6A040
PREFIX = '''cpu 386
bits 16
org 7c00h
    cli
    xor ax,ax
    mov ss,ax
    mov sp,7b00h
    mov ds,ax
    cld
'''


def probe(address):
    return f'''    mov edi,{address:#x}
    mov byte [es:edi],12h
    cmp byte [es:edi],0ffh
    jne failed
    mov word [es:edi],3456h
    cmp word [es:edi],0ffffh
    jne failed
    mov dword [es:edi],789abcdeh
    cmp dword [es:edi],-1
    jne failed
    inc byte [es:edi]
    cmp byte [es:edi],0ffh
    jne failed
    mov eax,11223344h
    mov ecx,2
    rep stosd
    test ecx,ecx
    jne failed
    cmp edi,{address + 8:#x}
    jne failed
    sub edi,8
    cmp dword [es:edi],-1
    jne failed
    cmp dword [es:edi+4],-1
    jne failed
    mov esi,copy_source
    mov ecx,2
    rep movsd
    test ecx,ecx
    jne failed
    cmp edi,{address + 8:#x}
    jne failed
    cmp esi,copy_source+8
    jne failed
    cmp dword [es:edi-8],-1
    jne failed
    cmp dword [es:edi-4],-1
    jne failed
'''


ENTER = '''    lgdt [gdtr]
    mov eax,11h
    mov cr0,eax
    jmp dword 8:entry
'''
FLAT = '''bits 32
entry:
    mov ax,10h
    mov ds,ax
    mov ss,ax
    mov es,ax
    mov esp,7b00h
'''
PAGING = '''    mov dword [3000h],4003h
    mov edi,4000h
    mov ecx,1024
    mov eax,3
.page:
    stosd
    add eax,1000h
    loop .page
    mov dword [4400h],0a0003h
    mov dword [4404h],0b7003h
    mov eax,3000h
    mov cr3,eax
    mov eax,cr0
    or eax,80000000h
    mov cr0,eax
'''
V86 = '''    mov dword [3204h],7000h
    mov dword [3208h],10h
    mov ax,18h
    ltr ax
    mov eax,gp_handler
    or eax,80000h
    mov [3068h],eax
    mov dword [306ch],8e00h
    lidt [idtr]
    push dword 0
    push dword 0
    push dword 0
    push dword 0a000h
    push dword 0
    push dword 7b00h
    push dword 23002h
    push dword 0
    push dword virtual
    iretd
gp_handler:
    cmp dword [esp],0
    jne .unexpected
    cmp dword [esp+4],halt_opcode
    jne .unexpected
    hlt
.unexpected:
    xor eax,eax
    ud2
idtr: dw 6fh
      dd 3000h
bits 16
virtual:
'''
TABLE16 = 'dq 0,00009a000000ffffh,000092000000ffffh,0000920a0000ffffh'
TABLE32 = 'dq 0,00cf9a000000ffffh,00cf92000000ffffh'
SECTOR_READ = '''    mov ax,9f00h
    mov es,ax
    mov bx,0f00h
    xor dx,dx
    mov cx,2
    mov ax,0201h
    int 13h
    jc failed
    cmp ah,0
    jne failed
    mov di,0f00h
    mov al,5ah
    mov cx,256
    repe scasb
    jne failed
    mov ax,0a000h
    mov es,ax
    xor di,di
    mov al,0ffh
    mov cx,256
    repe scasb
    jne failed
    mov bx,0fe0h
    xor dx,dx
    mov cx,2
    mov ax,0201h
    int 13h
    jc failed
    cmp ah,0
    jne failed
    mov di,bx
    mov al,0ffh
    mov cx,512
    repe scasb
    jne failed
'''


def source(body, table):
    return PREFIX + body + f'''    mov eax,{MARKER:#x}
halt_opcode:
    hlt
failed:
    xor eax,eax
    ud2
copy_source: dd 0cfcf1234h,0ab205678h
align 8, db 0
table: {table}
gdtr: dw $-table-1
      dd table
times 510-($-$$) db 0
dw 0aa55h
'''


def cases():
    real = '    mov ax,0a000h\n    mov es,ax\n' + probe(0xFFF)
    real += '    mov ax,0b000h\n    mov es,ax\n' + probe(0xC00)
    protected16 = ENTER + '''entry:
    mov ax,10h
    mov ds,ax
    mov ss,ax
    mov ax,18h
    mov es,ax
''' + probe(0xFFF).replace('[es:edi', '[es:di')
    yield 'real', source(real, 'dq 0')
    yield 'protected16', source(protected16, TABLE16)
    yield 'flat32', source(ENTER + FLAT + probe(0xA0FFF).replace('[es:', '['), TABLE32)
    yield 'paged32', source(ENTER + FLAT + PAGING + probe(0x100FFF).replace('[es:', '['), TABLE32)
    yield 'v86', source(ENTER + FLAT + V86 + probe(0xFFF), TABLE32 + ',0000890032000067h')
    yield 'int13', source(SECTOR_READ, 'dq 0')
    yield 'int13-fixed', source(SECTOR_READ.replace('xor dx,dx', 'mov dx,80h'), 'dq 0')


def check(executable, out, name, assembly):
    program = out / (name + '.asm')
    sector = program.with_suffix('.bin')
    program.write_text(assembly, encoding='ascii')
    subprocess.run([str(ROOT / 'tools/nasm-2.16.03/nasm.exe'), '-f', 'bin', '-o', str(sector),
                    str(program)], check=True, timeout=10)
    boot = sector.read_bytes()
    assert len(boot) == 512
    image = boot + bytes([0x5A]) * 512 + bytes(737280 - 1024)
    files = {'XT386.CFG': b'RAM_MB=8\r\n'}
    if name == 'int13-fixed':
        fixed = image + bytes(8 * 1024 ** 2 - len(image))
        files['XT386.CFG'] += b'HDD0=DISK.HDD\r\nHDD0_CHS=128,4,32\r\n'
        files['DISK.HDD'] = fixed
    clock = HostedPitClock(57_669, 0, 100 * 65_536)
    device = CgaPorts(clock_ns=lambda: clock.nanoseconds(device.retired()))
    allocations = []
    result = run(executable, image, host_video_device=device,
                 host_pit_clock=lambda *_: clock.stamp(device.retired()),
                 command_tail=b'' if name == 'int13-fixed' else None,
                 extra_files=files, profile_budget=True,
                 writable_files=('DISK.HDD',) if name == 'int13-fixed' else (),
                 observer=lambda _u, _pc, _size, layout: allocations.append(layout['DOS_allocation']),
                 observer_points=('start',),
                 outer_frame_paragraphs=0x6500, compact_outer_layout=True,
                 seconds=25, native_guard=80_000_000)
    (out / (name + '-report.txt')).write_text(result['report'], encoding='ascii')
    row = {key: result[key] for key in ('state', 'stop', 'native_error', 'exit_code', 'native_completed')}
    row['hosted_PIT_clock'] = dict(vars(clock), rate_denominator=257)
    if name == 'int13-fixed':
        row['fixed_io'] = result['file_io']['DISK.HDD']
    (out / (name + '-result.json')).write_text(json.dumps(row, indent=2) + '\n', encoding='utf-8')
    assert result['native_completed'] and result['state']['registers'][0] == MARKER, row
    assert len(allocations) == 1
    assert result['stop'] == 1 and result['exit_code'] == 0 and result['state']['CPL'] == 0, row
    assert 'DISPLAY_HOST=0001' in result['report'] and 'FRAME_COUNT=0064' in result['report']
    assert result['input_unchanged'] and not result['handles'] and not result['allocations']
    if name == 'int13-fixed':
        assert row['fixed_io']['read'] == 3 * 512 and row['fixed_io']['write'] == 0
        assert result['extra_files']['DISK.HDD'] == fixed
    print('PASS CGA open bus', name, flush=True)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    executable = args.exe.read_bytes()
    checks = {name: check(executable, args.out, name, assembly) for name, assembly in cases()}
    receipt = dict(complete=True, executable_SHA256=sha256(executable).hexdigest(), checks=checks)
    (args.out / 'result.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
