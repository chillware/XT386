"""Cold paged VGA string fixtures with literal bus writes and state comparison."""

import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path

from build_v2 import layout
from common import ROOT
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_ES
from v2_code_map import code_symbols
from v2_harness import run
from v2_vga_ports_fixture import VgaPorts


INVALID_OPCODE = b'\x0f\x0b'


def sector_source(body, base=0, limit=0xffff):
    desc = struct.pack('<HHBBBB', limit, base & 65535, base >> 16, 0x92, 0x40, 0)
    return f'''cpu 386
bits 16
org 7c00h
cli
xor ax,ax
mov ds,ax
mov es,ax
mov word [5000h],2211h
mov dword [5100h],44332211h
mov dword [5104h],88776655h
mov dword [5108h],0ccbbaa99h
mov dword [0c000h],0d003h
mov dword [0d014h],05003h
mov dword [0d01ch],07003h
mov dword [0d024h],0a0003h
mov dword [0d028h],0a1003h
lgdt [gdtr]
mov eax,0c000h
mov cr3,eax
mov eax,80000011h
mov cr0,eax
jmp dword 8:protected
bits 32
protected:
mov ax,10h
mov ds,ax
mov ss,ax
mov ax,18h
mov es,ax
cld
{body}
hlt
gdt:
dq 0,00409a000000ffffh,004092000000ffffh
db {','.join(str(b) for b in desc)}
gdtr: dw 31
dd gdt
times 510-($-$$) db 0
dw 0aa55h
'''


def extended_source(mode, body, rights=7):
    if mode == 'real':
        setup = '''
mov ax,0a000h
mov es,ax
'''
    else:
        frame = ('''
push dword 0
push dword 0
push dword 0
push dword 0
push dword 0
push dword 7000h
push dword 20002h
push dword 0
''' if mode == 'v86' else '''
push dword 23h
push dword 7000h
push dword 2
push dword 1bh
''')
        setup = f'''
xor ax,ax
mov ds,ax
mov word [5000h],2211h
mov word [5002h],4433h
mov word [5004h],6655h
mov word [5006h],8877h
mov dword [0c000h],0d007h
mov dword [0d014h],05007h
mov dword [0d018h],06003h
mov dword [0d01ch],07007h
mov dword [0d024h],0a0000h+{rights}
lgdt [gdtr]
lidt [empty_idtr]
mov eax,0c000h
mov cr3,eax
mov eax,80000011h
mov cr0,eax
jmp dword 8:kernel
bits 32
kernel:
mov ax,10h
mov ss,ax
mov ds,ax
mov esp,7000h
; Prime an already-dirty translation with the actual supervisor rights.
mov byte [9000h],5ah
{frame}
push dword user
iretd
bits 16
user:
'''
        if mode == 'pm16':
            setup += '''
mov ax,23h
mov ds,ax
mov es,ax
'''
    # The protected fixture has an empty IDT. Trap at a known instruction
    # boundary after the final store, even when HLT is privileged.
    end = 'hlt' if mode == 'real' else 'db ' + ','.join(map(str, INVALID_OPCODE))
    return f'''cpu 386
bits 16
org 7c00h
cli
{setup}
cld
{body}
{end}
gdt: dq 0,00409a000000ffffh,004092000000ffffh,0000fa000000ffffh,0000f2000000ffffh
gdtr: dw 39
dd gdt
empty_idtr: dw 0
dd 0
times 510-($-$$) db 0
dw 0aa55h
'''


def main():
    parser = argparse.ArgumentParser()
    for name in ('before', 'after', 'rom', 'out'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--extended-modes', action='store_true',
                        help='Compare a CPL0-paged baseline with VGA writes in additional modes')
    parser.add_argument('--scalar-stores', action='store_true',
                        help='Compare checked plain stores with the fast write-only aperture')
    args = parser.parse_args()
    args.out.mkdir(exist_ok=False)
    rom = args.rom.read_bytes()
    exes = [args.before.read_bytes(), args.after.read_bytes()]
    boards = [code_symbols(p.with_name('native.map').read_text(),layout(exe[32:]))
              for p,exe in zip((args.before,args.after),exes)]
    results = dict(complete=False, builds=[hashlib.sha256(b).hexdigest() for b in exes], cases=[])
    def save():
        (args.out/'result.json').write_text(json.dumps(results, indent=2)+'\n')

    cases = [
        ('stosb', 'mov edi,9010h\nmov ecx,5\nmov eax,12h\nrep stosb', 0, 0xffff,
         [(0xa0010+i, 0x12) for i in range(5)], 0x9015, 0),
        ('stosw-page-boundary', 'mov edi,9ffch\nmov ecx,5\nmov eax,3412h\nrep stosw', 0, 0xffff,
         [(0xa0ffc+i, b) for i,b in enumerate(bytes.fromhex('1234')*5)], 0xa006, 0),
        ('movsb', 'mov esi,5100h\nmov edi,9010h\nmov ecx,8\nrep movsb', 0, 0xffff,
         [(0xa0010+i, 0x11*(i+1)) for i in range(8)], 0x9018, 0x5108),
        ('movsd-reverse', 'mov esi,5108h\nmov edi,9018h\nmov ecx,3\nstd\nrep movsd', 0, 0xffff,
         [(0xa0010+j+i, 0x11*(j+i+1)) for j in (8,4,0) for i in range(4)], 0x900c, 0x50fc),
        ('clipped-segment', 'mov edi,0\nmov ecx,5\nmov eax,12h\nrep stosb', 0x9010, 4,
         [(0xa0010+i, 0x12) for i in range(5)], 5, 0),
        ('stosd-crossed-element', 'mov edi,9ffeh\nmov ecx,4\nmov eax,44332211h\nrep stosd', 0, 0xffff,
         [(0xa0ffe+i, b) for i,b in enumerate(bytes.fromhex('11223344')*4)], 0xa00e, 0),
    ]
    save()
    trials = [(name, sector_source(body,base,limit), expected_writes, edi, esi, 1, True)
              for name,body,base,limit,expected_writes,edi,esi in cases]
    if args.extended_modes:
        trials = [
            ('real-stosw', extended_source('real','mov di,10h\nmov cx,4\nmov ax,3412h\nrep stosw'),
             [(0xa0010+i, b) for i,b in enumerate(bytes.fromhex('1234')*4)], 0x18, 0, 1, True),
            ('pm16-stosw', extended_source('pm16','mov di,9010h\nmov cx,4\nmov ax,3412h\nrep stosw'),
             [(0xa0000,0x5a)] + [(0xa0010+i,b) for i,b in enumerate(bytes.fromhex('1234')*4)],
             0x9018, 0, 5, True),
            ('v86-movsw', extended_source('v86','mov di,9010h\nmov si,5000h\nmov cx,4\nrep movsw'),
             [(0xa0000,0x5a)] + [(0xa0010+i,b) for i,b in enumerate(bytes.fromhex('1122334455667788'))],
             0x9018, 0x5008, 5, True),
            ('pm16-supervisor-denied', extended_source('pm16','mov di,9010h\nmov cx,4\nrep stosb',3),
             [(0xa0000,0x5a)], 0x9010, 0, None, False),
            ('v86-readonly-denied', extended_source('v86','mov di,9010h\nmov cx,4\nrep stosb',5),
             [(0xa0000,0x5a)], 0x9010, 0, None, False),
        ]
    if args.scalar_stores:
        warm = 'mov byte [es:0],5ah\n'
        trials = [
            ('real-mov', extended_source('real',warm+'mov ax,3412h\nmov [es:10h],ax'),
             [(0xa0000,0x5a),(0xa0010,0x12),(0xa0011,0x34)], 0, 0, 1, True),
            ('real-stos', extended_source('real',warm+'mov di,10h\nmov ax,3412h\nstosw'),
             [(0xa0000,0x5a),(0xa0010,0x12),(0xa0011,0x34)], 0x12, 0, 1, True),
            ('real-cross-page', extended_source('real',warm+'mov word [es:0fffh],3412h'),
             [(0xa0000,0x5a),(0xa0fff,0x12),(0xa1000,0x34)],0,0,1,False),
            ('pm16-mov', extended_source('pm16','mov word [9010h],3412h'),
             [(0xa0000,0x5a),(0xa0010,0x12),(0xa0011,0x34)],0,0,5,True),
            ('v86-stos', extended_source('v86','mov di,9010h\nmov ax,3412h\nstosw'),
             [(0xa0000,0x5a),(0xa0010,0x12),(0xa0011,0x34)],0x9012,0,5,True),
            ('flat32-mov', sector_source('mov byte [9000h],5ah\nmov dword [9010h],44332211h')
             .replace('00409a000000ffffh','00cf9a000000ffffh')
             .replace('004092000000ffffh','00cf92000000ffffh'),
             [(0xa0000,0x5a),(0xa0010,0x11),(0xa0011,0x22),(0xa0012,0x33),(0xa0013,0x44)],0,0,1,True),
            ('real-read', extended_source('real',warm+'mov al,[es:10h]'),[(0xa0000,0x5a)],0,0,1,False),
            ('real-rmw', extended_source('real',warm+'mov al,12h\nxchg [es:10h],al'),
             [(0xa0000,0x5a),(0xa0010,0x12)],0,0,1,False),
        ]
    for name, source, expected_writes, edi, esi, stop, optimized in trials:
        src=args.out/(name+'.asm'); dst=args.out/(name+'.bin')
        src.write_text(source)
        subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'), '-f', 'bin', '-o', str(dst), str(src)],
                       cwd=ROOT, timeout=10, check=True, capture_output=True)
        sector=dst.read_bytes()
        states=[]
        for exe, symbols in zip(exes, boards):
            device=VgaPorts(planar=True)
            device.gc[6]=5;device.gc[5]=0;device.seq[4]=6;device.seq[2]=15
            writes=[]
            def bus(kind,address,size,value):
                if kind=='MEM_WRITE':
                    for i in range(size):
                        if 0xa0000<=address+i<0xb0000:
                            writes.append((address+i,(value>>(8*i))&255))
            device.access_observer=bus
            chunks=[]
            def observer(machine,pc,size,unused,read_backing=None):
                def finished(machine,where,width,unused):
                    chunks.append((machine.reg_read(UC_X86_REG_ES), where))
                for label, site in symbols.items():
                    observed = (label=='v2_video_store_pointer.admitted' if args.scalar_stores
                                else label.endswith('repeat_bulk.written'))
                    if observed:
                        at=0x10100+site['PC']
                        machine.hook_add(UC_HOOK_CODE,finished,begin=at,end=at)
            cold=owned_removable_firmware(initial(sector,rom,9))
            g=run(exe,sector.ljust(737280,b'\0'),initial_RAM=cold,host_clock=lambda:0,
                  seconds=10,native_guard=12000000,host_video_device=device,retain_incomplete=True,
                  observer=observer,observer_points=('start',))
            row=dict(stop=g['stop'],exit=g['exit_code'],writes=writes,state=g['state'],
                     diagnostic=g['protected_diagnostic'],video_chunks=chunks)
            results['cases'].append(dict(name=name,actual=row));save()
            if stop is not None:
                assert g['stop']==stop and g['exit_code']==(0 if stop==1 else 2),(name,row)
                if stop == 5:
                    assert g['protected_diagnostic']['vector']==6,(name,row)
                    assert g['state']['cr2']==0 and g['state']['EIP']==0x7c00+sector.index(INVALID_OPCODE),(name,row)
            else:
                assert g['state']['cr2']==0x9010 and g['protected_diagnostic']['vector']==14,(name,row)
            assert writes==expected_writes,(name,writes,expected_writes)
            regs=g['state']['registers']
            assert (regs[1],regs[7],regs[6])==(0 if stop is not None else 4,edi,esi),(name,regs)
            for at,b in writes:
                off=(at-0xa0000)*4
                assert device.vram[off:off+4]==bytes([b])*4,(name,at,b)
            assert device.planar_reads==int(name in ('real-read','real-rmw')),name
            assert bool(chunks)==(exe is exes[1] and optimized),(name,chunks)
            if not args.scalar_stores:
                assert all(0xa000<=frame<0xc000 for frame,_ in chunks),(name,chunks)
            states.append((g['state'],g['effective_RAM'],g['scratch'],bytes(device.vram),bytes(device.latch),
                           g['pending'],g['ISR'],g['shadow']))
        assert states[0]==states[1],name
    results['complete']=True;save()
    print(f'{len(trials)} VGA bus and planar-state fixtures passed')


if __name__=='__main__':
    main()
