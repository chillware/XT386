"""Shared guest cases, expected states and firmware checks."""
import time
START = time.monotonic()
import argparse
import gzip
import hashlib
import json
import struct
import subprocess
from pathlib import Path
from common import ROOT
from test_bios_post import initial, owned_firmware as legacy_owned_firmware
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR, UC_HOOK_CODE
from unicorn.x86_const import *

BASE, FRAMES = 0x10000, 0x40000
SHA = lambda b: hashlib.sha256(b).hexdigest()
def expect_real_fault(cpu, ram):
    """Real-mode exception with a 16-bit stack and the default POST vector."""
    sp = (cpu['registers'][4] - 6) & 0xffff
    cpu['registers'][4] = (cpu['registers'][4] & 0xffff0000) | sp
    struct.pack_into('<3H', ram, cpu['bases'][2]+sp, cpu['EIP'], cpu['segments'][1], cpu['EFLAGS'] & 0xffff)
    cpu['EFLAGS'] &= ~0x300
    cpu['segments'][1] = 0xf000
    cpu['bases'][1] = 0xf0000
    cpu['EIP'] = 0xffd0


def owned_firmware(e):
    return legacy_owned_firmware(e,memory_entry=True)
NAMES = ('boot discard lazy core step arch sector first count stop error '
         'countdown physical tags dirty valid pending isr shadow window end code_pages decoded_length event_phase IRQ_count IRQ_failure clock_prev clock_due pace credit covered folded work queue rep_loop disk_handle disk_active provider_active kbc_command kbc_pending kbc_full kbc_response kbc_last kbc_output b87_active b87_done b87_left pic_read pm_vector pm_error pm_reason bss_begin bss_end nmi refill link_init').split()
DATA_FRONTIERS=(('LEA-register-excluded','fa8dc0f4','8dc0'),
                ('MOVZX-word-to-word-excluded','fa0fb7c0f4','0fb7'),
                ('MOVSX-word-to-word-excluded','fa0fbfc0f4','0fbf'))



def gp_readback(body,read):
    if body.count(b'V2GF0001')!=1:return None
    at=struct.unpack_from('<H',body,body.index(b'V2GF0001')+8)[0]
    v=struct.unpack('<I7H',read(at,18))
    return dict(zip(('count','depth','primary_vector','primary_error','secondary_vector','secondary_error','nested_class','first_length'),v))


def diagnostic_readback(body,read):
    if body.count(b'V2DG0001')!=1:return None
    count,policy=struct.unpack_from('<2H',body,body.index(b'V2DG0001')+8)
    return dict(bytes_read=read(count,1)[0],policy=read(policy,1)[0],source='current resident memory, no consumed-byte provenance')


def fetch_window_cases():
    rows=[]
    def add(name,ins,regs=None,ip=None,retired=None,changes=None,refills=1,stop=1,decoded='f4',segments=None):
        code=bytes.fromhex(''.join(ins));e=literal(regs,flags=2,ip=ip if ip is not None else 0x7c00+len(code),retired=retired if retired is not None else len(ins))
        if segments:
            for ordinal,value in segments.items():e['segments'][ordinal]=value;e['bases'][ordinal]=value*16
        rows.append(('fetch-window-'+name,code.hex(),e,changes or{},{},dict(refills=refills,stop=stop,decoded=decoded)))
    add('sequential',['fa']+['90']*20+['b83412','f4'],[0x1234,0,0,0,0x7c00,0,0,0])
    add('taken-LOOP',['fa','b90200','90','e2fd','f4'],retired=7,refills=2)
    ins=['fa','90','90','c606000002','b001','f4'];target=0x7c00+sum(len(bytes.fromhex(x))for x in ins[:-2])+1;ins[3]='c606'+target.to_bytes(2,'little').hex()+'02'
    add('SMC-prefetched',ins,[2,0,0,0,0x7c00,0,0,0],changes={target:b'\x02'},refills=2)
    ins=['fa','b8c007','8ec0','26c606000002','b001','f4'];target=0x7c00+sum(len(bytes.fromhex(x))for x in ins[:-2])+1;ins[3]='26c606'+(target-0x7c00).to_bytes(2,'little').hex()+'02'
    add('SMC-physical-alias',ins,[0x702,0,0,0,0x7c00,0,0,0],changes={target:b'\x02'},refills=2,segments={0:0x7c0})
    add('cross-page-prefix',['fa','b866f4','a3ff0f','e9f593'],[0xf466,0,0,0,0x7c00,0,0,0],ip=0x1001,retired=5,changes={0xfff:b'\x66\xf4'},refills=3,decoded='66f4')
    # JMP displacement is from7c0a tofffe, 83f4 modulo16bits.
    add('CS-limit',['fa','b866b8','a3feff','e9f483'],[0xb866,0,0,0,0x7c00,0,0,0],ip=0xfffe,retired=4,changes={0xfffe:b'\x66\xb8'},refills=3,stop=2,decoded='66b8')
    add('fifteen-prefix-limit',['fa','90','66'*15+'f4'],ip=0x7c02,retired=2,refills=2,stop=2,decoded='66'*15)
    return rows


def literal(regs=None, flags=2, ip=0x7c02, retired=2):
    r = [0, 0, 0, 0, 0x7c00, 0, 0, 0] if regs is None else list(regs)
    return dict(registers=r, segments=[0]*6, bases=[0]*6, limits=[65535]*6,
                access=[0x93, 0x9b, 0x93, 0x93, 0x93, 0x93], attributes=[1]*6,
                tables=[[65535, 0], [1023, 0]], cr0=0x10, cr2=0, cr3=0,
                EIP=ip, EFLAGS=flags, retired=retired, A20=1, CPL=0)


def paging_readback(body,read):
    """Stop-only native metadata; no observer on the guest hot path."""
    if body.count(b'V2PG0001')!=1:return None
    offsets=struct.unpack_from('<14H',body,body.index(b'V2PG0001')+8)
    names=('linear','walk_linear','PDE','PTE','PDE_address','PTE_address','intent','reason','stage','walks')
    state={n:int.from_bytes(read(at,w),'little')for n,at,w in zip(names,offsets,(4,4,4,4,4,4,1,2,1,4))}
    arrays=[struct.unpack('<2048H',read(at,4096))for at in offsets[10:]]
    state['TLB']=[dict(slot=i,linear_page=(arrays[1][i]<<4)|(i&15),physical_page=p&2047,user=bool(p&0x800),writable=bool(p&0x1000),dirty_set=bool(p&0x2000),frame=arrays[0][i],table_page=arrays[3][i])for i,p in enumerate(arrays[2])if p&0x4000]
    assert all((e['linear_page']&2047)==e['slot']for e in state['TLB'])
    return state


def system_readback(body,read):
    """Actual visible/hidden caches; metadata is never used to execute a guest."""
    if body.count(b'V2TS0001')!=1:return None
    offsets=struct.unpack_from('<2H',body,body.index(b'V2TS0001')+8)
    def cache(at):
        b=read(at,13)
        return list(struct.unpack('<HII3B',b))
    return dict(TR=cache(offsets[0]),LDTR=cache(offsets[1]))


def keyboard_event_readback(body,read):
    """Stop-only state of the owned BIOS-word adapter, not an input injector."""
    if body.count(b'V2KE0001')!=1:return None
    offsets=struct.unpack_from('<6H',body,body.index(b'V2KE0001')+8)
    return {name:int.from_bytes(read(at,width),'little')for name,at,width in
            zip(('phase','data','word','frontier','rejected_word','IRQs'),offsets,(1,1,2,2,2,4))}


def pic_readback(body,read):
    """Stop-only OCW1/read-selection state; no execution observer."""
    if body.count(b'V2PC0001')!=1:return None
    offsets=struct.unpack_from('<2H',body,body.index(b'V2PC0001')+8)
    return {n:int.from_bytes(read(at,1),'little')for n,at in zip(('mask','read_ISR'),offsets)}


def postbios_control_readback(body,read):
    if body.count(b'V2PB0001')!=1:return None
    offsets=struct.unpack_from('<4H',body,body.index(b'V2PB0001')+8)
    return {n:int.from_bytes(read(at,w),'little')for n,at,w in zip(('portB','PIT0_low','PIT0_phase','PIT0_reload'),offsets,(1,1,1,2))}


def dma_readback(body,read):
    """Actual stop-only100-byte device image; never used to execute a guest."""
    if body.count(b'V2DM0001')!=1:return None
    start,end,pages,first,second,size=struct.unpack_from('<6H',body,body.index(b'V2DM0001')+8)
    assert end-start==100 and first==start and second==start+42 and pages==start+84 and size==42
    return read(start,100).hex()


def protected_call_cases(build,out):
    """Cold ordinary GDT calls; literal frame bytes/counts, no cache injection."""
    cases=[]
    regs=[0xdead1234,0x11223344,0x55667788,0x99aabbcc,0x77883002,0x12345678,0xabcdef01,0x88776655]
    for bits in (16,32):
        for width in (2,4):
            for indirect in (False,True):
                for cleanup in (0,6):
                    name=f'PE-call-{bits}-{width*8}-'+('indirect'if indirect else'direct')+f'-cleanup{cleanup}'
                    payload=(b'\x66'if bits==16 else b'')+bytes.fromhex('b8d4c3b2a1')+(b'\x66'if (bits==16)!=(width==2)else b'')+(bytes.fromhex('ca0600')if cleanup else b'\xcb')
                    real=['cli','mov ax,5000h','mov es,ax','mov si,7d80h','mov di,100h',f'mov cx,{len(payload)}','rep movsb','mov ax,0','mov es,ax','lgdt [7d00h]','mov eax,11h','mov cr0,eax','jmp 8:entry']
                    entry=['mov ax,10h','mov ds,ax','mov ax,18h','mov ss,ax']+[f'mov {n},{v}'for n,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]+['stc','std']
                    changes={0x50100:payload,0x7d15:b'\x9b',0x7d1d:b'\x93',0x7d25:b'\x93',0x7d2d:b'\x9b'}
                    if indirect:
                        pointer=struct.pack('<HH',0x100,0x20)if width==2 else struct.pack('<IH',0x100,0x20)
                        entry +=[f'mov dword [0fffh],{int.from_bytes(pointer[:4],"little")}']
                        if width==4:entry+=['mov word [1003h],20h']
                        changes[0xfff]=pointer;call=('call word far [0fffh]'if width==2 else'call dword far [0fffh]')
                        call_bytes=(4 if bits==16 else 6)+int((width==2)!=(bits==16))
                    else:
                        call=('call word 20h:100h'if width==2 else'call dword 20h:100h')
                        call_bytes=1+width+2+int((width==2)!=(bits==16))
                    source='bits 16\norg 7c00h\n'+'\n'.join(real)+f'\nentry:\nbits {bits}\n'+'\n'.join(entry)+f'''\njmp callsite
times 0a0h-($-$$) db 0
callsite: {call}
jmp stop
times 0f0h-($-$$) db 0
stop: hlt
times 100h-($-$$) db 0
dw 27h
dd 7d08h
dw 0
dq 0
db 0ffh,0ffh,0,0,0,09ah,{40 if bits==32 else 0}h,0
db 0ffh,0ffh,0,0,0,092h,0,0
db 0ffh,0ffh,0,0,3,092h,0,0
db 0ffh,0ffh,0,0,5,09ah,{40 if bits==32 else 0}h,0
times 180h-($-$$) db 0
db {','.join(str(b)for b in payload)}
times 510-($-$$) db 0
dw 0aa55h
'''
                    asm=out/(name+'.asm');target=out/(name+'.sector');asm.write_text(source);build(asm,target);raw=target.read_bytes();assert len(raw)==512
                    final=list(regs);final[0]=0xa1b2c3d4;final[4]+=cleanup
                    expected=literal(final,flags=0x403,ip=0x7cf1,retired=len(real)+len(entry)+6)
                    expected.update(segments=[0,8,0x18,0x10,0,0],bases=[0,0,0x30000,0,0,0],tables=[[0x27,0x7d08],[0x3ff,0]],cr0=0x11)
                    expected['attributes'][1]=0x41 if bits==32 else 1
                    frame=struct.pack('<HH',0x7ca0+call_bytes,8)if width==2 else struct.pack('<II',0x7ca0+call_bytes,8)
                    changes[0x33002-2*width]=frame
                    cases.append((name,raw[:510].hex(),expected,changes))
    bases={c[0]:c for c in cases}
    def clone(name,base,text,e,changes):
        asm=out/(name+'.asm');target=out/(name+'.sector');asm.write_text(text);build(asm,target);raw=target.read_bytes();assert len(raw)==512
        cases.append((name,raw[:510].hex(),e,changes))
    for variant in ('conforming','A20-high-stack','cleanup-wrap','stack-wrap','pointer-frame-alias','descriptor-frame-alias','return-code-SMC'):
        key='PE-call-16-32-direct-cleanup6'if variant=='stack-wrap'else('PE-call-16-16-indirect-cleanup0'if variant=='pointer-frame-alias'else'PE-call-16-16-direct-cleanup0')
        if variant=='cleanup-wrap':key='PE-call-16-16-direct-cleanup6'
        base=bases[key];text=(out/(key+'.asm')).read_text();e=json.loads(json.dumps(base[2]));changes=dict(base[3])
        if variant=='conforming':
            text=text.replace('0,0,5,09ah,0h,0','0,0,5,09eh,0h,0');changes[0x7d2d]=b'\x9f'
        elif variant=='A20-high-stack':
            text=text.replace('cli\n','cli\nmov al,0\nout 92h,al\n',1).replace('0,0,3,092h','0,0,013h,092h')
            e['bases'][2]=0x130000;e.update(A20=0,retired=e['retired']+2)
        elif variant in ('cleanup-wrap','stack-wrap'):
            sp=0xfffc if variant=='cleanup-wrap'else 4;value=0x77880000|sp
            text=text.replace('mov esp,2005413890',f'mov esp,{value}')
            e['registers'][4]=0x77880000|((sp+6)&65535)
            old=changes.pop(0x32ffe if variant=='cleanup-wrap'else 0x32ffa)
            if variant=='cleanup-wrap':changes[0x3fff8]=old
            else:changes.update({0x3fffc:old[:4],0x30000:old[4:]})
        elif variant=='pointer-frame-alias':
            text=text.replace('0,0,3,092h','0,0,0,092h').replace('mov esp,2005413890','mov esp,2005405699') #77881003
            e['bases'][2]=0;e['registers'][4]=0x77881003;frame=changes.pop(0x32ffe);changes[0xfff]=frame
        elif variant=='descriptor-frame-alias':
            old_payload=bytes.fromhex(base[1])[0x180:0x187];text=text.replace(f'mov cx,{len(old_payload)}','mov cx,1').replace('db '+','.join(str(b)for b in old_payload),'db 244')
            text=text.replace('0,0,3,092h','0,0,0,092h').replace('mov esp,2005413890',f'mov esp,{0x77887d2e}')
            e['bases'][2]=0;e['bases'][1]=0x50000;e['segments'][1]=0x20;e['registers'][0]=0xdead1234;e['registers'][4]=0x77887d2a;e.update(EIP=0x101,retired=30)
            changes.pop(0x32ffe);changes[0x50100]=b'\xf4';changes[0x7d2a]=bytes.fromhex('a57c089b')
        else:
            text=text.replace('times 0a0h-','times 0efh-').replace('jmp stop\ntimes 0f0h-($-$$) db 0\nstop: hlt','db 0fh,0bh')
            text=text.replace('0,0,3,092h','0,0,0,092h').replace('mov esp,2005413890',f'mov esp,{0x77887cf8}')
            e['bases'][2]=0;e['registers'][4]=0x77887cf8;e.update(EIP=0x7cf5,retired=32)
            changes.pop(0x32ffe);changes[0x7cf4]=bytes.fromhex('f47c0800')
        clone('PE-call-'+variant,base,text,e,changes)
    # Noncontiguous physical stack pages and an accessed-byte translation
    # colliding with that stack's TLB slot. Only actual guest-built tables.
    base=bases['PE-call-16-32-direct-cleanup0'];source=(out/(base[0]+'.asm')).read_text()
    for collision in (False,True):
        entries={0x9000:0xa003,0xa01c:0x7003,0xa140:0x50003,0xa0c8:0x61003,0xa0cc:0x60003}
        if collision:entries.update({0x9400:0xb003,0xb0c8:0x7003})
        text=source.replace('times 0a0h-','times 0c0h-').replace('lgdt [7d00h]','\n'.join(f'mov dword [{at}],{v}'for at,v in entries.items())+'\n'+('o32 'if collision else'')+'lgdt [7d00h]\nmov eax,9000h\nmov cr3,eax').replace('mov eax,11h','mov eax,80000011h')
        if collision:text=text.replace('dd 7d08h','dd 40032d08h')
        e=json.loads(json.dumps(base[2]));e.update(cr0=0x80000011,cr3=0x9000,retired=e['retired']+len(entries)+2)
        if collision:e['tables'][0][1]=0x40032d08
        changes=dict(base[3]);changes.pop(0x32ffa);frame=struct.pack('<II',0x7cc8,8);changes.update({0x61ffa:frame[:6],0x60000:frame[6:]})
        final={0x9000:0xa023,0xa01c:0x7023 if collision else 0x7063,0xa140:0x50023,0xa0c8:0x61063,0xa0cc:0x60063}
        if collision:final.update({0x9400:0xb023,0xb0c8:0x7063})
        changes.update({at:struct.pack('<I',v)for at,v in final.items()})
        clone('PE-call-paged'+('-TLB-collision'if collision else''),base,text,e,changes)
    base=bases['PE-call-16-32-direct-cleanup0'];text=(out/(base[0]+'.asm')).read_text();old_payload=bytes.fromhex(base[1])[0x180:0x188];payload=bytes.fromhex('b8d4c3b2a1cb')
    text=text.replace('mov ax,5000h','mov ax,6000h').replace('mov di,100h','mov di,0').replace('mov cx,8','mov cx,6').replace('call dword 20h:100h','call dword 20h:10000h').replace('0,0,5,09ah,0h,0','0,0,5,09ah,041h,0').replace('db '+','.join(str(b)for b in old_payload),'db '+','.join(str(b)for b in payload))
    e=json.loads(json.dumps(base[2]));changes=dict(base[3]);changes.pop(0x50100);changes[0x60000]=payload
    clone('PE-call-high-EIP-callee',base,text,e,changes)
    # Independently encoded32-bit caller at EIP10000, both frame dwords keep
    # the high return IP. Guest copies it from this public sector before PE.
    caller=bytes.fromhex('66b810008ed866b818008ed0')+b''.join(bytes([0xb8+i])+struct.pack('<I',v)for i,v in enumerate(regs))+bytes.fromhex('f9fd9a000100002000f4')
    assert len(caller)==62
    boot=['cli','mov ax,1000h','mov es,ax','mov si,7c80h','mov di,0',f'mov cx,{len(caller)}','rep movsb','mov ax,5000h','mov es,ax','mov si,7d80h','mov di,100h','mov cx,6','rep movsb','mov ax,0','mov es,ax','lgdt [7d00h]','mov eax,11h','mov cr0,eax','jmp dword 8:10000h']
    text='bits 16\norg 7c00h\n'+'\n'.join(boot)+f'''
times 80h-($-$$) db 0
db {','.join(str(b)for b in caller)}
times 100h-($-$$) db 0
dw 27h
dd 7d08h
dw 0
dq 0
db 0ffh,0ffh,0,0,0,09ah,041h,0
db 0ffh,0ffh,0,0,0,092h,0,0
db 0ffh,0ffh,0,0,3,092h,0,0
db 0ffh,0ffh,0,0,5,09ah,040h,0
times 180h-($-$$) db 0
db {','.join(str(b)for b in payload)}
times 510-($-$$) db 0
dw 0aa55h
'''
    e=json.loads(json.dumps(base[2]));e.update(EIP=0x1003e,retired=37);e['limits'][1]=0x1ffff;e['attributes'][1]=0x41
    changes=dict(base[3]);changes.update({0x10000:caller,0x50100:payload,0x32ffa:struct.pack('<II',0x1003d,8)})
    clone('PE-call-high-EIP-caller',base,text,e,changes)
    base=bases['PE-call-16-32-indirect-cleanup0'];text=(out/(base[0]+'.asm')).read_text()
    text=text.replace('mov ebx,2578103244',f'mov ebx,{0x22000000}').replace('mov esi,2882400001',f'mov esi,{0xde000fff}')
    text=text.replace('mov dword [0fffh]','mov dword [ss:0fffh]').replace('mov word [1003h]','mov word [ss:1003h]').replace('call dword far [0fffh]','a32 call dword far [ss:ebx+esi]')
    e=json.loads(json.dumps(base[2]));e['registers'][3]=0x22000000;e['registers'][6]=0xde000fff
    changes=dict(base[3]);pointer=changes.pop(0xfff);changes[0x30fff]=pointer;changes[0x32ffa]=struct.pack('<II',0x7ca6,8)
    clone('PE-call-SS-EA32-full-registers',base,text,e,changes)
    return cases


def protected_call_boundaries(build,out):
    bases={c[0]:c for c in protected_call_cases(build,out)};rows=[]
    base=bases['PE-call-16-16-direct-cleanup0'];source=(out/(base[0]+'.asm')).read_text()
    for name,selector,access,limit,sp,diag in (
        ('null',0,0x9a,0xffff,0x3002,(13,0,0)),
        ('bounds',0x28,0x9a,0xffff,0x3002,(13,0x28,0)),
        ('data-type',0x20,0x92,0xffff,0x3002,(13,0x20,0)),
        ('not-present-first',0x20,0x1a,0xffff,1,(11,0x20,0)),
        ('RPL',0x23,0x9a,0xffff,0x3002,(13,0x20,0)),
        ('DPL',0x20,0xba,0xffff,0x3002,(13,0x20,0)),
        ('conforming-DPL',0x20,0xbe,0xffff,0x3002,(13,0x20,0)),
        ('target-limit',0x20,0x9a,0xff,0x3002,(13,0,0)),
        ('stack-before-target',0x20,0x9a,0xff,1,(12,0,0)),
        ('call-gate-closed',0x20,0x8c,0xffff,0x3002,(65535,0,3)),
        ('task-closed',0x20,0x89,0xffff,0x3002,(65535,0,3)),
        ('LDT-closed',0x24,0x9a,0xffff,0x3002,(65535,0,1)),
        ('execute-only-closed',0x20,0x98,0xffff,0x3002,(65535,0,10)),
    ):
        text=source.replace('call word 20h:100h',f'call word {selector}:100h').replace('mov esp,2005413890',f'mov esp,{0x77880000|sp}')
        text=text.replace('db 0ffh,0ffh,0,0,5,09ah,0h,0',f'db {limit&255},{limit>>8},0,0,5,{access},0,0')
        asm=out/('PC-bound-'+name+'.asm');target=out/('PC-bound-'+name+'.sector');asm.write_text(text);build(asm,target);raw=target.read_bytes()
        e=json.loads(json.dumps(base[2]));e.update(EIP=0x7ca0,retired=28);e['registers'][0]=0xdead1234;e['registers'][4]=0x77880000|sp
        changes={k:v for k,v in base[3].items()if k not in (0x7d2d,0x32ffe)}
        rows.append(('PC-bound-'+name,raw,e,changes,diag,'010000'))
    # Indirect source checks precede a null target or any stack preparation.
    b=bases['PE-call-16-16-indirect-cleanup0'];text=(out/(b[0]+'.asm')).read_text().replace('call word far [0fffh]','call word far [0ffffh]')
    asm=out/'PC-bound-indirect-source.asm';target=out/'PC-bound-indirect-source.sector';asm.write_text(text);build(asm,target);raw=target.read_bytes()
    e=json.loads(json.dumps(b[2]));e.update(EIP=0x7ca0,retired=29);e['registers'][0]=0xdead1234
    rows.append(('PC-bound-indirect-source',raw,e,{k:v for k,v in b[3].items()if k not in (0x7d2d,0x32ffe)},(13,0,0),'010000'))
    text=source.replace('mov edx,1432778632','mov edx,1432748056').replace('callsite: call word 20h:100h','callsite: mov ss,dx\ncall word 0:100h') #55660018
    asm=out/'PC-bound-fault-SS-shadow.asm';target=out/'PC-bound-fault-SS-shadow.sector';asm.write_text(text);build(asm,target);raw=target.read_bytes()
    e=json.loads(json.dumps(base[2]));e.update(EIP=0x7ca2,retired=29);e['registers'][0]=0xdead1234;e['registers'][2]=0x55660018
    rows.append(('PC-bound-fault-SS-shadow',raw,e,{k:v for k,v in base[3].items()if k not in (0x7d2d,0x32ffe)},(13,0,0),'010001'))
    # Return frames are changed by ordinary literal guest stores in the
    # called routine; no test callback edits a CPU frame or original utility.
    for name,selector,desc_at,desc_byte,offset,wide,sslimit,diag in (
        ('return-null',0,None,0,None,False,0xffff,(13,0,0)),
        ('return-bounds',0x28,None,0,None,False,0xffff,(13,0x28,0)),
        ('return-RPL-DPL',0xb,None,0,None,False,0xffff,(13,8,0)),
        ('return-gate-type',0x20,0x7d2d,0x8c,None,False,0xffff,(13,0x20,0)),
        ('return-not-present',8,0x7d15,0x1a,None,False,0xffff,(11,8,0)),
        ('return-target-limit',8,None,0,0x10000,True,0xffff,(13,0,0)),
        ('return-outer-closed',0x23,0x7d2d,0xfa,None,False,0xffff,(65535,0,2)),
        ('return-outer-stack-first',0x2b,None,0,None,False,0x3003,(12,0,0)),
    ):
        b=bases['PE-call-16-32-direct-cleanup0']if wide else base;w=4 if wide else 2;text=(out/(b[0]+'.asm')).read_text();old=bytes.fromhex(b[1])[0x180:0x180+(8 if wide else 7)]
        body=bytes.fromhex('66b8d4c3b2a1')
        if desc_at is not None:body+=bytes.fromhex('c606')+struct.pack('<H',desc_at)+bytes([desc_byte])
        if offset is None:body+=bytes.fromhex('36c7060030')+struct.pack('<H',selector)
        else:body+=bytes.fromhex('3666c706fa2f')+struct.pack('<I',offset)
        before_return=len(body);body+=(b'\x66'if wide else b'')+b'\xcb'
        text=text.replace(f'mov cx,{len(old)}',f'mov cx,{len(body)}').replace('db '+','.join(str(v)for v in old),'db '+','.join(str(v)for v in body))
        if sslimit!=0xffff:text=text.replace('db 0ffh,0ffh,0,0,3,092h,0,0',f'db {sslimit&255},{sslimit>>8},0,0,3,092h,0,0')
        asm=out/(name+'.asm');target=out/(name+'.sector');asm.write_text(text);build(asm,target);raw=target.read_bytes()
        e=json.loads(json.dumps(b[2]));e.update(EIP=0x100+before_return,retired=31+int(desc_at is not None));e['segments'][1]=0x20;e['bases'][1]=0x50000;e['registers'][4]=0x77883002-2*w;e['limits'][2]=sslimit
        changes=dict(b[3]);changes[0x50100]=body
        frame_at=0x33002-2*w;frame=bytearray(changes[frame_at])
        if offset is None:frame[w:w+2]=struct.pack('<H',selector)
        else:frame[:4]=struct.pack('<I',offset)
        changes[frame_at]=bytes(frame)
        if desc_at is not None:changes[desc_at]=bytes([desc_byte])
        rows.append((name,raw,e,changes,diag,'010000'))
    text=source.replace('db 0ffh,0ffh,0,0,3,092h,0,0','db 0ffh,0ffh,0,0,3,092h,040h,0')
    asm=out/'PC-bound-SS32-closed.asm';target=out/'PC-bound-SS32-closed.sector';asm.write_text(text);build(asm,target);raw=target.read_bytes()
    e=json.loads(json.dumps(base[2]));e.update(EIP=0x7ca0,retired=e['retired']-5)
    e['registers'][0]=0xdead1234;e['registers'][4]=0x77883002;e['attributes'][2]=0x41
    rows.append(('PC-bound-SS32-user-closed',raw,e,{0x50100:bytes.fromhex('66b8d4c3b2a1cb'),0x7d15:b'\x9b',0x7d1d:b'\x93',0x7d25:b'\x93'},(65535,0,0),'010000'))
    return rows


def protected_call_provider_case(build,out,returning=False,base=None):
    if base is None:base=next(c for c in protected_call_cases(build,out)if c[0]=='PE-call-16-32-direct-cleanup0')
    text=(out/(base[0]+'.asm')).read_text()
    text=text.replace('lgdt [7d00h]','mov ax,3000h\nmov es,ax\nmov dword [es:2ff0h],11223344h\nmov dword [es:3000h],55667788h\nmov ax,0\nmov es,ax\nlgdt [7d00h]')
    text=text.replace('jmp callsite','mov word [1000h],0beefh\nmov word [2000h],0cafeh\nmov word [4000h],0d00dh\njmp callsite').replace('times 0a0h-','times 0c0h-')
    payload=bytes.fromhex('66b8d4c3b2a1')
    if returning:
        payload+=bytes.fromhex('c70600103412c70600207856c7060040bc9a')
        old=bytes.fromhex(base[1])[0x180:0x188]
        text=text.replace('mov cx,8',f'mov cx,{len(payload)+2}').replace('db '+','.join(str(v)for v in old),'db '+','.join(str(v)for v in payload+bytes.fromhex('66cb')))
    name='PC-provider-'+('return'if returning else'call');asm=out/(name+'.asm');target=out/(name+'.sector');asm.write_text(text);build(asm,target);raw=target.read_bytes()
    e=json.loads(json.dumps(base[2]));e.update(EIP=0x100+len(payload)if returning else 0x7cc0,retired=42 if returning else 37)
    e['registers'][0]=0xa1b2c3d4 if returning else 0xdead1234
    if returning:e['segments'][1]=0x20;e['bases'][1]=0x50000;e['registers'][4]=0x77882ffa
    changes={k:v for k,v in base[3].items()if k not in (0x32ffa,0x7d2d)}
    changes.update({0x32ff0:bytes.fromhex('44332211'),0x33000:bytes.fromhex('88776655'),0x1000:b'\xef\xbe',0x2000:b'\xfe\xca',0x4000:b'\x0d\xd0'})
    if returning:
        changes.update({0x50100:payload+bytes.fromhex('66cb'),0x32ffa:struct.pack('<II',0x7cc8,8),0x7d2d:b'\x9b',0x1000:b'\x34\x12',0x2000:b'\x78\x56',0x4000:b'\xbc\x9a'})
    return raw,e,changes


def system_cases(build,out):
    """Original opcode word effects; independent GDT/cache/RAM equations."""
    cases=[]
    regs=[0xdead0018,0x11223344,0x55667788,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
    for name,prefix,tail,tr,ldt in (
        ('register','', ['ltr ax','str cx','mov ax,20h','lldt ax','sldt dx'],[0x18,0x12345678,0x67,0x8b,0,1],[0x20,0x87654321,0x3ff,0x82,0,1]),
        ('prefix-word','o32 ',['o32 ltr ax','o32 str cx','mov ax,20h','o32 lldt ax','o32 sldt dx'],[0x18,0x12345678,0x67,0x8b,0,1],[0x20,0x87654321,0x3ff,0x82,0,1]),
        ('hidden-cache','',['ltr ax','str cx','mov ax,20h','lldt ax','sldt dx','mov dword [7d22h],0','mov dword [7d2ah],0'],[0x18,0x12345678,0x67,0x8b,0,1],[0x20,0x87654321,0x3ff,0x82,0,1]),
        ('crossed-word','',['ltr ax','str word [0fffh]','mov ax,20h','lldt ax','sldt word [1fffh]'],[0x18,0x12345678,0x67,0x8b,0,1],[0x20,0x87654321,0x3ff,0x82,0,1]),
        ('null-LDTR','',['ltr ax','str cx','mov ax,20h','lldt ax','sldt dx','mov ax,0','lldt ax','sldt bx'],[0x18,0x12345678,0x67,0x8b,0,1],[0,0,0,0,0,0]),
    ):
        setup=['cli','lgdt [7d00h]','mov eax,11h','mov cr0,eax','jmp 8:entry','entry:','mov ax,10h','mov ds,ax','mov ss,ax']
        setup += [f'mov {reg},{value}'for reg,value in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]+['stc','std']
        ins=setup+tail+['jmp stop']
        source='bits 16\norg 7c00h\n'+'\n'.join(ins)+'''\ntimes 0f0h-($-$$) db 0
stop: hlt
times 100h-($-$$) db 0
dw 27h
dd 7d08h
dw 0
dq 0
db 0ffh,0ffh,0,0,0,09ah,0,0
db 0ffh,0ffh,0,0,0,092h,0,0
db 067h,0,078h,056h,034h,089h,0,012h
db 0ffh,3,021h,043h,065h,082h,0,087h
times 510-($-$$) db 0
dw 0aa55h
'''
        asm=out/('system-'+name+'.asm');sector=out/('system-'+name+'.sector');asm.write_text(source);build(asm,sector);raw=sector.read_bytes()
        final=list(regs);final[0]=0xdead0020
        if name!='crossed-word':final[1]=0x11220018;final[2]=0x55660020
        if name=='null-LDTR':final[0]=0xdead0000;final[3]=0x99aa0000
        expected=literal(final,flags=0x403,ip=0x7cf1,retired=len(ins)) # label excluded, HLT included
        expected.update(segments=[0,8,0x10,0x10,0,0],tables=[[0x27,0x7d08],[0x3ff,0]],cr0=0x11)
        changes={0x7d15:b'\x9b',0x7d1d:b'\x93',0x7d25:b'\x8b'}
        if name=='hidden-cache':changes.update({0x7d22:bytes(4),0x7d2a:bytes(4)})
        if name=='crossed-word':changes.update({0xfff:b'\x18\0',0x1fff:b'\x20\0'})
        cases.append(('system-'+name,raw[:510].hex(),expected,changes,{},dict(TR=tr,LDTR=ldt)))
    base=cases[0];source=(out/'system-register.asm').read_text()
    for name in ('granular-cache','RPL-retained','descriptor-operand-alias','memory-load','CS32','cross-GDT'):
        text=source;expected=json.loads(json.dumps(base[2]));changes=dict(base[3]);caches=json.loads(json.dumps(base[5]))
        if name=='granular-cache':
            text=text.replace('034h,089h,0,012h','034h,089h,080h,012h').replace('065h,082h,0,087h','065h,082h,080h,087h')
            caches['TR'][2]=0x67fff;caches['TR'][4]=0x80;caches['LDTR'][2]=0x3fffff;caches['LDTR'][4]=0x80
        elif name=='RPL-retained':
            text=text.replace('mov eax,3735879704','mov eax,0dead001bh').replace('mov ax,20h','mov ax,23h')
            expected['registers'][:3]=[0xdead0023,0x1122001b,0x55660023];caches['TR'][0]=0x1b;caches['LDTR'][0]=0x23
        elif name=='descriptor-operand-alias':
            text=text.replace('ltr ax','ltr word [7d20h]').replace('db 067h,0,078h','db 018h,0,078h');caches['TR'][2]=0x18
        elif name=='memory-load':
            text=text.replace('ltr ax','mov word [0fffh],18h\nltr word [0fffh]').replace('lldt ax','mov word [1fffh],20h\nlldt word [1fffh]')
            expected['retired']+=2;changes.update({0xfff:b'\x18\0',0x1fff:b'\x20\0'})
        elif name=='CS32':
            text=text.replace('entry:\n','entry:\nbits 32\n')
            text=text.replace('db 0ffh,0ffh,0,0,0,09ah,0,0','db 0ffh,0ffh,0,0,0,09ah,040h,0')
            expected['attributes'][1]=0x41
        else:
            text=text.replace('lgdt [7d00h]','mov si,7d08h\nmov di,1ff4h\nmov cx,20\nrep movsw\nlgdt [7d00h]').replace('dd 7d08h','dd 1ff4h')
            expected['retired']+=4;expected['tables'][0][1]=0x1ff4
        asm=out/('system-'+name+'.asm');target=out/('system-'+name+'.sector');asm.write_text(text);build(asm,target);raw=target.read_bytes()
        if name=='cross-GDT':
            copied=bytearray(raw[0x108:0x130]);copied[13]=0x9b;copied[21]=0x93;copied[29]=0x8b;changes={0x1ff4:bytes(copied)}
        cases.append(('system-'+name,raw[:510].hex(),expected,changes,{},caches))
    boot=['cli','mov dword [9000h],0a003h','mov dword [0a01ch],7003h','lgdt [7de0h]','mov eax,9000h','mov cr3,eax','mov eax,80000011h','mov cr0,eax','jmp dword 8:7c80h']
    entry=['mov ax,10h','mov ds,ax','mov ax,18h','mov ss,ax']+[f'mov {reg},{value}'for reg,value in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),[0xdead0020,*regs[1:]])]+['stc','std','ltr ax','str cx','mov ax,28h','lldt ax','sldt dx','jmp stop']
    text='bits 16\norg 7c00h\n'+'\n'.join(boot)+'\ntimes 80h-($-$$) db 0\nbits 32\n'+'\n'.join(entry)+'''
times 0f0h-($-$$) db 0
stop: hlt
times 180h-($-$$) db 0
dq 0
db 0ffh,0ffh,0,0,0,09ah,040h,0
db 0ffh,0ffh,0,0,0,092h,0cfh,0
db 0ffh,0ffh,0,0,0,092h,0,0
db 067h,0,078h,056h,034h,089h,0,012h
db 0ffh,3,021h,043h,065h,082h,0,087h
times 1e0h-($-$$) db 0
dw 2fh
dd 7d80h
times 510-($-$$) db 0
dw 0aa55h
'''
    asm=out/'system-paged.asm';target=out/'system-paged.sector';asm.write_text(text);build(asm,target);raw=target.read_bytes()
    expected=json.loads(json.dumps(base[2]));expected.update(cr0=0x80000011,cr3=0x9000,retired=len(boot)+len(entry)+1,tables=[[0x2f,0x7d80],[0x3ff,0]])
    expected['segments'][2]=0x18;expected['limits'][3]=0xffffffff;expected['attributes'][1]=0x41;expected['attributes'][3]=0xc1
    expected['registers'][:3]=[0xdead0028,0x11220020,0x55660028]
    caches=dict(TR=[0x20,0x12345678,0x67,0x8b,0,1],LDTR=[0x28,0x87654321,0x3ff,0x82,0,1])
    changes={0x9000:struct.pack('<I',0xa023),0xa01c:struct.pack('<I',0x7063),0x7d8d:b'\x9b',0x7d95:b'\x93',0x7d9d:b'\x93',0x7da5:b'\x8b'}
    cases.append(('system-paged',raw[:510].hex(),expected,changes,{},caches))
    return cases


def system_boundaries(build,out):
    base=system_cases(build,out)[0];original=bytes.fromhex(base[1]);prefix=original[:0x4d]
    assert prefix[-2:]==bytes.fromhex('f9fd')
    rows=[]
    for name,selector,access,flags,op,diag in (
        ('null-TR',0,0x89,0,'0f00d8',(13,0,0)),
        ('TI',0x1c,0x89,0,'0f00d8',(13,0x1c,0)),
        ('bounds',0x2b,0x89,0,'0f00d8',(13,0x28,0)),
        ('busy',0x18,0x8b,0,'0f00d8',(13,0x18,0)),
        ('type-before-present',0x18,0x13,0,'0f00d8',(13,0x18,0)),
        ('not-present',0x1b,9,0,'660f00d8',(11,0x18,0)),
        ('reserved',0x18,0x89,0x40,'0f00d8',(65535,0,40)),
        ('286',0x18,0x81,0,'0f00d8',(65535,0,40)),
        ('LDT-type',0x18,0x89,0,'0f00d0',(13,0x18,0)),
        ('LDT-not-present',0x18,2,0,'0f00d0',(11,0x18,0)),
        ('nonzero-null-LDT',1,0x89,0,'0f00d0',(65535,0,40)),
        ('source-GP-first',0x18,0x13,0,'0f001effff',(13,0,0)),
        ('source-SS-first',0x18,0x13,0,'360f001effff',(12,0,0)),
    ):
        raw=bytearray(original);p=prefix.replace(bytes.fromhex('66b81800adde'),bytes.fromhex('66b8')+struct.pack('<I',0xdead0000|selector));raw[:len(p)]=p;raw[len(p):len(p)+len(bytes.fromhex(op))+1]=bytes.fromhex(op+'f4');raw[0x125]=access;raw[0x126]=flags;raw[510:]=b'\x55\xaa'
        e=json.loads(json.dumps(base[2]));e.update(EIP=0x7c4d,retired=18);e['registers']=[0xdead0000|selector,0x11223344,0x55667788,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
        rows.append(('system-boundary-'+name,raw,e,{0x7d15:b'\x9b',0x7d1d:b'\x93'},diag))
    raw=bytearray(original)
    p=prefix.replace(bytes.fromhex('66b81800adde'),bytes.fromhex('66b80000adde')).replace(bytes.fromhex('66ba88776655'),bytes.fromhex('66ba10006655'))+bytes.fromhex('8ed2')
    raw[:len(p)]=p;raw[len(p):len(p)+4]=bytes.fromhex('0f00d8f4');raw[510:]=b'\x55\xaa'
    e=json.loads(json.dumps(base[2]));e.update(EIP=0x7c4f,retired=19);e['registers']=[0xdead0000,0x11223344,0x55660010,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
    rows.append(('system-boundary-fault-keeps-SS-shadow',raw,e,{0x7d15:b'\x9b',0x7d1d:b'\x93'},(13,0,0)))
    return rows


def system_provider_case(build,out):
    base=system_cases(build,out)[0];text=(out/'system-register.asm').read_text()
    text=text.replace('cli\n','cli\nmov si,7d08h\nmov di,1000h\nmov cx,20\nrep movsw\n',1)
    tail='ltr ax\nstr cx\nmov ax,20h\nlldt ax\nsldt dx\njmp stop'
    assert tail in text
    text=text.replace(tail,'ltr ax\nmov dword [7d02h],1000h\nlgdt [7d00h]\nmov word [2000h],0beefh\nmov word [3000h],0cafeh\nltr ax\njmp stop')
    asm=out/'system-provider.asm';target=out/'system-provider.sector';asm.write_text(text);build(asm,target);raw=target.read_bytes()
    first=raw.index(bytes.fromhex('0f00d8'));second=raw.index(bytes.fromhex('0f00d8'),first+3)
    expected=json.loads(json.dumps(base[2]));expected.update(EIP=0x7c00+second,retired=27,tables=[[0x27,0x1000],[0x3ff,0]])
    expected['registers']=[0xdead0018,0x11223344,0x55667788,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
    changes={0x1000:raw[0x108:0x130],0x2000:b'\xef\xbe',0x3000:b'\xfe\xca',0x7d15:b'\x9b',0x7d1d:b'\x93',0x7d25:b'\x8b',0x7d02:struct.pack('<I',0x1000)}
    return raw,expected,changes,dict(TR=[0x18,0x12345678,0x67,0x8b,0,1],LDTR=[0]*6)


def paced_repeat_case():
    """Actual guest IRQ/EOI/IRET, then IF1 REP within the existing pace.

    Literal oracle uses the harness's first elapsed tick after retirement256.
    Native host-time variation changes the spin count, not the copy/handler.
    """
    code=bytes.fromhex('fab85aa5bf0010b90004f3abc7062000807dc70622000000fb90'
                       '833e00050074f9be0010bf0080b90004f3a5fa66a10080668b1efc87f4')
    assert len(code)==55
    sector=bytearray(512);sector[:len(code)]=code
    sector[0x180:0x18d]=bytes.fromhex('50c70600050100b020e62058cf')
    sector[510:]=b'\x55\xaa'
    changes={0x20:bytes.fromhex('807d0000'),0x500:b'\x01\x00',
             0x1000:b'\x5a\xa5'*1024,0x8000:b'\x5a\xa5'*1024,
             0x7bf8:bytes.fromhex('5aa51f7c00004602')}
    expected=literal([0xa55aa55a,0,0,0xa55aa55a,0x7c00,0,0x1800,0x8800],ip=0x7c37,retired=273)
    return bytes(sector),expected,changes


def port_cases():
    """Literal selected KBC protocol, AL-only IN/FLAGS and actual A20 accesses."""
    cases=[]
    def add(name,ins,value,*,regs=None,changes=None,kbc=(4,0,0,0,0,0xc3),a20=1):
        instructions=['fa','f9','fd','66b800ccbbaa']+ins+['f4']
        code=''.join(instructions);r=[0xaabbcc00|value,0,0,0,0x7c00,0,0,0]if regs is None else regs
        expected=literal(r,flags=0x403,ip=0x7c00+len(bytes.fromhex(code)),retired=len(instructions));expected['A20']=a20
        cases.append(('ports-'+name,code,expected,changes or {},{},kbc))
    add('status-reset',['e464'],0x14)
    add('read-command',['b020','e664','e464','88c3','e460','e464'],0x1c,regs=[0xaabbcc1c,0,0,0x1d,0x7c00,0,0,0],kbc=(4,0,0,4,8,0xc3))
    add('write-command',['b060','e664','b01c','e660','b020','e664','e460'],0x1c,kbc=(0x1c,0,0,0x1c,8,0xc3))
    add('disable-output',['b0ad','e664','b0d0','e664','e460'],0xa3,kbc=(0x14,0,0,0xa3,8,0xc3))
    add('disable-enable-output',['b0ad','e664','b0ae','e664','b0d0','e664','e460'],0xe3,kbc=(4,0,0,0xe3,8,0xc3))
    add('pulse-no-lines',['b0ff','e664','e464'],0x1c,kbc=(4,0,0,0,8,0xc3))
    add('output-A20-off',['b0d1','e664','b0c1','e660','b0d0','e664','e460','88c3','b002','e692'],2,regs=[0xaabbcc02,0,0,0xe1,0x7c00,0,0,0],kbc=(4,0,0,0xe1,8,0xc1))
    add('fast-A20-raw-output',['b000','e692','b0d0','e664','e460','88c3','b002','e692'],2,regs=[0xaabbcc02,0,0,0xe1,0x7c00,0,0,0],kbc=(4,0,0,0xe1,8,0xc3))
    add('DX-full-high-preserved',['66ba6400adde','ec'],0x14,regs=[0xaabbcc14,0,0xdead0064,0,0x7c00,0,0,0])
    add('DX-command-response',['66ba6400adde','b020','ee','b260','ec'],4,regs=[0xaabbcc04,0,0xdead0060,0,0x7c00,0,0,0],kbc=(4,0,0,4,8,0xc3))
    add('byte-operand-prefix',['66e464','66e492'],2)
    add('pending-command',['b060','e664'],0x60,kbc=(4,0x60,0,0,8,0xc3))
    add('full-response',['b020','e664'],0x20,kbc=(4,0,1,4,8,0xc3))
    add('A20-actual-low-high-alias',['66c706080011111111','b8ffff','8ec0','2666c706180022222222','b000','e692','26668b1e1800','b002','e692','26668b0e1800'],2,regs=[0xaabbff02,0x22222222,0,0x11111111,0x7c00,0,0,0],changes={8:bytes.fromhex('11111111'),0x100008:bytes.fromhex('22222222')})
    cases[-1][2]['segments'][0]=0xffff;cases[-1][2]['bases'][0]=0xffff0
    # Execute OUT92 above1MiB, continue in the low alias, then re-enable and
    # execute a different high-only continuation. HLT poisons both stale paths.
    high=bytes.fromhex('e692f4f4f4f4f4f4f4b93412f4');low=bytes.fromhex('f4f4b8efbeb002e692f4f4f4f4')
    ins=['fa','f9','fd','66b800ccbbaa','b8ffff','8ec0']
    ins+=['26c606'+struct.pack('<H',0x810+i).hex()+bytes([v]).hex()for i,v in enumerate(high)]
    ins+=['c606'+struct.pack('<H',0x800+i).hex()+bytes([v]).hex()for i,v in enumerate(low)]
    ins+=['b000','ea1008ffff'];code=''.join(ins)
    expected=literal([0xaabbbe02,0x1234,0,0,0x7c00,0,0,0],flags=0x403,ip=0x81d,retired=len(ins)+6)
    for i in (0,1):expected['segments'][i]=0xffff;expected['bases'][i]=0xffff0
    cases.append(('ports-A20-code-alias-current-fetch',code,expected,{0x100800:high,0x800:low},{},(4,0,0,0,0,0xc3)))
    add('native-controller-group',['e464','88c3','b020','e664','e464','88c1','e460','88c5','b0d1','e664','b0c1','e660','b0d0','e664','e460','88c2','e492','88c6','b002','e692','b0d0','e664','e460','a20005','e464','88c7'],0x1c,regs=[0xaabbcc1c,0x41d,0xe1,0x1c14,0x7c00,0,0,0],changes={0x500:b'\xe3'},kbc=(4,0,0,0xe3,8,0xc1))
    return cases


def unassigned_port_cases():
    """Declared receiver-free inventory, all values admitted by one range rule."""
    cases=[];prefix=['fa','f9','fd','66b800ccbbaa']
    def add(name,body,port,value):
        ins=prefix+body+['f4'];code=''.join(ins)
        expected=literal([0xaabbcc00|value,0,0xdead0000|port,0,0x7c00,0,0,0],flags=0x403,ip=0x7c00+len(bytes.fromhex(code)),retired=len(ins))
        cases.append((name,code,expected,{},{},(4,0,0,0,0,0xc3)))
    whole=[]
    for port in range(0x2f2,0x2f8):
        for value in (0,0x55,0xff):
            body=['66ba'+struct.pack('<I',0xdead0000|port).hex(),'b0'+bytes([value]).hex(),'ee'];whole+=body
            add(f'unassigned-{port:x}-{value:x}',body,port,value)
    add('unassigned-native-all-six-ports',whole,0x2f7,0xff)
    return cases


def control_cases():
    cases=[];base=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
    setup=['fa']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(base)]+['f9','fd']
    for prefix in ('','66'):
        for bits in (0,2,4,8,14):
            value=0x10|bits;after=value&~8
            ins=setup+['66b8'+struct.pack('<I',value).hex(),prefix+'0f22c0',prefix+'0f20c1','0f01e2','0f06',prefix+'0f20c3','f4']
            regs=list(base);regs[0]=value;regs[1]=value;regs[2]=0x55660000|value;regs[3]=after
            code=''.join(ins);expected=literal(regs,flags=0x403,ip=0x7c00+len(bytes.fromhex(code)),retired=len(ins));expected['cr0']=after
            cases.append((f'control-CR0-{"prefix"if prefix else"default"}-{bits:x}',code,expected,{}))
    ins=setup+['66b83412adde','0f22d0','0f20d3','66b900f0ffff','660f22d9','660f20da','0f22d9','f4']
    regs=list(base);regs[0]=regs[3]=0xdead1234;regs[1]=regs[2]=0xfffff000
    code=''.join(ins);expected=literal(regs,flags=0x403,ip=0x7c00+len(bytes.fromhex(code)),retired=len(ins));expected.update(cr2=0xdead1234,cr3=0xfffff000)
    cases.append(('control-CR2-CR3-full32-identical-reload',code,expected,{}))
    for prefix in ('','66'):
        ins=setup+['66b8feffadde',prefix+'0f01f0','0f20c3','f4'];regs=list(base);regs[0]=0xdeadfffe;regs[3]=0x1e
        code=''.join(ins);expected=literal(regs,flags=0x403,ip=0x7c00+len(bytes.fromhex(code)),retired=len(ins));expected['cr0']=0x1e
        cases.append(('control-LMSW-low16-'+str(bool(prefix)),code,expected,{}))
    ins=setup+['c706ff0ffeff','660f0136ff0f','0f01260030','0f06','0f20c3','f4'];regs=list(base);regs[3]=0x16
    code=''.join(ins);expected=literal(regs,flags=0x403,ip=0x7c00+len(bytes.fromhex(code)),retired=len(ins));expected['cr0']=0x16
    cases.append(('control-LMSW-crossed-word-readback',code,expected,{0xfff:b'\xfe\xff',0x3000:b'\x1e\0'}))
    return cases


def table_cases():
    cases=[];regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
    setup=['fa','66c706ff0f3412efcd','c7060310ab89']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]+['68d708','9d']
    for table in (0,1):
        for load32 in (False,True):
            for store32 in (False,True):
                ins=setup+ [('66'if load32 else'')+'2e0f01'+bytes([0x16+table*8]).hex()+'ff0f',('66'if store32 else'')+'0f01'+bytes([6+table*8]).hex()+'ff2f','f4']
                code=''.join(ins);expected=literal(regs,flags=0x8d7,ip=0x7c00+len(bytes.fromhex(code)),retired=len(ins));base=0x89abcdef if load32 else 0xabcdef
                expected['tables'][table]=[0x1234,base]
                cases.append((f'table-{table}-load{32 if load32 else 16}-store{32 if store32 else 16}',code,expected,{0xfff:bytes.fromhex('3412efcdab89'),0x2fff:struct.pack('<HI',0x1234,base),0x7bfe:struct.pack('<H',0x8d7)}))
    ins=['fa','c7060010ff03','66c706021000200000','c706cc20807d','c706ce200000','0f011e0010']
    ret=0x7c00+len(bytes.fromhex(''.join(ins)))+2;ins+=['cd33','0f010e0030','f4'];code=bytes.fromhex(''.join(ins));sector=bytearray(512);sector[:len(code)]=code;sector[0x180:0x184]=bytes.fromhex('b8efbecf');sector[510:]=b'\x55\xaa'
    expected=literal([0xbeef,0,0,0,0x7c00,0,0,0],ip=0x7c00+len(code),retired=len(ins)+2);expected['tables'][1]=[0x3ff,0x2000]
    cases.append(('table-LIDT-relocated-actual-handler',bytes(sector).hex(),expected,{0x1000:struct.pack('<HI',0x3ff,0x2000),0x20cc:bytes.fromhex('807d0000'),0x3000:struct.pack('<HI',0x3ff,0x2000),0x7bfa:struct.pack('<3H',ret,0,2)}))
    ins=['fa','66c7060010f4909090','c70604109090','660f01160010'];target=0x7c00+len(bytes.fromhex(''.join(ins)))+5
    ins+=['0f0106'+struct.pack('<H',target).hex()];code=bytes.fromhex(''.join(ins))+bytes.fromhex('9090909090f4')
    expected=literal(ip=target+1,retired=len(ins)+1);expected['tables'][0]=[0x90f4,0x90909090]
    cases.append(('table-native-next-instruction-SMC',code.hex(),expected,{0x1000:bytes.fromhex('f49090909090'),target:bytes.fromhex('f49090909090')}))
    return cases


def pic_cases():
    cases=[]
    for name,body in (
        ('default-IRR',['e420']),('ISR',['b00b','e620','e420']),
        ('persistent-ISR',['b00b','e620','e420','88c3','e420']),
        ('back-to-IRR',['b00b','e620','b00a','e620','e420']),
        ('DX-full-high',['66ba2000adde','ec']),
        ('EOI-keeps-selector',['b00b','e620','b020','e620','e420'])):
        ins=['fa','f9','fd','66b800ccbbaa']+body+['f4'];regs=[0xaabbcc00,0,0xdead0020 if name=='DX-full-high'else 0,0,0x7c00,0,0,0]
        code=''.join(ins);cases.append(('PIC-'+name,code,literal(regs,flags=0x403,ip=0x7c00+len(bytes.fromhex(code)),retired=len(ins)),{}))
    return cases


def pic_interrupt_case():
    # The elapsed-clock call occurs at retirement256, just after CMP and
    # before its JZ. Actual guest ISR reads ISR1, writes a marker and EOIs.
    code=bytes.fromhex('fac7062000807dc70622000000fb90833e00050074f9fae4208b1e0005b00ae620e420f4')
    sector=bytearray(512);sector[:len(code)]=code;handler=bytes.fromhex('50b00be620e420a30005b020e62058cf')
    sector[0x180:0x180+len(handler)]=handler;sector[510:]=b'\x55\xaa'
    return bytes(sector),literal([0,0,0,1,0x7c00,0,0,0],ip=0x7c24,retired=275),{0x20:bytes.fromhex('807d0000'),0x500:b'\x01\0',0x7bf8:struct.pack('<4H',0,0x7c14,0,0x246)}


def real_string_fault_cases():
    """Real #GP13 word frame at first prefix; actual handler repair/retry.

    Intel9.8.13 classifies a limit violation as a fault; INT real-mode
    operation explicitly has no error-code push. REP completed elements
    remain and the faulting element changes neither index nor count.
    """
    cases=[];payload=bytes.fromhex('112233445566778899aabbcc')
    for name,si,di,wide,repair in (
        ('destination-repair',0x2000,0x100000,True,'66bf00300000'),
        ('source-repair',0x100000,0x3000,True,'66be00200000'),
        ('after-one-word',0x2000,0xfffe,False,'66bf00300000')):
        regs=[0xaabbccdd,3,0x55667788,0x99aabbcc,0x77887c00,0x12345678,si,di]
        ins=['fa','c7063400807d','c70636000000']
        ins+=['66c706'+struct.pack('<H',0x2000+i).hex()+payload[i:i+4].hex()for i in range(0,12,4)]
        ins+=['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]
        ins+=['68d708','9d'];fault_ip=0x7c00+len(bytes.fromhex(''.join(ins)))
        ins+=['f367'+('66'if wide else'')+'a5','f4']
        code=bytes.fromhex(''.join(ins));sector=bytearray(512);sector[:len(code)]=code
        handler=bytes.fromhex(repair+'c70600050100cf');sector[0x180:0x180+len(handler)]=handler;sector[510:]=b'\x55\xaa'
        regs[1]=0;regs[6]=0x200c if wide else 0x2006;regs[7]=0x300c if wide else 0x3004
        changes={0x34:bytes.fromhex('807d0000'),0x2000:payload,0x500:b'\x01\0',0x7bfa:struct.pack('<3H',fault_ip,0,0x8d7)}
        if wide:changes[0x3000]=payload
        else:changes.update({0xfffe:payload[:2],0x3000:payload[2:6]})
        expected=literal(regs,flags=0x8d7,ip=0x7c00+len(code),retired=len(ins)+3)
        cases.append(('real-GP13-'+name,bytes(sector).hex(),expected,changes))
    for prior in (cases[0],cases[2]):
        name,hexcode,state,changes=prior;old=bytes.fromhex(hexcode)
        if name.endswith('after-one-word'):
            prep=bytes.fromhex('c706feff112266c706003033445566');added=2
            op=bytes.fromhex('f367a5');newop=bytes.fromhex('f367a7');frame_flags=0x46
            additions={0xfffe:payload[:2],0x3000:payload[2:6]}
        else:
            prep=b''.join(bytes.fromhex('66c706')+struct.pack('<H',0x3000+i)+payload[i:i+4]for i in range(0,12,4));added=3
            op=bytes.fromhex('f36766a5');newop=bytes.fromhex('f36766a7');frame_flags=0x8d7
            additions={0x3000:payload}
        used=state['EIP']-0x7c00;code=old[:1]+prep+old[1:used];code=code.replace(op,newop)
        sector=bytearray(old);sector[:0x180]=code.ljust(0x180,b'\0')
        expected=json.loads(json.dumps(state));expected['EIP']+=len(prep);expected['retired']+=added;expected['EFLAGS']=0x46
        changes=dict(changes);changes.update(additions)
        fault_ip,cs,flags=struct.unpack('<3H',changes[0x7bfa]);changes[0x7bfa]=struct.pack('<3H',fault_ip+len(prep),cs,frame_flags)
        cases.append((name.replace('real-GP13-','real-GP13-CMPS-'),bytes(sector).hex(),expected,changes))
    prior=cases[0];expected=json.loads(json.dumps(prior[2]));expected['EFLAGS']=0x7206
    code=bytes.fromhex(prior[1]);assert code.count(bytes.fromhex('68d708'))==1
    code=code.replace(bytes.fromhex('68d708'),bytes.fromhex('680672'))
    changes=dict(prior[3]);ip,cs,flags=struct.unpack('<3H',changes[0x7bfa]);changes[0x7bfa]=struct.pack('<3H',ip,cs,0x7206)
    cases.append(('real-GP13-NT1-IOPL3',code.hex(),expected,changes))
    prior=cases[1];expected=json.loads(json.dumps(prior[2]));expected['EIP']+=1
    code=bytes.fromhex(prior[1]);at=code.index(bytes.fromhex('f36766a5'))
    used=prior[2]['EIP']-0x7c00;prefix=code[:at]+b'\x36'+code[at:used]
    sector=bytearray(code);sector[:0x180]=prefix.ljust(0x180,b'\0')
    sector=sector.replace(bytes.fromhex('c7063400'),bytes.fromhex('c7063000')).replace(bytes.fromhex('c7063600'),bytes.fromhex('c7063200'))
    changes=dict(prior[3]);changes[0x30]=changes.pop(0x34)
    cases.append(('real-SS12-source-override-repair',bytes(sector).hex(),expected,changes))
    prior=cases[-1];code=bytes.fromhex(prior[1]);at=code.index(bytes.fromhex('68d708'))
    prep=bytes.fromhex('66b81e0000000f22c00f060f20c30f01e2');used=prior[2]['EIP']-0x7c00
    prefix=code[:at]+prep+code[at:used];sector=bytearray(code);sector[:0x180]=prefix.ljust(0x180,b'\0')
    expected=json.loads(json.dumps(prior[2]));expected['EIP']+=len(prep);expected['retired']+=5;expected['cr0']=0x16
    expected['registers'][0]=0x1e;expected['registers'][3]=0x16;expected['registers'][2]=0x55660016
    changes=dict(prior[3]);ip,cs,flags=struct.unpack('<3H',changes[0x7bfa]);changes[0x7bfa]=struct.pack('<3H',ip+len(prep),cs,flags)
    cases.append(('real-SS12-control-native',bytes(sector).hex(),expected,changes))
    return cases


def msw_cases():
    """Original SMSW word result, unchanged high halves/FLAGS and RAM.

    No native CR read or implementation decoder supplies the oracle. CR0's
    selected post-BIOS value is the declared literal0010, not host hardware.
    """
    cases=[];base=[0xaabbccdd,0x11223344,0x55667788,0xdead0000,0x77887c00,0x12345678,0xabcdef01,0x88776655]
    prefix=['fa']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(base)]+['f9','fd']
    for i in range(8):
        ins=prefix+['0f01'+bytes([0xe0+i]).hex(),'f4'];regs=list(base);regs[i]=(regs[i]&0xffff0000)|0x10
        code=''.join(ins);cases.append((f'SMSW-register-{i}',code,literal(regs,flags=0x403,ip=0x7c00+len(bytes.fromhex(code)),retired=len(ins)),{}))
    for name,body,changes in (
        ('cross-page',['0f0126ff0f'],{0xfff:b'\x10\0'}),
        ('EA32-cancellation',['670f01a308005321'],{8:b'\x10\0'}),
        ('readonly-ROM',['b800f0','8ed8','0f012600f0'],{})):
        ins=prefix+body+['f4'];regs=list(base);expected=literal(regs,flags=0x403,ip=0x7c00+len(bytes.fromhex(''.join(ins))),retired=len(ins))
        if name=='readonly-ROM':expected['registers'][0]=0xaabbf000;expected['segments'][3]=0xf000;expected['bases'][3]=0xf0000
        cases.append(('SMSW-'+name,''.join(ins),expected,changes))
    target=0x7c00+len(bytes.fromhex(''.join(prefix)))+6
    ins=prefix+['0f0126'+struct.pack('<H',target).hex(),'b8ffff','f4'];code=''.join(ins);regs=list(base);regs[0]=0xaabb0010
    cases.append(('SMSW-next-instruction-SMC',code,literal(regs,flags=0x403,ip=0x7c00+len(bytes.fromhex(code)),retired=len(ins)),{target:b'\x10\0'}))
    return cases


def memory_bios_cases(rom):
    """Independent virtual-BIOS API literals and forward-word RAM equations.

    Firmware frames are actual guest instructions, not normalized afterward.
    The expected memory recipe follows the IBM table/copy contract, not the
    implementation's provider/cache helpers or instruction dispatch.
    """
    cases=[]
    initial_regs=[0xdead0000,0x11223344,0x55667788,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
    def setregs(regs):return ['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]
    def finish(name,ins,regs,flags,ret,changes,gate=1,done=0):
        code=bytes.fromhex(''.join(ins));expected=literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins)+12);expected['A20']=gate
        changes=dict(changes);changes[0x7bf4]=struct.pack('<6H',flags&~0x300,regs[0]&65535,0x5678,ret,0,flags)
        cases.append((name,code.hex(),expected,changes,{},dict(done=done)))
    for ax,result,gate in ((0x8800,0x1c00,1),(0x88ff,0x1c00,1),(0x2400,0,0),(0x2401,1,1),(0x2402,1,1),(0x2403,0x8603,1),(0xe820,0x8620,1),(0xc000,0x8600,1)):
        for flags in (0x8d7,0x7cd7):
            regs=list(initial_regs);regs[0]|=ax;ins=['fa']+setregs(regs)+['68'+struct.pack('<H',flags).hex(),'9d']
            ret=0x7c00+len(bytes.fromhex(''.join(ins)))+2;ins+=['cd15','f4'];regs[0]=0xdead0000|result
            out=flags|1 if ax in(0x2403,0xe820,0xc000)else flags&~1
            finish(f'memory-query-{ax:x}-{flags:x}',ins,regs,out,ret,{},gate)
    pattern=bytes((i*37+11)&255 for i in range(4096))
    parameters=[
        ('word-preserve',3,0x5000,0x3000,0xffff,0xffff,0x93,0x93,True,0),
        ('512-high-target',256,0x5000,0x200000,511,511,0x92,0xf2,True,0),
        ('1536-endpoint',768,0x5000,0x7ffa00,1535,1535,0xf2,0x92,True,0),
        ('word-overlap-right',256,0x5000,0x5001,511,511,0x93,0x93,True,0),
        ('word-overlap-left',256,0x5001,0x5000,511,511,0x93,0x93,True,0),
        ('table-alias',256,0x5000,0x7d00,4096,4096,0xf2,0xf2,True,0),
        ('ROM-source',256,0xff000,0x118000,4096,4096,0xf2,0xf2,True,0),
        ('zero-count-loads',0,0x5000,0x118000,0,0,0xf2,0xf2,True,0),
        ('limit-error',256,0x5000,0x200000,510,511,0x93,0x93,False,0),
        ('endpoint-error',256,0x5000,0x7fff00,511,511,0x93,0x93,False,0),
        ('ROM-target-error',256,0x5000,0xff000,511,511,0x93,0x93,False,0),
        ('not-present',3,0x5000,0x3000,5,5,0x72,0x93,False,0),
        ('code-type',3,0x5000,0x3000,5,5,0xfa,0x93,False,0),
        ('system-type',3,0x5000,0x3000,5,5,0x82,0x93,False,0),
        ('read-only-profile',3,0x5000,0x3000,5,5,0xf0,0x93,False,0),
        ('expand-down-profile',3,0x5000,0x3000,5,5,0xf6,0x93,False,0),
        ('reserved-descriptor',3,0x5000,0x3000,5,5,0x93,0x93,False,1),
        ('count-too-large',0x8001,0x5000,0x3000,0xffff,0xffff,0x93,0x93,False,0),
        ('maximum-count',0x8000,0x10000,0x7f0000,0xffff,0xffff,0x92,0xf2,True,0),
        ('late-spill',2049,0x5000,0x3000,4097,4097,0x93,0x93,True,0),
        ('native-transfer',3,0x5000,0x3000,5,5,0x92,0xf2,True,0)]
    for name,count,source,target,slimit,tlimit,saccess,taccess,valid,reserved in parameters:
        table=bytearray(48);table[16:24]=struct.pack('<HHBBH',slimit,source&65535,source>>16,saccess,reserved);table[24:32]=struct.pack('<HHBBH',tlimit,target&65535,target>>16,taccess,0)
        regs=list(initial_regs);ins=['fa']
        if name=='maximum-count':ins+=['b80010','8ec0','b85aa5','bf0000','b90080','f3ab','b80000','8ec0']
        ins+=setregs(regs)+['b80802','bb0050','b90200','ba0000']
        disk_ret=0x7c00+len(bytes.fromhex(''.join(ins)))+2;ins+=['cd13','be007d','b9'+struct.pack('<H',count).hex(),'b85a87','68d708','9d']
        ret=0x7c00+len(bytes.fromhex(''.join(ins)))+2;ins+=['cd15']
        if name=='native-transfer':ins+=['66a10030','8b1e0430']
        ins+=['f4'];code=bytes.fromhex(''.join(ins));assert len(code)<256
        sector=bytearray(512);sector[:len(code)]=code;sector[256:304]=table;sector[510:]=b'\x55\xaa'
        ram=owned_firmware(initial(sector,rom,9));ram[0x5000:0x6000]=pattern
        if name=='maximum-count':ram[0x10000:0x20000]=b'\x5a\xa5'*32768
        # Previous disk firmware residue, then the real caller INT15 frame.
        struct.pack_into('<6H',ram,0x7bf4,2,8,0x5678,disk_ret,0,2)
        struct.pack_into('<3H',ram,0x7bfa,ret,0,0x8d7)
        if valid:
            ram[0x7d08:0x7d0e]=bytes.fromhex('ffff007d0000');ram[0x7d0e:0x7d10]=bytes(2)
            ram[0x7d20:0x7d28]=bytes.fromhex('ffff00000f9b0000');ram[0x7d28:0x7d30]=bytes.fromhex('ffff000000930000')
            ram[0x7d15]|=1;ram[0x7d1d]|=1
            for i in range(count):
                pair=bytes(ram[source+2*i:source+2*i+2]);ram[target+2*i:target+2*i+2]=pair
        flags=0x8d6 if valid else 0x897;outax=0x5a if valid else 0x25a
        struct.pack_into('<6H',ram,0x7bf4,flags,outax,0x5678,ret,0,flags)
        regs[0]=0xdead0000|outax;regs[1]=0x11220000|count;regs[2]=0x55660000;regs[3]=0x99aa5000;regs[6]=0xabcd7d00
        if name=='native-transfer':regs[0]=0x7a55300b;regs[3]=0x99aac49f
        expected=literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins)+24);expected['A20']=0 if valid else 1
        ranges=[(0x5000,0x6000),(0x7bf4,0x7c00),(0x7d00,0x7d30)]
        if name=='maximum-count':ranges.append((0x10000,0x20000))
        if valid and count:ranges.append((target,target+count*2))
        merged=[]
        for lo,hi in sorted(ranges):
            if merged and lo<=merged[-1][1]:merged[-1]=(merged[-1][0],max(hi,merged[-1][1]))
            else:merged.append((lo,hi))
        changes={lo:bytes(ram[lo:hi])for lo,hi in merged}
        cases.append(('memory87-'+name,bytes(sector).hex(),expected,changes,{512:pattern},dict(done=count if valid else 0)))
    return cases


INDIRECT_FRONTIERS=(
    ('FE-extension-before-EA','fafe16ffff','fe16',literal(ip=0x7c01,retired=1)),
    ('FF-far-register-excluded','faffd8','ffd8',literal(ip=0x7c01,retired=1)),
    ('FF-invalid-before-EA','faff3effff','ff3e',literal(ip=0x7c01,retired=1)),
    ('far-EIP-limit','fa66ea00000100c007','66ea00000100c007',literal(ip=0x7c01,retired=1)),
    ('indirect-EIP-limit','fa66b80000010066ffe0','66ffe0',literal([0x10000,0,0,0,0x7c00,0,0,0],ip=0x7c07,retired=2)),
    ('CALL-source-before-stack','fa66bc0100000066ff16ffff','66ff16ffff',literal([0,0,0,0,1,0,0,0],ip=0x7c07,retired=2)))


def architecture(raw):
    return dict(registers=list(struct.unpack_from('<8I', raw)),
                segments=list(struct.unpack_from('<6H', raw, 32)),
                bases=list(struct.unpack_from('<6I', raw, 44)),
                limits=list(struct.unpack_from('<6I', raw, 68)),
                access=list(raw[92:98]), attributes=list(raw[98:104]),
                tables=[list(struct.unpack_from('<HI', raw, p)) for p in (104, 110)],
                **dict(zip(('cr0', 'cr2', 'cr3', 'EIP', 'EFLAGS', 'retired'),
                           struct.unpack_from('<6I', raw, 116))), A20=raw[140], CPL=raw[141])


def arithmetic_cases():
    # Independent integer equations; no native flags, decoder table or product
    # code is used to compute expected values. Logical AF=0 is v1's explicit
    # selected undefined-bit policy, not claimed to be a manufacturer rule.
    def result_flags(operation, bits, left, right, carry):
        mask=(1<<bits)-1;sign=1<<(bits-1)
        if operation in ('ADD','ADC'):
            total=left+right+(carry if operation=='ADC' else 0)
            value=total&mask;cf=int(total>mask);of=int(bool((~(left^right)&(left^value))&sign));af=int(bool((left^right^value)&16))
        elif operation in ('SUB','SBB','CMP'):
            total=left-right-(carry if operation=='SBB' else 0)
            value=total&mask;cf=int(total<0);of=int(bool(((left^right)&(left^value))&sign));af=int(bool((left^right^value)&16))
        else:
            value={'OR':left|right,'AND':left&right,'XOR':left^right,'TEST':left&right}[operation]
            cf=of=af=0
        pf=int((value&255).bit_count()%2==0)
        return value,2|cf|pf*4|af*16|int(value==0)*64|int(bool(value&sign))*128|of*2048
    cases=[]
    for bits in (8,16,32):
        mask=(1<<bits)-1;sign=1<<(bits-1)
        for operation,opcode in (('ADD',0x04),('OR',0x0c),('ADC',0x14),('SBB',0x1c),('AND',0x24),('SUB',0x2c),('XOR',0x34),('CMP',0x3c),('TEST',0xa8)):
            for index,(left,right,carry) in enumerate(((mask,1,0),(sign-1,1,0),(0,0,1),(sign,mask,1))):
                old=left if bits==32 else (0xa5367800|left if bits==8 else 0xa5360000|left)
                code=b'\xfa\x66\xb8'+struct.pack('<I',old)+(b'\xf9'if carry else b'')
                code+=(b'\x66'if bits==32 else b'')+bytes([opcode+int(bits!=8)])+right.to_bytes(bits//8,'little')+b'\xf4'
                value,flags=result_flags(operation,bits,left,right,carry)
                regs=[old,0,0,0,0x7c00,0,0,0]
                if operation not in ('CMP','TEST'):regs[0]=(old&~mask)|value
                cases.append((f'{operation}{bits}-{index}',code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=4+carry)))
    for bits in (16,32):
        mask=(1<<bits)-1;sign=1<<(bits-1)
        for decrement in (False,True):
            for reg in range(8):
                left=(sign-1 if reg%2==0 else 0) if not decrement else (sign if reg%2==0 else 0)
                carry=reg%2
                old=left if bits==32 else 0xa5360000|left
                code=b'\xfa\x66'+bytes([0xb8+reg])+struct.pack('<I',old)+(b'\xf9'if carry else b'')
                code+=(b'\x66'if bits==32 else b'')+bytes([0x40+reg+8*decrement])+b'\xf4'
                value,flags=result_flags('SUB'if decrement else'ADD',bits,left,1,0);flags=(flags&~1)|carry
                regs=[0,0,0,0,0x7c00,0,0,0];regs[reg]=(old&~mask)|value
                cases.append((f'{"DEC"if decrement else"INC"}{bits}-reg{reg}',code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=4+carry)))
    return cases


def v2_shift_equation(op, value, source, width, raw, flags):
    # Preserve the v1 reference and its later-Intel undefined-bit mask.
    # V2 follows the observed CPU carry at exactly one operand width.
    from test_shift import equation
    result, flags, mask = equation(op, value, source, width, raw, flags)
    if op in ('shl', 'shr') and raw & 31 == width * 8:
        bit = 0 if op == 'shl' else width * 8 - 1
        flags = (flags & ~1) | ((value >> bit) & 1)
    return result, flags, mask


def shift_cases():
    equation = v2_shift_equation
    cases=[]
    for width in (1,2,4):
        bits=width*8;mask=(1<<bits)-1;value=(1<<(bits-1))|5
        old=value if width==4 else((0xa5367800 if width==1 else 0xa5360000)|value)
        for ext,op in enumerate(('rol','ror','rcl','rcr','shl','shr',None,'sar')):
            if op is None:continue
            for count in sorted({0,1,bits,bits+1,31,32,33,255}):
                for form in (('imm','CL','one')if count==1 else('imm','CL')):
                    ins=['fa','66b8'+old.to_bytes(4,'little').hex(),'66b9'+(0xcafe0000|count).to_bytes(4,'little').hex(),'68d708','9d']
                    opcode={'imm':0xc0,'CL':0xd2,'one':0xd0}[form]+int(width!=1)
                    ins+=[('66'if width==4 else'')+bytes([opcode,0xc0|ext<<3]).hex()+(bytes([count]).hex()if form=='imm'else''),'f4']
                    result,flags,_=equation(op,value,0,width,count,0x8d7)
                    code=bytes.fromhex(''.join(ins));regs=[(old&~mask)|result,0xcafe0000|count,0,0,0x7c00,0,0,0]
                    cases.append((f'shift-{op}{bits}-{form}-{count}',code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins)),{0x7bfe:b'\xd7\x08'}))
        for ext,op in ((2,'rcl'),(4,'shl'),(5,'shr'),(7,'sar')):
            for count in (0,1,31):
                prefix='66'if width==4 else''
                ins=['fa','66b8'+old.to_bytes(4,'little').hex(),prefix+'a3ff0f','c606fe0f5a','c606'+(0xfff+width).to_bytes(2,'little').hex()+'5a','68d708','9d',prefix+bytes([0xc0+int(width!=1),6|ext<<3]).hex()+'ff0f'+bytes([count]).hex(),'f4']
                result,flags,_=equation(op,value,0,width,count,0x8d7)
                code=bytes.fromhex(''.join(ins));regs=[old,0,0,0,0x7c00,0,0,0]
                changes={0x7bfe:b'\xd7\x08',0xffe:b'Z',0xfff:result.to_bytes(width,'little'),0xfff+width:b'Z'}
                cases.append((f'shift-memory-{op}{bits}-{count}',code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins)),changes))
    for opcode,ext,old,result,flags in ((0xd2,4,0xcafe0081,0xcafe0002,0x813),(0xd3,3,0xcafe0001,0xcafe8000,0x8d7)):
        ins=['fa','66b9'+old.to_bytes(4,'little').hex(),'68d708','9d',bytes([opcode,0xc1|ext<<3]).hex(),'f4'];code=bytes.fromhex(''.join(ins))
        cases.append((f'shift-CL-destination-alias-{opcode}',code.hex(),literal([0,result,0,0,0x7c00,0,0,0],flags=flags,ip=0x7c00+len(code),retired=len(ins)),{0x7bfe:b'\xd7\x08'}))
    ins=['fa','c706ff0f0180','66c706fc7fc126ff0f','c606008001','c6060180f4','68d708','9d']
    before=bytes.fromhex(''.join(ins));code=before+b'\xe9'+struct.pack('<H',0x7ffc-(0x7c00+len(before)+3))
    cases.append(('shift-imm-refill-after-destination',code.hex(),literal(flags=0x813,ip=0x8002,retired=len(ins)+3),{0x7bfe:b'\xd7\x08',0xfff:b'\x02\0',0x7ffc:bytes.fromhex('c126ff0f01f4')}))
    ins=['fa','66c706ff0f05000080','68d708','9d','6766c12dff0f000001','f4'];code=bytes.fromhex(''.join(ins))
    cases.append(('shift-EA32-cross-page',code.hex(),literal(flags=0x813,ip=0x7c00+len(code),retired=len(ins)),{0x7bfe:b'\xd7\x08',0xfff:bytes.fromhex('02000040')}))
    ins=['fa','b800f0','8ec0','68d708','9d','26c02e80ff01','f4'];code=bytes.fromhex(''.join(ins))
    state=literal([0xf000,0,0,0,0x7c00,0,0,0],flags=0x813,ip=0x7c00+len(code),retired=len(ins));state['segments'][0]=0xf000;state['bases'][0]=0xf0000
    cases.append(('shift-readonly-ROM',code.hex(),state,{0x7bfe:b'\xd7\x08'}))
    ins=['fa','66b805000080','66b92100feca','66d3d0','66d1d8','66c1c01f','66c1f81f','b80180','a3ff0f','c126ff0f01','8b1eff0f','f4'];code=bytes.fromhex(''.join(ins))
    cases.append(('shift-native-mixed-readback',code.hex(),literal([0xffff8001,0xcafe0021,0,2,0x7c00,0,0,0],flags=0x803,ip=0x7c2b,retired=12),{0xfff:b'\x02\0'}))
    return cases


SHIFT_FRONTIERS=(('shift-extension-before-EA','fac036ffff01','c036'),
                 ('shift-whole-limit-before-imm','fac126ffff01','c126ffff'),
                 ('shift-zero-still-validates-limit','fac126ffff00','c126ffff'))


def pointer_cases():
    cases=[]
    for opcode,segment in ((0xc4,0),(0xc5,3)):
        for wide in (False,True):
            for start in (0x1000,0xffb,0xffc,0xffd,0xffe,0xfff):
                value=0x89abcdef if wide else 0x4321;selector=0x1234
                data=value.to_bytes(4 if wide else 2,'little')+selector.to_bytes(2,'little')
                ins=['fa']+['c606'+(start+i).to_bytes(2,'little').hex()+bytes([byte]).hex()for i,byte in enumerate(data)]
                ins+=['66b8ddccbbaa',('66'if wide else'')+bytes([opcode,6]).hex()+start.to_bytes(2,'little').hex(),'f4']
                code=bytes.fromhex(''.join(ins));state=literal([value if wide else 0xaabb4321,0,0,0,0x7c00,0,0,0],ip=0x7c00+len(code),retired=len(ins))
                state['segments'][segment]=selector;state['bases'][segment]=selector*16
                cases.append((f'pointer-{opcode:02X}-{32 if wide else 16}-{start:04X}',code.hex(),state,{start:data}))
    ins=['fa','66c706001034120001','bb0010','c51f','f4'];code=bytes.fromhex(''.join(ins))
    state=literal([0,0,0,0x1234,0x7c00,0,0,0],ip=0x7c00+len(code),retired=len(ins));state['segments'][3]=0x100;state['bases'][3]=0x1000
    cases.append(('pointer-old-BX-EA',code.hex(),state,{0x1000:bytes.fromhex('34120001')}))
    ins=['fa','66c70600107856bc9a','b80001','8ed8','bb0000','c51f','f4'];code=bytes.fromhex(''.join(ins))
    state=literal([0x100,0,0,0x5678,0x7c00,0,0,0],ip=0x7c00+len(code),retired=len(ins));state['segments'][3]=0x9abc;state['bases'][3]=0x9abc0
    cases.append(('pointer-old-DS-base',code.hex(),state,{0x1000:bytes.fromhex('7856bc9a')}))
    ins=['fa','b800b8','8ed8','c4060000','f4'];code=bytes.fromhex(''.join(ins))
    state=literal([0x720,0,0,0,0x7c00,0,0,0],ip=0x7c00+len(code),retired=len(ins));state['segments'][3]=0xb800;state['bases'][3]=0xb8000;state['segments'][0]=0x720;state['bases'][0]=0x7200
    cases.append(('pointer-video-source',code.hex(),state,{}))
    ins=['fa','66c70600107856bc9a','b80001','8ed0','b8ffff','8ed8','bb0000','36c51f','f4'];code=bytes.fromhex(''.join(ins))
    state=literal([65535,0,0,0x5678,0x7c00,0,0,0],ip=0x7c00+len(code),retired=len(ins));state['segments'][2:4]=[0x100,0x9abc];state['bases'][2:4]=[0x1000,0x9abc0]
    cases.append(('pointer-old-SS-override',code.hex(),state,{0x1000:bytes.fromhex('7856bc9a')}))
    ins=['fa','66c706ff0fefcdab89','c70603103412','6766c51dff0f0000','f4'];code=bytes.fromhex(''.join(ins))
    state=literal([0,0,0,0x89abcdef,0x7c00,0,0,0],ip=0x7c00+len(code),retired=len(ins));state['segments'][3]=0x1234;state['bases'][3]=0x12340
    cases.append(('pointer-EA32',code.hex(),state,{0xfff:bytes.fromhex('efcdab893412')}))
    ins=['fa','66c706ff0f7856aa00','66bc007c3412','c526ff0f','f4'];code=bytes.fromhex(''.join(ins))
    state=literal([0,0,0,0,0x12345678,0,0,0],ip=0x7c00+len(code),retired=len(ins));state['segments'][3]=0xaa;state['bases'][3]=0xaa0
    cases.append(('pointer-guest-SP-not-native-SP',code.hex(),state,{0xfff:bytes.fromhex('7856aa00')}))
    ins=['fa','b83412','8ec0','26c7060000a55a','66c706ff0fefcdab89','c70603103412','66b8ddccbbaa','66c506ff0f','8b1e0000','f4'];code=bytes.fromhex(''.join(ins))
    state=literal([0x89abcdef,0,0,0x5aa5,0x7c00,0,0,0],ip=0x7c2c,retired=10);state['segments'][0]=state['segments'][3]=0x1234;state['bases'][0]=state['bases'][3]=0x12340
    cases.append(('pointer-native-segment-readback',code.hex(),state,{0xfff:bytes.fromhex('efcdab893412'),0x12340:b'\xa5Z'}))
    return cases


def multiply_cases():
    from test_muldiv import equation
    cases=[];defaults=[0,0,0,0,0x7c00,0,0,0]
    def setup(values,extra=()):
        return ['fa','68d708','9d']+['66'+bytes([0xb8+i]).hex()+v.to_bytes(4,'little').hex()for i,v in enumerate(values)if v!=defaults[i]]+list(extra)
    def add(name,ins,regs,flags,changes=None):
        code=bytes.fromhex(''.join(ins));mem={0x7bfe:b'\xd7\x08'};mem.update(changes or{})
        cases.append((name,code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins)),mem))
    for width in (1,2,4):
        bits=8*width;mask=(1<<bits)-1;sign=1<<(bits-1);prefix='66'if width==4 else''
        for signed in (False,True):
            op='imul'if signed else'mul';extension=5 if signed else 4
            for n,(left,right)in enumerate(((0,0),(1,mask),(mask,1),(mask,mask),(sign,2),(sign,mask),(sign-1,2),(sign-1,1),(123,17))):
                values=defaults.copy();values[0]=left if width==4 else((0xaabbcc00 if width==1 else 0xaabb0000)|left);values[2]=0x33445566;values[3]=right if width==4 else((0x55667700 if width==1 else 0x55660000)|right)
                regs,flags,error=equation(op,width,values,right,0x8d7);assert error is None
                ins=setup(values)+[prefix+bytes([0xf6+int(width!=1),0xc3|extension<<3]).hex(),'f4']
                add(f'product-{op}{bits}-{n}',ins,regs,flags)
            left=sign|1;right=mask;values=defaults.copy();values[0]=left if width==4 else(0xaabb0000|left);values[2]=0x33445566
            store=('c606'if width==1 else prefix+'c706')+'ff0f'+right.to_bytes(width,'little').hex()
            ins=setup(values,[store])+[prefix+bytes([0xf6+int(width!=1),6|extension<<3]).hex()+'ff0f','f4']
            regs,flags,_=equation(op,width,values,right,0x8d7)
            add(f'product-{op}{bits}-memory-cross',ins,regs,flags,{0xfff:right.to_bytes(width,'little')})
        for extension,op in ((0,'test'),(2,'not'),(3,'neg')):
            for n,value in enumerate((0,1,sign,mask,sign-1)):
                values=defaults.copy();values[3]=(0x55667700 if width==1 else(0x55660000 if width==2 else 0))|value
                immediate=0xa55a0fa5&mask;result=(value&immediate)if op=='test'else((~value if op=='not'else -value)&mask)
                regs=values.copy();flags=0x8d7
                if op!='test':regs[3]=(values[3]&~mask)|result
                if op!='not':
                    flags=(flags&~0x8d5)|int((result&255).bit_count()%2==0)*4|int(result==0)*64|int(bool(result&sign))*128
                    if op=='neg':flags|=int(value!=0)|int(value==sign)*0x800|((value^result)&0x10)
                ins=setup(values)+[prefix+bytes([0xf6+int(width!=1),0xc3|extension<<3]).hex()+(immediate.to_bytes(width,'little').hex()if op=='test'else''),'f4']
                add(f'group3-{op}{bits}-{n}',ins,regs,flags)
                if n in(0,2):
                    store=('c606'if width==1 else prefix+'c706')+'ff0f'+value.to_bytes(width,'little').hex()
                    memregs=values.copy();ins=setup(values,[store])+[prefix+bytes([0xf6+int(width!=1),6|extension<<3]).hex()+'ff0f'+(immediate.to_bytes(width,'little').hex()if op=='test'else''),'f4']
                    add(f'group3-{op}{bits}-memory-{n}',ins,memregs,flags,{0xfff:(value if op=='test'else result).to_bytes(width,'little')})
    for width in (2,4):
        bits=width*8;mask=(1<<bits)-1;sign=1<<(bits-1);prefix='66'if width==4 else''
        for form in ('two','full','short'):
            for dest in range(8):
                for n,(left,right)in enumerate(((mask-1,3),(sign,sign))):
                    values=defaults.copy();values[2]=0x33445566;values[dest]=left if width==4 else(0xaa550000|left);values[3]=right if width==4 else(0x55660000|right)
                    immediate=(-2 if n==0 else -128)if form=='short'else(2 if n==0 else mask)
                    opcode='0faf'if form=='two'else('69'if form=='full'else'6b')
                    tail=''if form=='two'else((immediate&255).to_bytes(1,'little').hex()if form=='short'else(immediate&mask).to_bytes(width,'little').hex())
                    ins=setup(values)+[prefix+opcode+bytes([0xc3|dest<<3]).hex()+tail,'f4']
                    regs,flags,_=equation('imul',width,values,right,0x8d7,form='two'if form=='two'else'immediate',dest=dest,immediate=immediate)
                    add(f'product-explicit{bits}-{form}-r{dest}-{n}',ins,regs,flags)
            values=defaults.copy();values[3]=0xcafe0fff;right=mask-2;immediate=-2;store=prefix+'c706ff0f'+right.to_bytes(width,'little').hex()
            opcode='0faf'if form=='two'else('69'if form=='full'else'6b');tail=''if form=='two'else('fe'if form=='short'else(immediate&mask).to_bytes(width,'little').hex())
            ins=setup(values,[store])+[prefix+opcode+'1f'+tail,'f4']
            regs,flags,_=equation('imul',width,values,right,0x8d7,form='two'if form=='two'else'immediate',dest=3,immediate=immediate)
            add(f'product-explicit{bits}-{form}-old-BX-memory',ins,regs,flags,{0xfff:right.to_bytes(width,'little')})
    for name,opcode,wide,left,source_reg in (
            ('AL-square',0xf6,False,0xaabb0304,0),('AH-old',0xf6,False,0xaabb0304,4),
            ('AX-square',0xf7,False,0xaabbffff,0),('EAX-square',0xf7,True,0xffff0001,0),
            ('DX-old',0xf7,False,0xaabbffff,2),('EDX-old',0xf7,True,0xffffffff,2)):
        width=4 if wide else(1 if opcode==0xf6 else 2);mask=(1<<(width*8))-1
        values=defaults.copy();values[0]=left;values[2]=0x11220002
        operand=((left>>8)&255)if source_reg==4 else values[source_reg]&mask
        regs,flags,_=equation('mul',width,values,operand,0x8d7)
        add('product-alias-'+name,setup(values)+[('66'if wide else'')+bytes([opcode,0xe0|source_reg]).hex(),'f4'],regs,flags)
    for name,opcode,values in (
            ('cbw-pos','98',[0xaabb007f,0,0x11223344,0,0x7c00,0,0,0]),('cbw-neg','98',[0xaabb0080,0,0x11223344,0,0x7c00,0,0,0]),
            ('cwde-pos','6698',[0xaabb7fff,0,0x11223344,0,0x7c00,0,0,0]),('cwde-neg','6698',[0xaabb8000,0,0x11223344,0,0x7c00,0,0,0]),
            ('cwd-pos','99',[0xaabb7fff,0,0x11223344,0,0x7c00,0,0,0]),('cwd-neg','99',[0xaabb8000,0,0x11223344,0,0x7c00,0,0,0]),
            ('cdq-pos','6699',[0x7fff8000,0,0x11223344,0,0x7c00,0,0,0]),('cdq-neg','6699',[0x80000000,0,0x11223344,0,0x7c00,0,0,0])):
        regs,flags,_=equation(name.split('-')[0],4,values,0,0x8d7)
        add('product-extend-'+name,setup(values)+[opcode,'f4'],regs,flags)
    ins=['fa','66b8ffffffff','66bbffffffff','66f7e3','666bc0ff',
         'c706ff0f0300','b80200','bb0300','f726ff0f','b304','f6e3',
         'f6d0','f6d8','f6c00f','98','6698','6699','f4']
    code=bytes.fromhex(''.join(ins))
    cases.append(('product-native-mixed-readback',code.hex(),
                  literal([25,0,0,0xffff0004,0x7c00,0,0,0],flags=6,
                          ip=0x7c00+len(code),retired=18),{0xfff:b'\x03\x00'}))
    cases.append(('product-NOT-code-SMC','faf616077cb834edf4',
                  literal([0x1234,0,0,0,0x7c00,0,0,0],ip=0x7c09,retired=4),{0x7c07:b'\x12'}))
    for op,encoding,value,flags in (('NEG','f6dc',0xaabb8000,0x883),
                                    ('NOT','f6d4',0xaabb7f00,0x8d7),
                                    ('TEST','f6c4ff',0xaabb8000,0x82)):
        values=defaults.copy();values[0]=0xaabb8000;regs=values.copy();regs[0]=value
        add('product-AH-'+op,setup(values)+[encoding,'f4'],regs,flags)
    # EA32 is computed from the full original EBX; ordinary real offset limits
    # admit cancellation, without pretending an oversized real segment exists.
    values=defaults.copy();values[0]=0xaabbfffe;values[3]=0xdead1001
    ins=setup(values,['c706ff0f0300'])+['67f7a3feff5221','f4']
    regs,flags,_=equation('mul',2,values,3,0x8d7)
    add('product-EA32-high-cancellation',ins,regs,flags,{0xfff:b'\x03\x00'})
    return cases


def divide_cases():
    from test_muldiv import equation
    cases=[];defaults=[0,0,0,0,0x7c00,0,0,0]
    def setup(values):
        return ['fa','68d708','9d']+['66'+bytes([0xb8+i]).hex()+v.to_bytes(4,'little').hex()for i,v in enumerate(values)if v!=defaults[i]]
    for width in (1,2,4):
        bits=width*8;mask=(1<<bits)-1;sign=1<<(bits-1);prefix='66'if width==4 else''
        for op in ('div','idiv'):
            pairs=((0,1),(1,1),(mask,1),(mask,mask),((mask-1)*mask+mask-1,mask),(sign*sign+17,sign+1))if op=='div'else((0,1),(-1,1),(-7,3),(7,-3),(-7,-3),(-sign,1),(-((sign-1)*sign),sign),((sign-1)**2+1,sign-1))
            for n,(dividend,divisor)in enumerate(pairs):
                values=defaults.copy();values[0]=(dividend&65535)|0xaabb0000 if width==1 else((dividend&mask)|(0xaabb0000 if width==2 else 0))
                values[2]=0x33445566 if width==1 else(((dividend>>bits)&mask)|(0x33440000 if width==2 else 0))
                values[3]=(divisor&mask)|(0x55667700 if width==1 else(0x55660000 if width==2 else 0))
                regs,flags,error=equation(op,width,values,divisor,0x8d7);assert error is None
                opcode=bytes([0xf6+int(width!=1),0xf3+int(op=='idiv')*8]).hex()
                for memory in (False,True):
                    ins=setup(values);changes={0x7bfe:b'\xd7\x08'}
                    if memory:
                        data=(divisor&mask).to_bytes(width,'little');ins+=[('c606'if width==1 else prefix+'c706')+'ff0f'+data.hex()];changes[0xfff]=data
                        opcode_mem=bytes([0xf6+int(width!=1),0x36+int(op=='idiv')*8]).hex()+'ff0f'
                    ins+=[prefix+(opcode_mem if memory else opcode),'f4'];code=bytes.fromhex(''.join(ins))
                    cases.append((f'division-{op}{bits}-{n}-'+('memory'if memory else'register'),code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins)),changes))
            for failure in ('zero','overflow'):
                values=defaults.copy();values[0]=(sign-1 if failure=='zero'else(sign if op=='idiv'else 0))|(0xaabb0000 if width!=4 else 0)
                values[2]=0x33445566 if width==1 else(0x33440000 if width==2 else 0)
                values[3]=(0 if failure=='zero'else(mask if op=='idiv'else 1))|(0x55667700 if width==1 else(0x55660000 if width==2 else 0))
                if failure=='overflow':
                    if op=='div':
                        if width==1:values[0]=0xaabb0100
                        else:values[2]|=1
                    elif width==1:values[0]=0xaabbff80
                    else:values[2]|=mask
                old=values.copy();operand=values[3]&mask
                assert equation(op,width,old,operand,0x8d7)[2]is not None
                handler='bb0100'
                repaired=values.copy()
                if failure=='overflow'and op=='div':
                    handler='b80000'if width==1 else(prefix+'ba'+'00'*width)
                    if width==1:repaired[0]&=0xffff0000
                    else:repaired[2]&=~mask
                else:repaired[3]=(repaired[3]&0xffff0000)|1
                regs,flags,error=equation(op,width,repaired,repaired[3]&mask,0x8d7);assert error is None
                ins=setup(values)+['c7060000807c','c70602000000']
                fault_ip=0x7c00+len(bytes.fromhex(''.join(ins)))
                ins+=[prefix+bytes([0xf6+int(width!=1),0xf3+int(op=='idiv')*8]).hex(),'f4']
                code=bytes.fromhex(''.join(ins));end=0x7c00+len(code)
                code=code.ljust(128,b'\0')+bytes.fromhex(handler+'cf')
                changes={0:bytes.fromhex('807c0000'),0x7bfa:struct.pack('<3H',fault_ip,0,0x8d7)}
                cases.append((f'division-fault-{op}{bits}-{failure}',code.hex(),literal(regs,flags=flags,ip=end,retired=len(ins)+2),changes))
    return cases


PRODUCT_FRONTIERS=(('product-invalid-before-EA','faf70effff','f70e'),
                   ('product-source-limit','fa66f726fdff','66f726fdff'),
                   ('product-NEG-limit','fa66f71efdff','66f71efdff'),
                   ('product-TEST-source-before-immediate','fa66f706fdff','66f706fdff'),
                   ('product-IMUL-source-before-immediate','fa666906fdff','666906fdff'))


POINTER_FRONTIERS=(('pointer-register-excluded','fac5c0','c5c0'),
                   ('pointer-whole-limit16','fac406fdff','c406fdff'),
                   ('pointer-whole-limit32','fa66c506fbff','66c506fbff'))


def far_return_cases():
    cases=[]
    for width in (2,4):
        prefix='66'if width==4 else''
        for selector in (0,0x7c0):
            offset=0x7c80-selector*16
            for sp in (0,0x12341005,0x56787c00):
                for adjustment in (None,4,0xffff):
                    ins=['fa','68d708','9d','66b8ddccbbaa','66bc'+sp.to_bytes(4,'little').hex(),prefix+'68'+((0xabcd0000 if width==4 else 0)|selector).to_bytes(width,'little').hex(),prefix+'68'+offset.to_bytes(width,'little').hex(),prefix+('cb'if adjustment is None else'ca'+adjustment.to_bytes(2,'little').hex())]
                    code=bytes.fromhex(''.join(ins)).ljust(128,b'\0')+bytes.fromhex('b8efbef4')
                    regs=[0xaabbbeef,0,0,0,(sp&0xffff0000)|((sp+(adjustment or 0))&65535),0,0,0]
                    state=literal(regs,flags=0x8d7,ip=offset+4,retired=len(ins)+2);state['segments'][1]=selector;state['bases'][1]=selector*16
                    changes={0x7bfe:b'\xd7\x08',(sp-width)&65535:((0xabcd0000 if width==4 else 0)|selector).to_bytes(width,'little'),(sp-2*width)&65535:offset.to_bytes(width,'little')}
                    cases.append((f'far-return-{width*8}-cs{selector:04x}-sp{sp:08x}-adjust'+('none'if adjustment is None else f'{adjustment:04x}'),code.hex(),state,changes))
        ins=['fa','68d708','9d','bb0010','8ed3','66b8ddccbbaa','66bc05103412',prefix+'68'+(0x7c0).to_bytes(width,'little').hex(),prefix+'68'+(0x80).to_bytes(width,'little').hex(),'2e67'+prefix+'cb']
        code=bytes.fromhex(''.join(ins)).ljust(128,b'\0')+bytes.fromhex('b8efbef4')
        state=literal([0xaabbbeef,0,0,0x1000,0x12341005,0,0,0],flags=0x8d7,ip=0x84,retired=len(ins)+2)
        state['segments'][1]=0x7c0;state['bases'][1]=0x7c00;state['segments'][2]=0x1000;state['bases'][2]=0x10000
        cases.append((f'far-return-{width*8}-oldSS-inert-overrides',code.hex(),state,{0x7bfe:b'\xd7\x08',0x11005-width:(0x7c0).to_bytes(width,'little'),0x11005-2*width:(0x80).to_bytes(width,'little')}))
    return cases


def far_jump_memory_cases():
    cases=[]
    for wide in (False,True):
        for source in (0x1000,0xffb,0xffc,0xffd,0xffe,0xfff,0x1003,0xfffa if wide else 0xfffc):
            for selector,offset in ((0x7c0,0x180),(0,0x7d80)):
                data=offset.to_bytes(4 if wide else 2,'little')+struct.pack('<H',selector)
                ins=['fa']+['c606'+struct.pack('<H',source+i).hex()+bytes([v]).hex()for i,v in enumerate(data)]
                regs=[0x12345678,0xaabbccdd,0x33445566,0x778899aa,0x12347c00,0,0,0]
                ins+=['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]
                ins+=['68d708','9d',('66'if wide else'')+'ff2e'+struct.pack('<H',source).hex()]
                code=bytes.fromhex(''.join(ins)).ljust(0x180,b'\0')+b'\xf4'
                state=literal(regs,flags=0x8d7,ip=offset+1,retired=len(ins)+1);state['segments'][1]=selector;state['bases'][1]=selector*16
                cases.append((f'far-jump-memory-{32 if wide else 16}-{source:x}-{selector:x}',code.hex(),state,{source:data,0x7bfe:b'\xd7\x08'}))
    # EA32 source cancellation uses full registers, CS override and actual
    # target code in the same physical page under a new selector.
    ins=['fa','66c706ff0f80010000','c7060310c007','66bb00000022','66beff0f00de','68d708','9d','2e6766ff2c33']
    code=bytes.fromhex(''.join(ins)).ljust(0x180,b'\0')+b'\xf4'
    state=literal([0,0,0,0x22000000,0x7c00,0,0xde000fff,0],flags=0x8d7,ip=0x181,retired=len(ins)+1);state['segments'][1]=0x7c0;state['bases'][1]=0x7c00
    cases.append(('far-jump-memory-EA32-CS-full-cancellation',code.hex(),state,{0xfff:bytes.fromhex('80010000c007'),0x7bfe:b'\xd7\x08'}))
    return cases


def far_call_cases():
    cases=[]
    for wide in (False,True):
        width=4 if wide else 2
        choices=[(form,sp,0x1000)for form in ('immediate','memory')for sp in (0,width,0x1001,0x7c00,0x7d90)]
        choices += [('memory',0x7c00,start)for start in (0xffb,0xffd,0xfff,0x7c00-width*2)]
        for form,sp,source in choices:
            regs=[0xaabb1234,0x11223344,0x55667788,0x99aabbcc,0x12340000|sp,0xddeeff00,0x1234abcd,0x87654321]
            ins=['fa']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]
            ins+=['68d708','9d'];changes={(sp-2)&65535:b'\xd7\x08'}
            pointer=(0x180).to_bytes(width,'little')+struct.pack('<H',0x7c0)
            if form=='memory':
                ins+=['c606'+struct.pack('<H',source+i).hex()+bytes([v]).hex()for i,v in enumerate(pointer)]
                changes[source]=pointer
            call=('66'if wide else'')+('9a'+pointer.hex()if form=='immediate'else'ff1e'+struct.pack('<H',source).hex())
            ret=0x7c00+len(bytes.fromhex(''.join(ins)+call));ins +=[call,'f4']
            code=bytes.fromhex(''.join(ins)).ljust(0x180,b'\0')+bytes.fromhex('b8efbe'+('66'if wide else'')+'cb')
            regs[0]=0xaabbbeef
            # Apply byte-ordered call-frame overlays AFTER pointer setup, so
            # source/frame aliases cannot accidentally use an updated selector.
            expected_bytes={at+i:v for at,data in changes.items()for i,v in enumerate(data)}
            for at,data in (((sp-width)&65535,bytes(width)),((sp-width*2)&65535,ret.to_bytes(width,'little'))):
                for i,v in enumerate(data):expected_bytes[at+i]=v
            changes={at:bytes([v])for at,v in expected_bytes.items()}
            cases.append((f'far-call-{32 if wide else 16}-{form}-SP{sp:x}-source{source:x}',code.hex(),literal(regs,flags=0x8d7,ip=ret+1,retired=len(ins)+2),changes))
    ins=['fa','66c706ff0f80010000','c7060310c007','66bb00000022','66beff0f00de','68d708','9d','2e6766ff1c33']
    ret=0x7c00+len(bytes.fromhex(''.join(ins)));ins+=['f4'];code=bytes.fromhex(''.join(ins)).ljust(0x180,b'\0')+bytes.fromhex('b8efbe66cb')
    cases.append(('far-call-CS-EA32-full-registers',code.hex(),literal([0xbeef,0,0,0x22000000,0x7c00,0,0xde000fff,0],flags=0x8d7,ip=ret+1,retired=len(ins)+2),{0xfff:bytes.fromhex('80010000c007'),0x7bf8:struct.pack('<II',ret,0)}))
    code=bytes.fromhex('fab800f08ed066bc88ff34129a8001c007').ljust(0x180,b'\0')+b'\xf4'
    state=literal([0xf000,0,0,0,0x1234ff84,0,0,0],ip=0x181,retired=6);state['segments'][1]=0x7c0;state['bases'][1]=0x7c00;state['segments'][2]=0xf000;state['bases'][2]=0xf0000
    cases.append(('far-call-readonly-stack-ignored-stores',code.hex(),state,{}))
    ins=['fa','66bc007c3412','68d708','9d','9a8001c007','89c3']
    pointer=bytes.fromhex('90010000c007')
    ins+=['c606'+struct.pack('<H',0xfff+i).hex()+bytes([v]).hex()for i,v in enumerate(pointer)]
    ins+=['66b82211bbaa','66ff1eff0f'];ret=0x7c00+len(bytes.fromhex(''.join(ins)));ins+=['f4']
    code=bytes.fromhex(''.join(ins)).ljust(0x180,b'\0')+bytes.fromhex('b8efbecb');code=code.ljust(0x190,b'\0')+bytes.fromhex('b8adde66cb')
    cases.append(('far-call-native-pair',code.hex(),literal([0xaabbdead,0,0,0xbeef,0x12347c00,0,0,0],flags=0x8d7,ip=ret+1,retired=len(ins)+4),{0xfff:pointer,0x7bf8:struct.pack('<II',ret,0)}))
    return cases


def bios_video_cases():
    # Literal text-device effects. INT33 deliberately routes through the same
    # owned stub so the frozen v1's direct INT10 shortcut is not the oracle.
    cases=[]
    def add(name,ax,bx=0,cx=0,dx=0,stores=(),changes=None,result=None):
        ins=['fa','c706cc0020fe','c706ce0000f0'];expected={0xcc:bytes.fromhex('20fe00f0')}
        for at,data in stores:
            video=at>=0xb8000
            if video:ins+=['b800b8','8ec0']
            for i,byte in enumerate(data):ins.append(('26'if video else'')+'c606'+struct.pack('<H',at+i-(0xb8000 if video else 0)).hex()+bytes([byte]).hex())
            if video:ins+=['b80000','8ec0']
            expected[at]=data
        regs=[0xaabb0000|ax,0xccdd0000|cx,0xeeff0000|dx,0x11220000|bx,0x12347c00,0x33445566,0x778899aa,0xbbccddee]
        ins+=['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]
        ins+=['68d708','9d'];return_ip=0x7c00+len(bytes.fromhex(''.join(ins)))+2
        ins+=['cd33','f4'];code=bytes.fromhex(''.join(ins))
        if changes:expected.update(changes)
        if result:
            for i,v in result.items():regs[i]=v
        expected[0x7bfa]=struct.pack('<3H',return_ip,0,0x8d7)
        cases.append(('video-'+name,code.hex(),literal(regs,flags=0x8d7,ip=0x7c00+len(code),retired=len(ins)+3),expected))
    add('TTY-S',0xe53,changes={0xb8000:b'S',0x450:b'\x01\0'})
    for char,pos,out in ((7,0x0203,0x0203),(8,0x0203,0x0202),(8,0x0200,0x0200),(13,0x0203,0x0200),(10,0x0203,0x0303),(65,0x024f,0x0300)):
        change={0x450:struct.pack('<H',out)}
        if char==65:change[0xb8000+2*(2*80+79)]=b'A'
        add('TTY-'+str(char)+'-'+str(pos),0xe00|char,stores=((0x450,struct.pack('<H',pos)),),changes=change)
    for page in (0,3,7):
        add('cursor-set-'+str(page),0x200,bx=page<<8,dx=0xfefd,changes={0x450+page*2:b'\xfd\xfe'})
        add('cursor-get-'+str(page),0x300,bx=page<<8,stores=((0x450+page*2,b'\xfd\xfe'),(0x460,b'\x12\x34')),result={1:0xccdd3412,2:0xeefffefd})
    add('cursor-set-ignore8',0x200,bx=0x800,dx=0xffff)
    add('cursor-shape',0x100,cx=0xfefd,changes={0x460:b'\xfd\xfe'})
    add('query-raw',0xf00,stores=((0x449,b'\x7f\x33'),(0x462,b'\x06')),result={0:0xaabb337f,3:0x11220600})
    for page in (0,1,3):
        add('page-'+str(page),0x500|page,changes={0x462:bytes([page]),0x44e:struct.pack('<H',page*4096)})
        add('read-cell-'+str(page),0x800,bx=page<<8,stores=((0x450+page*2,b'\x02\x01'),),result={0:0xaabb0720})
        for ah in (9,10):
            payload=(b'Q\x1e'if ah==9 else b'Q\x07')*3
            add('repeat-'+str(ah)+'-'+str(page),ah<<8|81,bx=page<<8|0x1e,cx=3,changes={0xb8000+page*4096:payload})
    for direction in (6,7):
        for count in (0,1,9):
            # Small independent three-row/two-column fixture, direct literal
            # expected rows; no product scroll routine is used by the oracle.
            stores=((0x450,b'\x05\x06'),)
            source=b'AA';fill=b' \x1e';change={}
            # Initial display consists of blank07 cells. Seed chars via guest
            # ES stores in separate future SMC cases; these verify fills/bounds.
            rows=([b' \x07'*2,b' \x07'*2,fill*2]if count==1 and direction==6 else
                  [fill*2,b' \x07'*2,b' \x07'*2]if count==1 else [fill*2]*3)
            for row,data in enumerate(rows):change[0xb8000+(row+1)*160+4]=data
            add('scroll-'+str(direction)+'-'+str(count),direction<<8|count,bx=0x1e00,cx=0x0102,dx=0x0303,stores=stores,changes=change)
    for char in (10,65):
        rows=b' \x07'*1920+b' \x07'*80
        if char==65:rows=rows[:(23*80+79)*2]+b'A'+rows[(23*80+79)*2+1:]
        add('TTY-bottom-'+str(char),0xe00|char,stores=((0x450,b'\x4f\x18'),),changes={0xb8000:rows,0x450:bytes([0 if char==65 else 79,24])})
    for ah in (0x10,0xff):add('XT-early-noop-'+str(ah),ah<<8|5)
    mode={0x449:bytes(30),0x4ea:b'\0\xb8',0xb8000:b' \x07'*8192}
    bda=bytearray(30)
    for at,v in ((0,3),(1,80),(4,16),(0x17,7),(0x18,6),(0x19,0),(0x1a,0xd4),(0x1b,3),(0x1c,0x29),(0x1d,0x30)):bda[at]=v
    mode[0x449]=bytes(bda)
    add('mode3-reset',3,changes=mode,result={0:0xaabb0607})
    for direction,rows in ((6,(b'CD',b'EF',b' \x1e')),(7,(b' \x1e',b'AB',b'CD'))):
        stores=tuple((0xb8000+row*160+2,data)for row,data in enumerate((b'AB',b'CD',b'EF')))
        changes={0xb8000+row*160+2:data for row,data in enumerate(rows)}
        add('scroll-source-'+str(direction),direction<<8|1,bx=0x1e00,cx=1,dx=0x0201,stores=stores,changes=changes)
    return cases


def bios_keyboard_cases():
    cases=[]
    choices=[]
    for flags in (0x8d7,0x7cd7):
        for head,tail,word in ((0x1e,0x1e,0),(0x3c,0x3c,0),(0x1e,0x20,0x1e61),(0x3c,0x1e,0x1c0d),(0x20,0x1e,0x4400)):
            choices.append((1,head,tail,word,flags,0))
            if head!=tail:choices.append((0,head,tail,word,flags,0))
        choices.extend((ah,0x1e,0x1e,0,flags,0xa5)for ah in (2,3,0x10,0x11,0x12,0xff))
    for ah,head,tail,word,flags,shift in choices:
        ins=['fa','c706cc0090ff','c706ce0000f0','c7061a04'+struct.pack('<H',head).hex(),'c7061c04'+struct.pack('<H',tail).hex(),'c6061704'+bytes([shift]).hex()]
        changes={0xcc:bytes.fromhex('90ff00f0'),0x41a:struct.pack('<H',head),0x41c:struct.pack('<H',tail),0x417:bytes([shift])}
        if head!=tail:ins+=['c706'+struct.pack('<H',0x400+head).hex()+struct.pack('<H',word).hex()];changes[0x400+head]=struct.pack('<H',word)
        regs=[0xaabb0053|ah<<8,0x11223344,0x55667788,0x99aabbcc,0x12347c00,0xddeeff00,0x1234abcd,0x87654321]
        ins+=['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]
        ins+=['68'+struct.pack('<H',flags).hex(),'9d'];ret=0x7c00+len(bytes.fromhex(''.join(ins)))+2;ins+=['cd33','f4'];code=bytes.fromhex(''.join(ins))
        out=flags
        if ah<=1:
            regs[0]=0xaabb0000|(head if head==tail else word)
            if ah==0:changes[0x41a]=struct.pack('<H',0x1e if head==0x3c else head+2)
            else:
                # Independent unsigned-word subtraction flag equations.
                value=(head-tail)&65535
                ar=int(head<tail)|int((value&255).bit_count()%2==0)*4|int(bool((head^tail^value)&16))*16|int(value==0)*64|int(bool(value&32768))*128|int(bool(((head^tail)&(head^value))&32768))*2048
                out=(flags&0xf02a)|0x202|ar
        elif ah==2:regs[0]=(regs[0]&~255)|shift
        changes[0x7bfa]=struct.pack('<HHH',ret,0,flags)
        label='peek-empty'if ah==1 and head==tail else('consume'if ah==0 else'function'+str(ah))
        cases.append((f'keyboard-{label}-{head:x}-{tail:x}-{flags:x}',code.hex(),literal(regs,flags=out,ip=ret+1,retired=len(ins)+(10 if ah==0 else 8)),changes))
    code=bytes.fromhex('fa66b85301bbaa68d7089dcd166689c3fac7061e04611ec7061c04200066b85300bbaa68d7089dcd166689c2c6061704a5b402cd166689c1b410cd16f4')
    cases.append(('keyboard-native-services',code.hex(),literal([0xaabb10a5,0xaabb02a5,0xaabb1e61,0xaabb001e,0x7c00,0,0,0],flags=0x8d7,ip=0x7c00+len(code),retired=55),{0x417:b'\xa5',0x41a:b'\x20\0',0x41c:b'\x20\0',0x41e:b'a\x1e',0x7bfa:struct.pack('<HHH',0x7c00+len(code)-1,0,0x8d7)}))
    return cases


def rom_serial_cases():
    cases=[]
    for kind in ('RAM-reference','real-ROM','alias-ROM','readonly-ROM'):
        ram=kind=='RAM-reference';alias=kind=='alias-ROM';readonly=kind=='readonly-ROM'
        vector=0x33 if ram else 0x14;offset=0x7c80 if ram else(0x6739 if alias else 0xe739);selector=0 if ram else(0xf800 if alias else 0xf000)
        ins=['fa','c706'+struct.pack('<H',vector*4).hex()+struct.pack('<H',offset).hex(),'c706'+struct.pack('<H',vector*4+2).hex()+struct.pack('<H',selector).hex()]
        if readonly:ins+=['b800f0','8ec0','26c60659f8f4'] # ignored store in selected readonly FF000..FFFFF
        regs=[0xaabb03a3,0x11223344,0x55660003,0x99aabbcc,0x12347c00,0xddeeff00,0x1234abcd,0x87654321]
        ins+=['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]
        ins+=['68d708','9d'];return_ip=0x7c00+len(bytes.fromhex(''.join(ins)))+2
        ins+=['cd'+bytes([vector]).hex(),'f4'];code=bytes.fromhex(''.join(ins));end=0x7c00+len(code)
        if ram:
            # Hand-authored equivalent: both branches retained, the selected
            # zero-base branch skips UD2 rather than copying any ROM body.
            handler=bytes.fromhex('fb51b903003bd17700'+'5753521ebf40008edf8bfa8bdf9903117402'+'0f0b'+'1f5a5b5f59cf')
            handler=handler[:8]+bytes([len(handler)-2-9])+handler[9:]
            code=code.ljust(128,b'\0')+handler
        state=literal(regs,flags=0x8d7,ip=end,retired=len(ins)+22)
        if readonly:state['segments'][0]=0xf000;state['bases'][0]=0xf0000
        changes={vector*4:struct.pack('<HH',offset,selector),0x7bf0:struct.pack('<8H',0,3,0xbbcc,0x4321,0x3344,return_ip,0,0x8d7)}
        cases.append(('ROM-serial-'+kind,code.hex(),state,changes))
    return cases


def bios_unavailable_cases():
    cases=[]
    for direct in (False,True):
        for flags in (0x8d7,0xad7,0x3cd7,0x7ed7):
            for value in (0xc000,0x8701):
                ins=['fa'];changes={}
                if not direct:ins+=['c706cc00807c','c706ce000000'];changes[0xcc]=bytes.fromhex('807c0000')
                regs=[0xaabb0000|value,0x11223344,0x55667788,0x99aabbcc,0x12347c00,0xddeeff00,0x1234abcd,0x87654321]
                ins+=['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]
                ins+=['68'+struct.pack('<H',flags).hex(),'9d'];return_ip=0x7c00+len(bytes.fromhex(''.join(ins)))+2
                ins+=['cd15'if direct else'cd33','f4'];code=bytes.fromhex(''.join(ins));end=0x7c00+len(code)
                if not direct:code=code.ljust(128,b'\0')+bytes.fromhex('fbb48680fc01f5ca0200')
                regs[0]=0xaabb8600|(value&255)
                # CMP86h-1=85h: SF1,PF0,AF0,ZF0,OF0,CF0; CMC sets CF1.
                out=(flags&~0x8d5)|0x281
                changes[0x7bfa]=struct.pack('<3H',return_ip,0,flags)
                cases.append((f'BIOS15-{ "real-ROM"if direct else"RAM-reference"}-{flags:x}-{value:x}',code.hex(),literal(regs,flags=out,ip=end,retired=len(ins)+5),changes))
    return cases


def bios_memory_cases():
    cases=[]
    for name,value,ds,flags,direct in (
            ('via-INT33-default',640,0,0x8d7,False),
            ('via-INT33-changed-BDA',512,0,0x8d7,False),
            ('via-INT33-zero-BDA',0,0,0x8d7,False),
            ('via-INT33-oldDS-IF1',639,0x1000,0xad7,False),
            ('BIOS12-real-ROM-default',640,0,0x8d7,True),
            ('BIOS12-real-ROM-changed-BDA',511,0x1000,0x8d7,True)):
        ins=['fa'];changes={}
        if value!=640:ins+=['c7061304'+value.to_bytes(2,'little').hex()];changes[0x413]=value.to_bytes(2,'little')
        if ds:ins+=['b8'+ds.to_bytes(2,'little').hex(),'8ed8']
        ins+=['66b8efbebbaa','68'+flags.to_bytes(2,'little').hex(),'9d']
        if not direct:ins+=['2ec706cc00807c','2ec706ce000000'];changes[0xcc]=bytes.fromhex('807c0000')
        return_ip=0x7c00+len(bytes.fromhex(''.join(ins)))+2
        ins+=['cd12'if direct else'cd33','f4'];code=bytes.fromhex(''.join(ins))
        state=literal([0xaabb0000|value,0,0,0,0x7c00,0,0,0],flags=flags,ip=0x7c00+len(code),retired=len(ins)+7)
        if not direct:
            # Hand-authored public instruction-equivalent RAM fixture. v1
            # explicitly excludes the original ROM address even via INT33;
            # retain that failed reference admission, never relabel it PASS.
            code=code.ljust(128,b'\0')+bytes.fromhex('fb1eb840008ed8a113001fcf')
        state['segments'][3]=ds;state['bases'][3]=ds*16
        changes[0x7bf8]=struct.pack('<4H',ds,return_ip,0,flags)
        cases.append((name,code.hex(),state,changes))
    code=bytes.fromhex('fac7064800807cc7064a000000cd12f4')
    cases.append(('BIOS12-real-ROM-hooked-mustguest',code.ljust(128,b'\0').hex()+'b8efbecf',literal([0xbeef,0,0,0,0x7c00,0,0,0],ip=0x7c10,retired=7),{0x48:bytes.fromhex('807c0000'),0x7bfa:bytes.fromhex('0f7c00000200')}))
    for value in (0x21,0xa542):
        ins=['fa']+(['c7061004'+value.to_bytes(2,'little').hex()]if value!=0x21 else[])+['66b8efbebbaa','68d708','9d','cd11','f4']
        code=bytes.fromhex(''.join(ins));changes={0x7bf8:struct.pack('<4H',0,0x7c00+len(code)-1,0,0x8d7)}
        if value!=0x21:changes[0x410]=value.to_bytes(2,'little')
        cases.append((f'BIOS11-real-ROM-{value:x}',code.hex(),literal([0xaabb0000|value,0,0,0,0x7c00,0,0,0],flags=0x8d7,ip=0x7c00+len(code),retired=len(ins)+7),changes))
    code=bytes.fromhex('fa66b8efbebbaa68d7089dcd1289c3cd11f4')
    cases.append(('BIOS-query-real-ROM-native-pair',code.hex(),literal([0xaabb0021,0,0,0x280,0x7c00,0,0,0],flags=0x8d7,ip=0x7c12,retired=22),{0x7bf8:struct.pack('<4H',0,0x7c11,0,0x8d7)}))
    return cases


def bios_disk_cases(read_entry_flags=0x8d7):
    cases=[]
    for name,code,ax,dx,flags,retired,return_ip,status in (
            ('reset-AL-preserved','fab8ff00cd13f4',255,0,2,16,0x7c06,0),
            ('status-zero','fab81101cd13f4',0,0,2,16,0x7c06,0),
            ('missing-drive','faba0100b83412cd13f4',0x134,1,3,17,0x7c09,1),
            ('unimplemented-function-is-error','fab80008cd13f4',0x100,0,3,16,0x7c06,1),
            ('status-after-error','faba0100b83412cd13ba0000b81101cd13f4',0x101,0,3,32,0x7c11,1)):
        raw=bytes.fromhex(code);state=literal([ax,0,dx,0,0x7c00,0,0,0],flags=flags,ip=0x7c00+len(raw),retired=retired)
        # Actual guest stub PUSH BP/PUSH AX/PUSHF and actual word INT frame;
        # CF copied into saved FLAGS, followed by real guest POPs and IRET.
        stack=struct.pack('<6H',flags,ax,0,return_ip,0,flags)
        cases.append(('bios13-'+name,code,state,{0x7bf4:stack,0x441:bytes([status])}))
    for name,count,cx,dx,bx,es,lba,chunks,high in (
            ('read-one',1,2,0,0x2000,0,1,(512,),False),
            ('read-page-cross',1,2,0,0x2fff,0,1,(512,),False),
            ('read-group2',2,2,0,0x3000,0,1,(1024,),False),
            ('read-group8',8,2,0,0x4000,0,1,(4096,),False),
            ('read-unaligned2',2,2,0,0x37ff,0,1,(512,512),False),
            ('read-last-media',1,0x4f09,0x100,0x1800,0,1439,(512,),False),
            ('read-high-halves',1,2,0,0x5000,0,1,(512,),True),
            ('read-ES-base',1,2,0,0,0x1000,1,(512,),False),
            ('read-conventional-end',1,2,0,0xe00,0x9f00,1,(512,),False),
            ('read-offset-end',1,2,0,0xfe00,0,1,(512,),False)):
        eax=(0xaabb0000 if high else 0)|0x200|count;ecx=(0x11220000 if high else 0)|cx;edx=(0x33440000 if high else 0)|dx;ebx=(0x55660000 if high else 0)|bx
        ins=['fa']+(['b8'+es.to_bytes(2,'little').hex(),'8ec0']if es else[])
        ins+=['66b8'+eax.to_bytes(4,'little').hex(),'66b9'+ecx.to_bytes(4,'little').hex(),'66ba'+edx.to_bytes(4,'little').hex(),'66bb'+ebx.to_bytes(4,'little').hex(),'68'+read_entry_flags.to_bytes(2,'little').hex(),'9d']
        return_ip=0x7c00+len(bytes.fromhex(''.join(ins)))+2;ins+=['cd13','f4'];code=bytes.fromhex(''.join(ins))
        state=literal([eax&0xffff00ff,ecx,edx,ebx,0x7c00,0,0,0],flags=0x8d6,ip=0x7c00+len(code),retired=len(ins)+12)
        state['segments'][0]=es;state['bases'][0]=es*16
        data=bytes((i*37+(i//512)*19+11)&255 for i in range(count*512))
        changes={es*16+bx:data,0x7bf4:struct.pack('<6H',0x8d6,eax&255,0,return_ip,0,0x8d6),0x441:b'\0'}
        io=[];pos=lba*512
        for size in chunks:
            io.extend((dict(operation='seek',position=pos),dict(operation='read',position=pos,requested=size,actual_native_buffer_bytes=size,error=0)));pos+=size
        cases.append(('bios13-'+name,code.hex(),state,changes,{lba*512:data},io))
    source=next(c for c in cases if c[0]=='bios13-read-group2')
    code=bytes.fromhex(source[1])[:-1]+bytes.fromhex('66a10030668b1efc33f4')
    cases.append(('bios13-read-native-readback',code.hex(),literal([0x7a55300b,2,0,0xf9d4af8a,0x7c00,0,0,0],flags=0x8d6,ip=0x7c29,retired=23),source[3],source[4],source[5]))
    return cases


def memory_cases(rom):
    def case(name, instructions, value, changes, selector=None, flags=2):
        code=b''.join(bytes.fromhex(x)for x in instructions)
        regs=[value,0,0,0,0x7c00,0,0,0]
        state=literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(instructions))
        if selector is not None:
            state['segments'][3]=selector;state['bases'][3]=selector*16
        return name,code.hex(),state,changes
    cases=[
        case('moffs-word', ['fa','66b878563412','a30050','66b80000bbaa','a10050','f4'],0xaabb5678,{0x5000:bytes.fromhex('7856')}),
        case('moffs-byte', ['fa','66b878563412','a20050','b000','a00050','f4'],0x12345678,{0x5000:b'\x78'}),
        case('cross-page-dword',['fa','66b878563412','f9','66a3ff0f','66b800000000','66a1ff0f','f4'],0x12345678,{0xfff:bytes.fromhex('78563412')},flags=3),
        case('extended-real-segment',['fa','b8ffff','8ed8','66b878563412','66a31800','66b800000000','66a11800','f4'],0x12345678,{0x100008:bytes.fromhex('78563412')},selector=65535),
        case('readonly-top-byte',['fa','b8ffff','8ed8','66b878563412','a20f00','a00f00','f4'],0x12345600|rom[-1],{},selector=65535),
        case('readonly-crossing',['fa','b8ffff','8ed8','66b878563412','66a30f00','f4'],0x12345678,{0x100000:bytes.fromhex('563412')},selector=65535),
        case('direct-text-video',['fa','b800b8','8ed8','b83a07','a30000','b80000','a10000','f4'],0x073a,{0xb8000:bytes.fromhex('3a07')},selector=0xb800),
        case('physical-code-write',['fa','b87856','a3087c','b80000','f4'],0x5678,{0x7c08:bytes.fromhex('7856')}),
        case('dirty-replace-readback',['fa','66b844332211','66a30810','66b888776655','66a30820','66b8ccbbaa99','66a30830','66b800ffeedd','66a30840','66a10810','f4'],0x11223344,{0x1008:bytes.fromhex('44332211'),0x2008:bytes.fromhex('88776655'),0x3008:bytes.fromhex('ccbbaa99'),0x4008:bytes.fromhex('00ffeedd')}),
        case('address32-moffs',['fa','66b878563412','6766a300500000','66b800000000','6766a100500000','f4'],0x12345678,{0x5000:bytes.fromhex('78563412')}),
    ]
    code=bytes.fromhex('fa66b8b83412f466a3fe0fe9')+struct.pack('<H',(0xffe-(0x7c00+14))&65535)
    cases.append(('fetch-cross-page',code.hex(),literal([0xf4121234,0,0,0,0x7c00,0,0,0],ip=0x1002,retired=6),{0xffe:bytes.fromhex('b83412f4')}))
    # CS07C0 is not page aligned. The physical page changes at IP0400,
    # inside the same IP page: an IP>>12-only frame memo would be wrong.
    code=bytes.fromhex('fac706ff7fb834c706018012f4eaff03c007')
    expected=literal([0x1234,0,0,0,0x7c00,0,0,0],ip=0x403,retired=6)
    expected['segments'][1]=0x7c0;expected['bases'][1]=0x7c00
    cases.append(('unaligned-CS-physical-page',code.hex(),expected,{0x7fff:bytes.fromhex('b83412f4')}))
    return cases



def string_cases():
    cases=[]
    def register(number,value):return '66'+bytes([0xb8+number]).hex()+value.to_bytes(4,'little').hex()
    def store(at,value,width):return ('c606'if width==1 else('66c706'if width==4 else'c706'))+at.to_bytes(2,'little').hex()+(value&((1<<(width*8))-1)).to_bytes(width,'little').hex()
    for family,opcode in (('MOVS',0xa4),('CMPS',0xa6),('STOS',0xaa),('LODS',0xac),('SCAS',0xae)):
        for width in (1,2,4):
            for address32 in (False,True):
                for direction in (0,1):
                    source_used=family in ('MOVS','CMPS','LODS');dest_used=family!='LODS'
                    source=(0 if direction else 65536-width)if address32 else(0 if direction else 0x1000)
                    dest=(0 if direction else 65536-width)if address32 and not source_used else 0x2000
                    initial_si=source if address32 else 0x77880000|source
                    initial_di=dest if address32 else 0x99aa0000|dest
                    if not source_used:initial_si=0xffffffff
                    if not dest_used:initial_di=0xffffffff
                    left=1 if family in ('CMPS','SCAS')else 0x11223344
                    accumulator=1 if family=='SCAS'else 0xaabbccdd
                    right=2 if family in ('CMPS','SCAS')else 0x55667788
                    ins=['fa'];changes={};mask=(1<<(8*width))-1
                    if source_used:ins.append(store(source,left,width));changes[source]=(left&mask).to_bytes(width,'little')
                    if dest_used:ins.append(store(dest,right,width));changes[dest]=(right&mask).to_bytes(width,'little')
                    if dest_used:
                        for canary in ((dest-1,)if dest else())+(dest+width,):
                            if canary<65536:ins.append(store(canary,0x5a,1))
                            else:ins+=['b80010','8ed8','c60600005a','b80000','8ed8']
                            changes[canary]=b'Z'

                    if not source_used:ins+=['b8ffff','8ed8']
                    if not dest_used:ins+=['b8ffff','8ec0']
                    ins += [register(0,accumulator),register(1,0xcafebabe),register(3,0x10203040),register(6,initial_si),register(7,initial_di)]
                    if direction:ins.append('fd')
                    ins += [('67'if address32 else'')+('66'if width==4 else'')+bytes([opcode+int(width!=1)]).hex(),'f4']
                    code=bytes.fromhex(''.join(ins));delta=-width if direction else width
                    expected_si=initial_si;expected_di=initial_di
                    if source_used:expected_si=(initial_si+delta)&0xffffffff if address32 else(initial_si&0xffff0000)|((initial_si+delta)&65535)
                    if dest_used:expected_di=(initial_di+delta)&0xffffffff if address32 else(initial_di&0xffff0000)|((initial_di+delta)&65535)
                    if family=='MOVS':changes[dest]=(left&mask).to_bytes(width,'little')
                    if family=='STOS':changes[dest]=(accumulator&mask).to_bytes(width,'little')
                    if family=='LODS':accumulator=(accumulator&(~mask&0xffffffff))|(left&mask)
                    flags=(0x97 if family in ('CMPS','SCAS')else 2)|(0x400 if direction else 0)
                    expected=literal([accumulator,0xcafebabe,0,0x10203040,0x7c00,0,expected_si,expected_di],flags=flags,ip=0x7c00+len(code),retired=len(ins))
                    if not source_used:expected['segments'][3]=65535;expected['bases'][3]=0xffff0
                    if not dest_used:expected['segments'][0]=65535;expected['bases'][0]=0xffff0
                    cases.append((f'{family}-{width*8}-a{32 if address32 else 16}-DF{direction}',code.hex(),expected,changes))
    code=bytes.fromhex('fa66b84433221166a3ff0fbeff0fbf001066a5f4')
    cases.append(('MOVSD-overlapping-cross-page',code.hex(),literal([0x11223344,0,0,0,0x7c00,0,0x1003,0x1004],ip=0x7c00+len(code),retired=7),{0xfff:bytes.fromhex('4444332211')}))
    code=bytes.fromhex('fac70610104433b800018ee0b8ffff8ed8be1000bf002064a5f4')
    state=literal([65535,0,0,0,0x7c00,0,0x12,0x2002],ip=0x7c00+len(code),retired=10)
    state['segments'][3]=65535;state['bases'][3]=0xffff0;state['segments'][4]=0x100;state['bases'][4]=0x1000
    cases.append(('MOVSW-FS-override',code.hex(),state,{0x1010:b'\x44\x33',0x2000:b'\x44\x33'}))
    code=bytes.fromhex('fa66c706000544332211b8ffff8ec0be0005bf0f0066a5f4')
    state=literal([65535,0,0,0,0x7c00,0,0x504,0x13],ip=0x7c00+len(code),retired=8)
    state['segments'][0]=65535;state['bases'][0]=0xffff0
    cases.append(('MOVSD-readonly-to-high-RAM',code.hex(),state,{0x500:bytes.fromhex('44332211'),0x100000:bytes.fromhex('332211')}))
    code=bytes.fromhex('fab800b88ec0b84107bf0000abf4')
    state=literal([0x741,0,0,0,0x7c00,0,0,2],ip=0x7c00+len(code),retired=7)
    state['segments'][0]=0xb800;state['bases'][0]=0xb8000
    cases.append(('STOSW-direct-text-video',code.hex(),state,{0xb8000:b'A\x07'}))
    return cases


def repeat_cases():
    cases=[]
    def r(n,v):return '66'+bytes([0xb8+n]).hex()+v.to_bytes(4,'little').hex()
    def add(name,ins,regs,flags=2,changes=None,segs=()):
        code=bytes.fromhex(''.join(ins));state=literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins))
        for seg,sel in segs:state['segments'][seg]=sel;state['bases'][seg]=sel*16
        cases.append((name,code.hex(),state,changes or {}))
    add('REP-MOVSB-overlap',['fa',r(0,0x04030201),'66a30010','c60604105a','be0010','bf0110',r(1,0xcafe0003),'f3a4','f4'],
        [0x04030201,0xcafe0000,0,0,0x7c00,0,0x1003,0x1004],changes={0x1000:bytes.fromhex('010101015a')})
    add('REP-STOSW-preserve-CF',['fa',r(0,0x11223344),'bf0010',r(1,0xcafe0003),'c60606105a','f9','f3ab','f4'],
        [0x11223344,0xcafe0000,0,0,0x7c00,0,0,0x1006],flags=3,changes={0x1000:bytes.fromhex('4433443344335a')})
    add('REP-LODSD-unused-ES',['fa','66c706001044332211','66c706041088776655','b8ffff','8ec0',r(0,0xaabbccdd),'be0010',r(7,0xffffffff),r(1,0xcafe0002),'66f3ad','f4'],
        [0x55667788,0xcafe0000,0,0,0x7c00,0,0x1008,0xffffffff],changes={0x1000:bytes.fromhex('4433221188776655')},segs=((0,65535),))
    add('REPE-CMPSB-mismatch',['fa','66c706001001020300','66c706002001090300','be0010','bf0020',r(1,0xcafe0003),'f3a6','f4'],
        [0,0xcafe0001,0,0,0x7c00,0,0x1002,0x2002],flags=0x97,changes={0x1000:bytes.fromhex('01020300'),0x2000:bytes.fromhex('01090300')})
    add('REPNE-SCASB-match',['fa','66c706002009020800','b80200','bf0020',r(1,0xcafe0003),'f2ae','f4'],
        [2,0xcafe0001,0,0,0x7c00,0,0,0x2002],flags=0x46,changes={0x2000:bytes.fromhex('09020800')})
    for wide,count,prefix in ((False,0xcafe0000,'f366a5'),(True,0,'67f366a5')):
        add('REP-zero-count'+str(32 if wide else 16),['fa',r(6,0xffffffff),r(7,0xffffffff),r(0,0xaabbccdd),r(1,count),'f9','fd',prefix,'f4'],
            [0xaabbccdd,count,0,0,0x7c00,0,0xffffffff,0xffffffff],flags=0x403)
    add('REP-address32-MOVSW',['fa','66c706001044332211','c6060420aa','be0010','bf0020',r(1,2),'67f3a5','f4'],
        [0,0,0,0,0x7c00,0,0x1004,0x2004],changes={0x1000:bytes.fromhex('44332211'),0x2000:bytes.fromhex('44332211aa')})
    add('REP-DF1-STOSB',['fa','b87f00','bf0210',r(1,0xcafe0003),'fd','f9','c606ff0f5a','c60603105a','f3aa','f4'],
        [0x7f,0xcafe0000,0,0,0x7c00,0,0,0xfff],flags=0x403,changes={0xfff:bytes.fromhex('5a7f7f7f5a')})
    add('REPE-first-iteration-ZF0',['fa','66c706001001010100','66c706002001010100','be0010','bf0020',r(1,3),'f3a6','f4'],
        [0,0,0,0,0x7c00,0,0x1003,0x2003],flags=0x46,changes={0x1000:bytes.fromhex('01010100'),0x2000:bytes.fromhex('01010100')})
    add('REPNE-first-iteration-ZF1',['fa','66c706002002020200','b80100','bf0020',r(1,3),'31db','f2ae','f4'],
        [1,0,0,0,0x7c00,0,0,0x2003],flags=0x97,changes={0x2000:bytes.fromhex('02020200')})
    add('REP-then-ordinary-LODS',['fa','66c706001001020304','c60602205a','be0010','bf0020','b90200','f3a4','ac','f4'],
        [3,0,0,0,0x7c00,0,0x1003,0x2002],changes={0x1000:bytes.fromhex('01020304'),0x2000:bytes.fromhex('01025a')})
    add('REP-address16-index-wrap',['fa','c606ffff5a','c60600007f','c6060210aa',r(6,0xabcdffff),'bf0010',r(1,0xcafe0002),'f3a4','f4'],
        [0,0xcafe0000,0,0,0x7c00,0,0xabcd0001,0x1002],changes={65535:b'Z',0:b'\x7f',0x1000:bytes.fromhex('5a7faa')})
    add('REP-code-self-write',['fa','c70600109090','be0010','bf107c','b90200','f3a4','f4'],
        [0,0,0,0,0x7c00,0,0x1002,0x7c12],changes={0x1000:b'\x90\x90',0x7c10:b'\x90\x90'})
    add('REP-fifteen-byte-prefix',['fa','c60600105a','be0010','bf0020','b90100','f3'*14+'a4','f4'],
        [0,0,0,0,0x7c00,0,0x1001,0x2001],changes={0x1000:b'Z',0x2000:b'Z'})
    for prefix in ('f364a5','64f3a5'):
        ins=['fa','66c706001044338877','c6060420aa','b80002','8ec0','b80001','8ee0','b8ffff','8ed8','be0000','bf0000','b90200',prefix,'f4']
        add('REP-FS-restored-'+prefix,ins,[65535,0,0,0,0x7c00,0,4,4],changes={0x1000:bytes.fromhex('44338877'),0x2000:bytes.fromhex('44338877aa')},segs=((0,0x200),(3,65535),(4,0x100)))
    # Uniform independent arrays make each transfer width and total extent
    # explicit; nonzero neighbors expose surplus element/byte writes.
    for family,opcode in (('MOVS',0xa4),('CMPS',0xa6),('STOS',0xaa),('LODS',0xac),('SCAS',0xae)):
        for width in (1,2,4):
            for address32 in (False,True):
                for direction in (0,1):
                    source_used=family in ('MOVS','CMPS','LODS');dest_used=family!='LODS'
                    count=3;mask=(1<<(8*width))-1;left=1 if family in ('CMPS','SCAS')else 0x11223344
                    accumulator=1 if family=='SCAS'else 0xaabbccdd;right=left if family=='CMPS'else 2
                    def putmem(at,value,w):return ('c606'if w==1 else('66c706'if w==4 else'c706'))+at.to_bytes(2,'little').hex()+(value&((1<<(8*w))-1)).to_bytes(w,'little').hex()
                    ins=['fa'];changes={}
                    for base,value,used in ((0x1000,left,source_used),(0x2000,right,dest_used)):
                        if not used:continue
                        for n in range(count):ins.append(putmem(base+n*width,value,width))
                        changes[base]=(value&mask).to_bytes(width,'little')*count
                    if dest_used:
                        for at in (0x1fff,0x2000+count*width):ins.append(putmem(at,0x5a,1));changes[at]=b'Z'
                    if not source_used:ins+=['b8ffff','8ed8']
                    if not dest_used:ins+=['b8ffff','8ec0']
                    si=0x1000+(2*width if direction else 0);di=0x2000+(2*width if direction else 0)
                    esi=si if address32 else 0x77880000|si;edi=di if address32 else 0x99aa0000|di
                    if not source_used:esi=0xffffffff
                    if not dest_used:edi=0xffffffff
                    ecx=count if address32 else 0xcafe0000|count
                    ins += [r(0,accumulator),r(1,ecx),r(6,esi),r(7,edi)]
                    if direction:ins.append('fd')
                    rep='f2'if family=='SCAS'else'f3';size='66'if width==4 else''
                    prefix=(rep+('67'if address32 else'')+size)if direction else(('67'if address32 else'')+rep+size)
                    ins += [prefix+bytes([opcode+int(width!=1)]).hex(),'f4']
                    delta=-count*width if direction else count*width
                    if source_used:esi=(esi+delta)&0xffffffff if address32 else(esi&0xffff0000)|((esi+delta)&65535)
                    if dest_used:edi=(edi+delta)&0xffffffff if address32 else(edi&0xffff0000)|((edi+delta)&65535)
                    if family=='MOVS':changes[0x2000]=(left&mask).to_bytes(width,'little')*count
                    if family=='STOS':changes[0x2000]=(accumulator&mask).to_bytes(width,'little')*count
                    if family=='LODS':accumulator=(accumulator&(~mask&0xffffffff))|(left&mask)
                    flags=(0x46 if family=='CMPS'else(0x97 if family=='SCAS'else 2))|(0x400 if direction else 0)
                    segs=((3,65535),)if not source_used else(((0,65535),)if not dest_used else())
                    add(f'REP-matrix-{family}-{8*width}-a{32 if address32 else 16}-DF{direction}',ins,[accumulator,0 if address32 else 0xcafe0000,0,0,0x7c00,0,esi,edi],flags,changes,segs)
    add('REP-bulk-pages',['fa','b85aa5','bf0010','b90030','f3ab','be0010','bf0080','b90030','f3a5','66a10080','8b1efedf','f4'],
        [0xa55aa55a,0,0,0xa55a,0x7c00,0,0x7000,0xe000],changes={0x1000:bytes.fromhex('5aa5')*12288,0x8000:bytes.fromhex('5aa5')*12288})
    # These independent byte arrays exercise native chunks, not just the
    # scalar first element which fills an absent destination/source page.
    for name,si,di,value in (
            ('right-word-alias',0x1000,0x1001,'0101020204040608'),
            ('left-word-alias',0x1001,0x1000,'0203040506070708'),
            ('identical-word-alias',0x1000,0x1000,'0102030405060708')):
        add('REP-bulk-'+name,['fa','66c706001001020304','66c706041005060708',f'be{si.to_bytes(2,"little").hex()}',f'bf{di.to_bytes(2,"little").hex()}','b90300','f3a5','f4'],
            [0,0,0,0,0x7c00,0,si+6,di+6],changes={0x1000:bytes.fromhex(value)})
    for source,dest,name in ((0x1ff9,0x3000,'source-word-page-edge'),(0x1000,0x2ff9,'destination-word-page-edge')):
        ins=['fa'];changes={}
        for i in range(12):
            at=source+i;ins+=['c606'+at.to_bytes(2,'little').hex()+bytes([i+1]).hex()]
        changes[source]=bytes(range(1,13));changes[dest]=bytes(range(1,13));changes[dest-1]=b'Z';changes[dest+12]=b'Z'
        ins+=['c606'+(dest-1).to_bytes(2,'little').hex()+'5a','c606'+(dest+12).to_bytes(2,'little').hex()+'5a',
              'be'+source.to_bytes(2,'little').hex(),'bf'+dest.to_bytes(2,'little').hex(),'b90600','f3a5','f4']
        add('REP-bulk-'+name,ins,[0,0,0,0,0x7c00,0,source+12,dest+12],changes=changes)
    add('REP-bulk-index16-wrap',['fa','b83412',r(7,0xabcdfffc),r(1,0xcafe0003),'f3ab','f4'],
        [0x1234,0xcafe0000,0,0,0x7c00,0,0,0xabcd0002],changes={0xfffc:bytes.fromhex('34123412'),0:bytes.fromhex('3412')})
    add('REP-bulk-ignored-ROM',['fa','66c706001001020304','b800f0','8ec0','be0010','bf00f0','b90400','f3a4','f4'],
        [0xf000,0,0,0,0x7c00,0,0x1004,0xf004],changes={0x1000:bytes.fromhex('01020304')},segs=((0,0xf000),))
    for distance in (-1,0,1,2,3,4,7):
        lo=min(0x2000,0x2000+distance);hi=0x2020
        ram=bytearray(hi-lo);ram[0x2000-lo:]=bytes.fromhex('d4c3b2a1')*8
        for i in range(4):
            old=bytes(ram[0x2000-lo+4*i:0x2004-lo+4*i])
            ram[0x2000+distance-lo+4*i:0x2004+distance-lo+4*i]=old
        add('REP-dword-overlap-'+str(distance),['fa',r(0,0xa1b2c3d4),'bf0020','b90800','66f3ab','be0020','bf'+struct.pack('<H',0x2000+distance).hex(),'b90400','66f3a5','f4'],
            [0xa1b2c3d4,0,0,0,0x7c00,0,0x2010,0x2010+distance],changes={lo:bytes(ram)})
    for source,dest in ((0x1ff9,0x3000),(0x1000,0x2ffb)):
        ins=['fa'];changes={}
        for i in range(32):ins+=['c606'+struct.pack('<H',source+i).hex()+bytes([i+1]).hex()]
        ins+=['be'+struct.pack('<H',source).hex(),'bf'+struct.pack('<H',dest).hex(),'b90800','66f3a5','f4']
        changes[source]=changes[dest]=bytes(range(1,33))
        add('REP-dword-page-'+hex(source),ins,[0,0,0,0,0x7c00,0,source+32,dest+32],changes=changes)
    return cases


REPEAT_FRONTIERS=(
    ('REP-bulk-count32-borrow-limit','fab83412c606fcff0066b900000100bffcff67f3aaf4','67f3aa',
     literal([0x1234,65532,0,0,0x7c00,0,0,0x10000],ip=0x7c12,retired=5),{0xfffc:b'\x34'*4}),
    ('REP-count32-borrow-limit','fac606ffff5a66beffff0000bf001066b90000010067f3a4f4','67f3a4',
     literal([0,65535,0,0,0x7c00,0,0x10000,0x1001],ip=0x7c15,retired=5),{65535:b'Z',0x1000:b'Z'}),
    ('REP-count32-DF-borrow-limit','fac60600005abe0000bf001066b902000000fd67f3a4f4','67f3a4',
     literal([0,1,0,0,0x7c00,0,0xffffffff,0xfff],flags=0x402,ip=0x7c13,retired=6),{0:b'Z',0x1000:b'Z'}),
    ('REP-not-string','faf390','f390',literal(ip=0x7c01,retired=1),{}),
    ('REP-mixed-prefix-frontier','faf3f2a4','f3f2',literal(ip=0x7c01,retired=1),{}),
    ('REPNE-INS-frontier','faf26c','f26c',literal(ip=0x7c01,retired=1),{}),
    ('REP-overlong-no-data','fac60600105abe0010bf0020b90100'+'f3'*15+'a4','f3'*15,
     literal([0,1,0,0,0x7c00,0,0x1000,0x2000],ip=0x7c0f,retired=5),{0x1000:b'Z'}))


# Keep its exact old oracle;new F2 MOVS execution has separate full literals
# in test_v2_repne_movs.py. Keep the later STOS subset oracle separately too.
HISTORICAL_F2_MOVS_FRONTIER=('REPNE-noncompare-frontier','faf2a4','f2a4',literal(ip=0x7c01,retired=1),{})
HISTORICAL_F2_STOS_FRONTIER=('REPNE-STOS-frontier','faf2aa','f2aa',literal(ip=0x7c01,retired=1),{})

STRING_FRONTIERS=(
    ('MOVSW-dest-whole-limit','fabe0010bfffffa5','a5',literal([0,0,0,0,0x7c00,0,0x1000,65535],ip=0x7c07,retired=3)),
    ('MOVSD-dest-whole-limit','fabe0010bfffff66a5','66a5',literal([0,0,0,0,0x7c00,0,0x1000,65535],ip=0x7c07,retired=3)),
    ('CMPSW-source-whole-limit','fabeffffbf0010a7','a7',literal([0,0,0,0,0x7c00,0,65535,0x1000],ip=0x7c07,retired=3)),
    ('STOSW-dest-before-store','fab83412bfffffab','ab',literal([0x1234,0,0,0,0x7c00,0,0,65535],ip=0x7c07,retired=3)))


def modrm_cases():
    cases=[]
    def add(name,ins,regs,flags=2,changes=None,ds=0):
        code=b''.join(bytes.fromhex(x)for x in ins)
        state=literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins))
        state['segments'][3]=ds;state['bases'][3]=ds*16
        cases.append((name,code.hex(),state,changes or {}))
    add('MOV-register-alias',['fa','66b878563412','88c4','8acc','6689c3','668bcb','f4'],
        [0x12347878,0x12347878,0,0x12347878,0x7c00,0,0,0])
    add('ALU-byte-alias',['fa','66b8ff7fffff','b401','00e0','12e0','84e0','f4'],
        [0xffff0200,0,0,0,0x7c00,0,0,0],flags=0x46)
    # Fixed independently evaluated edge vectors. Flags do not come from the
    # product, host CPU or the earlier immediate-operand test implementation.
    for bits in (8,16,32):
        mask=(1<<bits)-1;wide=int(bits!=8);prefix='66'if bits==32 else''
        def full(value):return value if bits==32 else ((0xa5367800 if bits==8 else 0xa5360000)|value)
        def imm(value):return value.to_bytes(bits//8,'little').hex()
        for name,opcode,left,right,carry,result,flags in (
                ('ADD',0x00,mask,1,0,0,0x57),('OR',0x08,mask,1,0,mask,0x86),
                ('ADC',0x10,mask,0,1,0,0x57),('SBB',0x18,0,0,1,mask,0x97),
                ('AND',0x20,mask,1,0,1,2),('SUB',0x28,mask,1,0,mask-1,0x82),
                ('XOR',0x30,mask,1,0,mask-1,0x82),('CMP',0x38,mask,1,0,mask,0x82)):
            left_full,right_full=full(left),full(right)
            expected=left_full if name=='CMP'else (left_full&~mask)|result
            common=['fa','66b8'+left_full.to_bytes(4,'little').hex(),'66bb'+right_full.to_bytes(4,'little').hex()]+(['f9']if carry else[])
            regs=[expected,0,0,right_full,0x7c00,0,0,0]
            for direction,modrm in ((0,0xd8),(2,0xc3)):
                add(f'{name}{bits}-register-dir{direction}',common+[prefix+bytes([opcode+direction+wide,modrm]).hex(),'f4'],regs,flags)
            store=prefix+('a2'if bits==8 else'a3')+'ff0f'
            load=prefix+('a0'if bits==8 else'a1')+'ff0f'
            memory_ins=['fa','66b8'+left_full.to_bytes(4,'little').hex(),store,'66bb'+right_full.to_bytes(4,'little').hex()]+(['f9']if carry else[])
            memory_ins += [prefix+bytes([opcode+wide,0x1e]).hex()+'ff0f',load,'f4']
            add(f'{name}{bits}-memory-RMW',memory_ins,regs,flags,{0xfff:(left if name=='CMP'else result).to_bytes(bits//8,'little')})
            read_ins=['fa','66b8'+right_full.to_bytes(4,'little').hex(),store,'66b8'+left_full.to_bytes(4,'little').hex()]+(['f9']if carry else[])
            read_ins += [prefix+bytes([opcode+2+wide,6]).hex()+'ff0f','f4']
            add(f'{name}{bits}-memory-source',read_ins,[expected,0,0,0,0x7c00,0,0,0],flags,{0xfff:right.to_bytes(bits//8,'little')})
    bases=(0x1030,0x1040,0x2030,0x2040,0x30,0x40,0x2000,0x1000)
    for mod in (0,1,2):
        for rm in range(8):
            displacement=0 if mod==0 else (-16 if mod==1 else 0x100)
            offset=0x1234 if mod==0 and rm==6 else (bases[rm]+displacement)&65535
            segment=0 if rm in (2,3)or(rm==6 and mod!=0)else 0x1000
            suffix='3412'if mod==0 and rm==6 else ('f0'if mod==1 else('0001'if mod==2 else''))
            ins=['fa','b80010','8ed8','66b83412adde','bb0010','bd0020','be3000','bf4000',
                 '89'+bytes([mod*64+rm]).hex()+suffix,'b80000','8b'+bytes([mod*64+rm]).hex()+suffix,'f4']
            add(f'EA16-mod{mod}-rm{rm}',ins,[0xdead1234,0,0,0x1000,0x7c00,0x2000,0x30,0x40],changes={segment*16+offset:bytes.fromhex('3412')},ds=0x1000)
    add('ROM-RMW-flags-no-store',['fa','b8ffff','8ed8','bb0100','001e0e00','a00e00','f4'],
        [0xfffe,0,0,1,0x7c00,0,0,0],flags=0x86,ds=65535)
    add('BP-DS-override',['fa','b80010','8ed8','bd0020','be3000','b87856','3e8942f0','b80000','3e8b42f0','f4'],
        [0x5678,0,0,0,0x7c00,0x2000,0x30,0],changes={0x12020:bytes.fromhex('7856')},ds=0x1000)
    return cases


def pop_rm_cases():
    cases=[]
    def add(name,ins,regs,changes):
        code=bytes.fromhex(''.join(ins));cases.append((name,code.hex(),literal(regs,flags=0x8d7,ip=0x7c00+len(code),retired=len(ins)),changes))
    for width in (2,4):
        bits=width*8;prefix='66'if width==4 else'';value=0x12345678 if width==4 else 0xbeef
        for reg in range(8):
            old=0xaabb7c00 if reg==4 else 0xaabb0000
            ins=['fa','68d708','9d','66'+bytes([0xb8+reg]).hex()+old.to_bytes(4,'little').hex(),prefix+'68'+value.to_bytes(width,'little').hex(),'8f'+bytes([0xc0+reg]).hex()if width==2 else'668f'+bytes([0xc0+reg]).hex(),'f4']
            regs=[0,0,0,0,0x7c00,0,0,0];regs[reg]=value if width==4 else 0xaabb0000|value
            add(f'POP-rm{bits}-register{reg}',ins,regs,{0x7c00-width:value.to_bytes(width,'little')})
        for name,sp,dest,explicit in (('direct',0x7c00,0xfff,prefix+'8f06ff0f'),
                                      ('CS',0x7c00,0x133,'2e'+prefix+'8f063301'),
                                      ('overlap',0x7c00,0x7c00-width-1,prefix+'8f06'+(0x7c00-width-1).to_bytes(2,'little').hex()),
                                      ('cross-source-dest',0x1001,0x2fff,prefix+'8f06ff2f'),
                                      ('post-ESP',0xabcd1001,0x2fff,'67'+prefix+'8f8424'+((0x2fff-0xabcd1001)&0xffffffff).to_bytes(4,'little').hex()),
                                      ('post-ESP-wrap',0xabcd0000,0,'67'+prefix+'8f8424'+((-0xabcd0000)&0xffffffff).to_bytes(4,'little').hex())):
            ins=['fa','68d708','9d','66bc'+sp.to_bytes(4,'little').hex(),prefix+'68'+value.to_bytes(width,'little').hex(),explicit,'f4']
            changes={0x7bfe:b'\xd7\x08',(sp-width)&65535:value.to_bytes(width,'little'),dest:value.to_bytes(width,'little')}
            add(f'POP-rm{bits}-{name}',ins,[0,0,0,0,sp,0,0,0],changes)
        ins=['fa','68d708','9d','b80010','8ed0','bbff0f',prefix+'68'+value.to_bytes(width,'little').hex(),'36'+prefix+'8f07','f4']
        code=bytes.fromhex(''.join(ins));state=literal([0x1000,0,0,0xfff,0x7c00,0,0,0],flags=0x8d7,ip=0x7c00+len(code),retired=len(ins));state['segments'][2]=0x1000;state['bases'][2]=0x10000
        cases.append((f'POP-rm{bits}-oldSS-override',code.hex(),state,{0x7bfe:b'\xd7\x08',0x17c00-width:value.to_bytes(width,'little'),0x10fff:value.to_bytes(width,'little')}))
    cases.append(('POP-rm-SMC-readback','fa6834122e8f060a7cb80000f4',literal([0x1234,0,0,0,0x7c00,0,0,0],ip=0x7c0d,retired=5),{0x7bfe:b'\x34\x12',0x7c0a:b'\x34\x12'}))
    return cases


def stack_cases():
    cases=[]
    def add(name,ins,regs,changes,ip=None,flags=2):
        code=b''.join(bytes.fromhex(x)for x in ins)
        cases.append((name,code.hex(),literal(regs,flags=flags,ip=ip if ip is not None else 0x7c00+len(code),retired=len(ins)),changes))
    for bits in (16,32):
        width=bits//8;prefix='66'if bits==32 else''
        for reg in range(8):
            old=0xdead7c00 if reg==4 else 0x12345678+reg
            ins=['fa','66'+bytes([0xb8+reg]).hex()+old.to_bytes(4,'little').hex(),prefix+bytes([0x50+reg]).hex()]
            if reg!=4:ins+=['66'+bytes([0xb8+reg]).hex()+'0000bbaa']
            ins += [prefix+bytes([0x58+reg]).hex(),'f4']
            regs=[0,0,0,0,0x7c00,0,0,0]
            regs[reg]=old if bits==32 or reg==4 else 0xaabb0000|(old&65535)
            add(f'PUSH-POP{bits}-reg{reg}',ins,regs,{0x7c00-width:(old&((1<<bits)-1)).to_bytes(width,'little')})
    for name,push,pop,value,width in (
            ('PUSH16-imm','683412','58',0x1234,2),('PUSH32-imm','666878563412','6658',0x12345678,4),
            ('PUSH16-sign8','6a80','58',0xff80,2),('PUSH32-sign8','666a80','6658',0xffffff80,4)):
        add(name,['fa',push,pop,'f4'],[value,0,0,0,0x7c00,0,0,0],{0x7c00-width:value.to_bytes(width,'little')})
    # Subroutines execute out of source order, so their literal retirement
    # count is still6; final IP is the byte after the main HLT.
    add('CALL-RET16',['fa','b83412','e80100','f4','b87856','c3'],[0x5678,0,0,0,0x7c00,0,0,0],{0x7bfe:bytes.fromhex('077c')},ip=0x7c08)
    add('CALL-RET32',['fa','66b878563412','66e801000000','f4','66b8efcdab89','66c3'],[0x89abcdef,0,0,0,0x7c00,0,0,0],{0x7bfc:bytes.fromhex('0d7c0000')},ip=0x7c0e)
    add('RET16-adjust',['fa','681111','682222','e80100','f4','c20400'],[0,0,0,0,0x7c00,0,0,0],{0x7bfa:bytes.fromhex('0a7c22221111')},ip=0x7c0b)
    add('RET32-adjust',['fa','681111','682222','66e801000000','f4','66c20400'],[0,0,0,0,0x7c00,0,0,0],{0x7bf8:bytes.fromhex('0d7c000022221111')},ip=0x7c0e)
    add('stack-cross-page',['fa','66bc01100000','666878563412','6658','f4'],[0x12345678,0,0,0,0x1001,0,0,0],{0xffd:bytes.fromhex('78563412')})
    add('stack-SP-wrap',['fa','66bc0000bbaa','68cdab','58','f4'],[0xabcd,0,0,0,0xaabb0000,0,0,0],{0xfffe:bytes.fromhex('cdab')})
    add('stack-guestDF-preserved',['fa','fd','66bc01100000','666878563412','6658','f4'],[0x12345678,0,0,0,0x1001,0,0,0],{0xffd:bytes.fromhex('78563412')},flags=0x402)
    return cases+pop_rm_cases()


def ea32_cases():
    values=[0xfffffff0,0x87654321,0x80000001,0xdead0700,0xabcd0800,0x76540200,0x24681357,0xfdb97531]
    cases=[]
    # Independent original-address equation, shared in meaning with the older
    # test_address.effective oracle, not the executing assembly decoder.
    def effective(mod,rm,sib,disp,regs):
        if rm==4:
            scale,index,base=sib>>6,(sib>>3)&7,sib&7
            index_value=0 if index==4 else regs[index]*(1<<scale)
        else:base,index_value=rm,0
        absent=mod==0 and base==5
        address=((0 if absent else regs[base])+index_value+disp)&0xffffffff
        return address,2 if not absent and base in (4,5)else 3
    def add(name,mod,rm,sib,disp,regs,width,override=None):
        prefix=('3e'if override==3 else'')+'67'+('66'if width==4 else'')
        tail=b''if sib is None else bytes([sib])
        if mod==1:tail+=struct.pack('<b',disp)
        elif mod==2 or(mod==0 and(rm==5 or(rm==4 and sib&7==5))):tail+=struct.pack('<I',disp&0xffffffff)
        store=bytes.fromhex(prefix)+bytes([0x89,mod*64+rm])+tail
        load=bytes.fromhex(prefix)+bytes([0x8b,mod*64+16+rm])+tail  # destination EDX
        ins=[bytes.fromhex('fa'),bytes.fromhex('b80010'),bytes.fromhex('8ed8')]
        ins += [bytes([0x66,0xb8+i])+struct.pack('<I',v)for i,v in enumerate(regs)]
        ins += [store,load,b'\xf4'];code=b''.join(ins)
        address,segment=effective(mod,rm,sib,disp,regs)
        if override is not None:segment=override
        assert address+width<=65536
        physical=address+(0x10000 if segment==3 else 0)
        mask=(1<<(width*8))-1;after=regs.copy();after[2]=(after[2]&~mask)|(regs[0]&mask)
        state=literal(after,ip=0x7c00+len(code),retired=14)
        state['segments'][3]=0x1000;state['bases'][3]=0x10000
        cases.append((name,code.hex(),state,{physical:(regs[0]&mask).to_bytes(width,'little')}))
    for width in (2,4):
        for rm in (0,1,2,3,5,6,7):
            add(f'EA32-base{rm}-w{width}',2,rm,None,(0x500-values[rm])&0xffffffff,values,width)
        add(f'EA32-absolute-w{width}',0,5,None,0x520,values,width)
        for scale in range(4):
            for index in range(8):
                base=(index+scale)%8;sib=scale*64+index*8+base
                indexed=0 if index==4 else values[index]*(1<<scale)
                wanted=0x600+scale*64+index*4
                add(f'EA32-SIB-s{scale}-i{index}-b{base}-w{width}',2,4,sib,(wanted-values[base]-indexed)&0xffffffff,values,width)
                sib=scale*64+index*8+5
                add(f'EA32-SIB-absent-s{scale}-i{index}-w{width}',0,4,sib,(wanted-indexed)&0xffffffff,values,width)
        low=[0x1000,0x40,0x80,0x2000,0x3000,0x4000,0x20,0x10]
        for scale in range(4):
            for base in (4,5):
                for disp in (-128,127):
                    add(f'EA32-disp8-s{scale}-b{base}-d{disp}-w{width}',1,4,scale*64+6*8+base,disp,low,width)
        add(f'EA32-SS-base-DS-override-w{width}',2,4,0x24,(0x540-values[4])&0xffffffff,values,width,override=3)
    return cases


def status_transfer_cases():
    cases=[]
    for n in range(32):
        status=sum(bit for i,bit in enumerate((1,4,16,64,128))if n>>i&1)
        for opcode in (0x9f,0x9e):
            for extra in ((0,)if opcode==0x9f else(0,0x2a)):
                flags=0x7c02|(status if opcode==0x9f else(0xd5^status))
                eax=0xaabb0053|((0xff if opcode==0x9f else(status|extra))<<8)
                ins=['fa','66b8'+struct.pack('<I',eax).hex(),'68'+struct.pack('<H',flags).hex(),'9d',bytes([opcode]).hex(),'f4'];code=bytes.fromhex(''.join(ins))
                result=(0xaabb0053|((status|2)<<8))if opcode==0x9f else eax
                out=flags if opcode==0x9f else 0x7c02|status
                cases.append((f'status-{opcode:x}-{n}-{extra:x}',code.hex(),literal([result,0,0,0,0x7c00,0,0,0],flags=out,ip=0x7c00+len(code),retired=6),{0x7bfe:struct.pack('<H',flags)}))
    for opcode in (0x9e,0x9f):
        for prefix in ('66','67','2e','67662e','66662e'):
            flags=0x8d7;eax=0xaabb0053
            code=bytes.fromhex('fa66b85300bbaa68d7089d'+prefix+bytes([opcode]).hex()+'f4')
            cases.append((f'status-prefix-{opcode:x}-{prefix}',code.hex(),literal([eax if opcode==0x9e else 0xaabbd753,0,0,0,0x7c00,0,0,0],flags=0x802 if opcode==0x9e else flags,ip=0x7c00+len(code),retired=6),{0x7bfe:b'\xd7\x08'}))
    code=bytes.fromhex('fa66b853ffbbaa68027c9d9e9f89c3b4009e9ff4')
    cases.append(('status-native-roundtrip',code.hex(),literal([0xaabb0253,0,0,0xd753,0x7c00,0,0,0],flags=0x7c02,ip=0x7c00+len(code),retired=11),{0x7bfe:b'\x02\x7c'}))
    for opcode in (0x9e,0x9f):
        code=bytes.fromhex('fa66b85300bbaa68d77e9d'+bytes([opcode]).hex()+'f4')
        cases.append((f'status-IF1-{opcode:x}',code.hex(),literal([0xaabb0053 if opcode==0x9e else 0xaabbd753,0,0,0,0x7c00,0,0,0],flags=0x7e02 if opcode==0x9e else 0x7ed7,ip=0x7c00+len(code),retired=6),{0x7bfe:b'\xd7\x7e'}))
    return cases


def flags_cases():
    cases=[]
    def add(name,ins,regs,flags,changes):
        code=b''.join(bytes.fromhex(x)for x in ins)
        cases.append((name,code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins)),changes))
    add('PUSHF-image',['fa','f9','fd','9c','5b','f4'],[0,0,0,0x403,0x7c00,0,0,0],0x403,{0x7bfe:bytes.fromhex('0304')})
    add('PUSHFD-image',['fa','f9','fd','669c','665b','f4'],[0,0,0,0x403,0x7c00,0,0,0],0x403,{0x7bfc:bytes.fromhex('03040000')})
    add('POPF-normalize-zero',['fa','680000','9d','f4'],[0,0,0,0,0x7c00,0,0,0],2,{0x7bfe:bytes(2)})
    add('POPF-named-reserved-bits',['fa','68fffe','9d','f4'],[0,0,0,0,0x7c00,0,0,0],0x7ed7,{0x7bfe:bytes.fromhex('fffe')})
    add('POPFD-high-read-RF-VM-unaffected',['fa','6668fffeffff','669d','f4'],[0,0,0,0,0x7c00,0,0,0],0x7ed7,{0x7bfc:bytes.fromhex('fffeffff')})
    add('POPF-carry-roundtrip',['fa','f9','9c','f8','9d','f4'],[0,0,0,0,0x7c00,0,0,0],3,{0x7bfe:bytes.fromhex('0300')})
    add('POPFD-carry-roundtrip',['fa','f9','669c','f8','669d','f4'],[0,0,0,0,0x7c00,0,0,0],3,{0x7bfc:bytes.fromhex('03000000')})
    add('POPFD-crossing-full-high-read',['fa','66bc01100000','6668fffeffff','669d','f4'],[0,0,0,0,0x1001,0,0,0],0x7ed7,{0xffd:bytes.fromhex('fffeffff')})
    return cases


def branch_cases():
    cases=[]
    def condition(n,f):
        o,s,z,p,c=bool(f&0x800),bool(f&0x80),bool(f&0x40),bool(f&4),bool(f&1)
        even=(o,c,z,c or z,s,p,s!=o,z or(s!=o))[n//2]
        return not even if n&1 else even
    flags=[2|((i&1)*0x800)|(((i>>1)&1)*0x80)|(((i>>2)&1)*0x40)|(((i>>3)&1)*4)|((i>>4)&1)for i in range(32)]
    def add_jcc(name,n,f,kind):
        taken=condition(n,f)
        jump=bytes([0x70+n,5])if kind=='short'else ((b'\x66'if kind=='near32'else b'')+bytes([0x0f,0x80+n])+(5).to_bytes(4 if kind=='near32'else 2,'little'))
        code=b'\xfa\x68'+struct.pack('<H',f)+b'\x9d'+jump+bytes.fromhex('b81111eb03b82222f4')
        regs=[0x2222 if taken else 0x1111,0,0,0,0x7c00,0,0,0]
        cases.append((name,code.hex(),literal(regs,flags=f,ip=0x7c00+len(code),retired=6 if taken else 7),{0x7bfe:struct.pack('<H',f)}))
    for kind in ('short','near16','near32'):
        for n in range(16):
            for taken in (False,True):
                f=next(f for f in flags if condition(n,f)==taken)
                add_jcc(f'Jcc-{kind}-c{n}-t{int(taken)}',n,f,kind)
    for n in (12,13,14,15):
        for i,f in enumerate(flags):add_jcc(f'Jcc-signed-c{n}-flags{i}',n,f,'short')
    for address32 in (False,True):
        count=3 if address32 else 0xdead0003;prefix=b'\x67'if address32 else b''
        for op,setup,f in ((0xe0,bytes.fromhex('3c01'),0x97),(0xe1,bytes.fromhex('31c0'),0x46),(0xe2,b'',2)):
            code=b'\xfa\x66\xb9'+struct.pack('<I',count)+setup+prefix+bytes([op,0xfe-(1 if address32 else 0)])+b'\xf4'
            regs=[0,0 if address32 else 0xdead0000,0,0,0x7c00,0,0,0]
            cases.append((f'LOOP-{op:x}-a{32 if address32 else 16}',code.hex(),literal(regs,flags=f,ip=0x7c00+len(code),retired=6+bool(setup)),{}))
        for count in (0,1,0x12340000):
            taken=count==0 if address32 else count&65535==0
            code=b'\xfa\x66\xb9'+struct.pack('<I',count)+prefix+b'\xe3\x05'+bytes.fromhex('b81111eb03b82222f4')
            regs=[0x2222 if taken else 0x1111,count,0,0,0x7c00,0,0,0]
            cases.append((f'JCXZ-a{32 if address32 else 16}-{count:x}',code.hex(),literal(regs,ip=0x7c00+len(code),retired=5 if taken else 6),{}))
    code=bytes.fromhex('fa6802009d660f84ffffff7fb83412f4')
    cases.append(('Jcc-untaken-high32-target',code.hex(),literal([0x1234,0,0,0,0x7c00,0,0,0],ip=0x7c00+len(code),retired=6),{0x7bfe:bytes.fromhex('0200')}))
    return cases


def group_cases():
    cases=[]
    def add(name,ins,regs,flags=2,changes=None):
        code=b''.join(bytes.fromhex(x)for x in ins)
        cases.append((name,code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins)),changes or {}))
    for bits in (8,16,32):
        width=bits//8;mask=(1<<bits)-1;prefix='66'if bits==32 else''
        for rm in range(8):
            before=[0x12345670+i for i in range(8)]
            ins=['fa']+['66'+bytes([0xb8+i]).hex()+v.to_bytes(4,'little').hex()for i,v in enumerate(before)]
            value={8:0x9b,16:0x89ab,32:0x76543210}[bits]
            ins += [prefix+('c6'if bits==8 else'c7')+bytes([0xc0+rm]).hex()+value.to_bytes(width,'little').hex(),'f4']
            after=before.copy()
            index=rm&3 if bits==8 else rm;shift=8 if bits==8 and rm&4 else 0
            after[index]=(after[index]&~(mask<<shift))|(value<<shift)
            add(f'MOV-group{bits}-reg{rm}',ins,after)
        value={8:0x9b,16:0x89ab,32:0x76543210}[bits]
        old=0xabcdef00
        ins=['fa','66b8'+old.to_bytes(4,'little').hex(),prefix+('c6'if bits==8 else'c7')+'06ff0f'+value.to_bytes(width,'little').hex(),prefix+('a0'if bits==8 else'a1')+'ff0f','f4']
        add(f'MOV-group{bits}-crossing',ins,[(old&~mask)|value,0,0,0,0x7c00,0,0,0],changes={0xfff:value.to_bytes(width,'little')})
        normal=(('ADD',0,mask,1,0,0,0x57),('OR',8,mask,1,0,mask,0x86),('ADC',16,mask,0,1,0,0x57),('SBB',24,0,0,1,mask,0x97),('AND',32,mask,1,0,1,2),('SUB',40,mask,1,0,mask-1,0x82),('XOR',48,mask,1,0,mask-1,0x82),('CMP',56,mask,1,0,mask,0x82))
        signed=(('ADD',0,0,mask,0,mask,0x86),('OR',8,0,mask,0,mask,0x86),('ADC',16,0,mask,1,0,0x57),('SBB',24,0,mask,1,0,0x57),('AND',32,0,mask,0,0,0x46),('SUB',40,0,mask,0,1,0x13),('XOR',48,0,mask,0,mask,0x86),('CMP',56,0,mask,0,0,0x13))
        for sign8,vectors in ((False,normal),(True,signed)):
            if sign8 and bits==8:continue
            for name,extension,left,right,carry,result,flags in vectors:
                old=left if bits==32 else ((0xa5367800 if bits==8 else 0xa5360000)|left)
                for memory in (False,True):
                    ins=['fa','66b8'+old.to_bytes(4,'little').hex()]
                    if memory:ins += [prefix+('a2'if bits==8 else'a3')+'ff0f']
                    if carry:ins+=['f9']
                    opcode=0x83 if sign8 else(0x80 if bits==8 else 0x81)
                    operand=bytes([extension|(6 if memory else 0xc0)]).hex()+('ff0f'if memory else'')
                    payload='ff'if sign8 else right.to_bytes(width,'little').hex()
                    ins += [prefix+bytes([opcode]).hex()+operand+payload]
                    if memory:ins += [prefix+('a0'if bits==8 else'a1')+'ff0f']
                    ins += ['f4']
                    value=left if name=='CMP'else result
                    add(f'{name}-group{bits}-s{int(sign8)}-m{int(memory)}',ins,[(old&~mask)|value,0,0,0,0x7c00,0,0,0],flags,{0xfff:value.to_bytes(width,'little')}if memory else{})
    add('MOV-group-code-alias',['fa','c706087c7856','b80000','f4'],[0x5678,0,0,0,0x7c00,0,0,0],changes={0x7c08:bytes.fromhex('7856')})
    add('MOV-group-code-eviction',['fa','c7061a7c7856','66b8aaaabbbb','66a30010','66a30020','66a30030','b80000','f4'],
        [0xbbbb5678,0,0,0,0x7c00,0,0,0],changes={0x1000:bytes.fromhex('aaaabbbb'),0x2000:bytes.fromhex('aaaabbbb'),0x3000:bytes.fromhex('aaaabbbb'),0x7c1a:bytes.fromhex('7856')})
    code=bytes.fromhex('fa66b90300000081060b7c0200e2f8f4')
    cases.append(('ALU-group-live-immediate-alias',code.hex(),literal([0,0,0,0,0x7c00,0,0,0],flags=0x12,ip=0x7c10,retired=9),{0x7c0b:bytes.fromhex('1000')}))
    return cases


def data_cases():
    cases=[];values=[0x10203040+i*0x11111111 for i in range(8)]
    def initialize(regs):return ['fa','f9']+['66'+bytes([0xb8+i]).hex()+v.to_bytes(4,'little').hex()for i,v in enumerate(regs)]
    def add(name,ins,regs,changes=None,ds=0,flags=3):
        code=b''.join(bytes.fromhex(x)for x in ins);state=literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins))
        state['segments'][3]=ds;state['bases'][3]=ds*16
        cases.append((name,code.hex(),state,changes or {}))
    def byte_read(regs,n):return(regs[n&3]>>(8 if n&4 else 0))&255
    def byte_write(regs,n,v):
        shift=8 if n&4 else 0;regs[n&3]=(regs[n&3]&~(255<<shift))|(v<<shift)
    for reg in range(8):
        for rm in range(8):
            after=values.copy();left,right=byte_read(values,reg),byte_read(values,rm)
            byte_write(after,reg,right);byte_write(after,rm,left)
            add(f'XCHG8-r{reg}-rm{rm}',initialize(values)+['86'+bytes([0xc0+reg*8+rm]).hex(),'f4'],after)
    for bits in (16,32):
        mask=(1<<bits)-1;prefix='66'if bits==32 else''
        for reg in range(8):
            rm=(reg+3)%8;after=values.copy()
            after[reg]=(values[reg]&~mask)|(values[rm]&mask);after[rm]=(values[rm]&~mask)|(values[reg]&mask)
            add(f'XCHG{bits}-r{reg}-rm{rm}',initialize(values)+[prefix+'87'+bytes([0xc0+reg*8+rm]).hex(),'f4'],after)
        for reg in range(1,8):
            after=values.copy();after[0]=(values[0]&~mask)|(values[reg]&mask);after[reg]=(values[reg]&~mask)|(values[0]&mask)
            add(f'XCHG{bits}-acc{reg}',initialize(values)+[prefix+bytes([0x90+reg]).hex(),'f4'],after)
    for bits in (8,16,32):
        width=bits//8;mask=(1<<bits)-1;prefix='66'if bits==32 else'';old=0xaabb5678
        memory={8:0x9b,16:0x89ab,32:0x76543210}[bits]
        ins=['fa','f9','66b8'+old.to_bytes(4,'little').hex(),prefix+('c6'if bits==8 else'c7')+'06ff0f'+memory.to_bytes(width,'little').hex(),prefix+('86'if bits==8 else'87')+'06ff0f','f4']
        add(f'XCHG{bits}-crossing',ins,[(old&~mask)|memory,0,0,0,0x7c00,0,0,0],{0xfff:(old&mask).to_bytes(width,'little')})
    add('XCHG-ROM-read-ignored-store',['fa','b8ffff','8ed8','66b87856bbaa','86060e00','f4'],[0xaabb56fe,0,0,0,0x7c00,0,0,0],ds=65535,flags=2)
    for address32 in (False,True):
        for bits in (16,32):
            mask=(1<<bits)-1
            for dest in range(8):
                prefix=('67'if address32 else'')+('66'if bits==32 else'')
                if address32:
                    offset=(values[3]+values[6]*8+0xfedcba98)&0xffffffff
                    form=bytes([0x8d,0x84+dest*8,0xf3]).hex()+'98badcfe'
                else:
                    offset=((values[5]&65535)+(values[6]&65535)+0x100)&65535
                    form=bytes([0x8d,0x82+dest*8]).hex()+'0001'
                after=values.copy();after[dest]=(after[dest]&~mask)|(offset&mask)
                add(f'LEA-a{32 if address32 else 16}-w{bits}-r{dest}',initialize(values)+[prefix+form,'f4'],after)
    for source_bits in (8,16):
        for dest_bits in (16,32):
            if source_bits==16 and dest_bits==16:continue
            mask=(1<<dest_bits)-1;prefix='66'if dest_bits==32 else''
            for signed in (False,True):
                op=(0xbe if signed else 0xb6)+int(source_bits==16)
                for dest in range(8):
                    src=(dest+4)%8;before=values.copy();value=(1<<(source_bits-1))if dest%2==0 else(1<<(source_bits-1))-1
                    if source_bits==8:byte_write(before,src,value)
                    else:before[src]=(before[src]&0xffff0000)|value
                    expanded=value-(1<<source_bits)if signed and value&(1<<(source_bits-1))else value
                    after=before.copy();after[dest]=(after[dest]&~mask)|(expanded&mask)
                    add(f'MOV{"SX"if signed else"ZX"}-{source_bits}-{dest_bits}-r{dest}',initialize(before)+[prefix+'0f'+bytes([op,0xc0+dest*8+src]).hex(),'f4'],after)
                value=1<<(source_bits-1);old=0xdead0700;disp=(0xfff-old)&0xffffffff
                setup=['fa','f9',('c6'if source_bits==8 else'c7')+'06ff0f'+value.to_bytes(source_bits//8,'little').hex(),'66bb'+old.to_bytes(4,'little').hex()]
                expanded=value-(1<<source_bits)if signed else value
                after=[0,0,0,(old&~mask)|(expanded&mask),0x7c00,0,0,0]
                add(f'MOV{"SX"if signed else"ZX"}-{source_bits}-{dest_bits}-memory-oldbase',setup+['67'+prefix+'0f'+bytes([op,0x9b]).hex()+disp.to_bytes(4,'little').hex(),'f4'],after,{0xfff:value.to_bytes(source_bits//8,'little')})
    for name,ds,override,address32,operand66 in (
            ('base',0,False,False,False),('DS',0x1000,False,False,False),('override',0x1000,True,False,False),
            ('wrap32',0,False,True,False),('wrap32-DS',0x1000,False,True,False),('inert66',0,False,True,True)):
        index=0x25 if address32 else 5;base=0xfffffff0 if address32 else 0xdead0500;offset=0x15 if address32 else 0x505
        ins=['fa','f9']
        if ds:ins+=['b80010','8ed8']
        ins += [('26'if override else'')+'c606'+offset.to_bytes(2,'little').hex()+'aa','66b8'+(0x12345600|index).to_bytes(4,'little').hex(),'66bb'+base.to_bytes(4,'little').hex(),('26'if override else'')+('66'if operand66 else'')+('67'if address32 else'')+'d7','f4']
        add('XLAT-'+name,ins,[0x123456aa,0,0,base,0x7c00,0,0,0],{offset+(0 if override else ds*16):b'\xaa'},ds=ds)
    return cases


def segment_cases():
    cases=[]
    def add(name,ins,regs=None,segments=None,changes=None,flags=2):
        code=bytes.fromhex(''.join(ins));state=literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins))
        for n,value in (segments or {}).items():state['segments'][n]=value;state['bases'][n]=value*16
        cases.append((name,code.hex(),state,changes or {}))
    for target in range(6):
        ins=['fa','66b83412f0a5','66b9efcdab89']
        if target!=1:ins+=['8e'+bytes([0xc0+target*8]).hex()]
        ins+=['668c'+bytes([0xc1+target*8]).hex(),'f4']
        value=0 if target==1 else 0x1234
        add(f'MOV-segment-register-{target}',ins,[0xa5f01234,0x89ab0000|value,0,0,0x7c00,0,0,0],{target:value})
        if target==1:continue
        add(f'MOV-segment-old-memory-{target}',['fa','c706ff0f3412','668e'+bytes([6+target*8]).hex()+'ff0f','2e8c'+bytes([6+target*8]).hex()+'0050','f4'],segments={target:0x1234},changes={0xfff:b'\x34\x12',0x5000:b'\x34\x12'})
    for wide in (False,True):
        prefix='66'if wide else'';width=4 if wide else 2
        pushes=['06','0e','16','1e','0fa0','0fa8'];pops={0:'07',2:'17',3:'1f',4:'0fa1',5:'0fa9'}
        for target,push in enumerate(pushes):
            ins=['fa','b83412'];value=0 if target==1 else 0x1234
            if target!=1:ins+=['8e'+bytes([0xc0+target*8]).hex()]
            ins += [prefix+push,prefix+'5b','f4']
            address=(0x12340 if target==2 else 0)+0x7c00-width
            add(f'PUSH-segment-{width}-{target}',ins,[0x1234,0,0,value,0x7c00,0,0,0],{target:value},changes={address:value.to_bytes(width,'little')})
        for target,pop in pops.items():
            value=0xbeef1234 if wide else 0x1234
            add(f'POP-segment-{width}-{target}',['fa',prefix+'68'+value.to_bytes(width,'little').hex(),prefix+pop,'90','f4'],segments={target:0x1234},changes={0x7c00-width:value.to_bytes(width,'little')})
    add('POPSS-old-base',['fa','b80010','8ed0','683412','17','90','f4'],[0x1000,0,0,0,0x7c00,0,0,0],{2:0x1234},{0x17bfe:b'\x34\x12'})
    add('STI-incoming-IF0',['fa','fb','90','fa','f4'])
    add('STI-incoming-IF1',['fb','90','fa','f4'])
    return cases


def indirect_cases():
    cases=[]
    def add(name,ins,regs,changes=None,flags=2,ip=None,retired=None,tail=b''):
        code=bytes.fromhex(''.join(ins));end=0x7c00+len(code)
        if tail:code=code.ljust(0x40,b'\x00')+tail
        cases.append((name,code.hex(),literal(regs,flags=flags,ip=end if ip is None else ip,retired=len(ins)if retired is None else retired),changes or {}))
    for bits in (8,16,32):
        width=bits//8;mask=(1<<bits)-1;sign=1<<(bits-1);prefix='66'if bits==32 else''
        for decrement in (False,True):
            old=sign if decrement else sign-1;value=(old+(-1 if decrement else 1))&mask
            flags=3|int((value&255).bit_count()%2==0)*4|16|int(bool(value&sign))*128|2048
            for reg in range(8):
                regs=[0x10203040+i*0x11111111 for i in range(8)];n=reg&3 if bits==8 else reg;shift=8 if bits==8 and reg&4 else 0
                regs[n]=(regs[n]&~(mask<<shift))|(old<<shift)
                ins=['fa','f9']+['66'+bytes([0xb8+i]).hex()+v.to_bytes(4,'little').hex()for i,v in enumerate(regs)]
                ins += [prefix+bytes([0xfe if bits==8 else 0xff,0xc0+int(decrement)*8+reg]).hex(),'f4']
                regs[n]=(regs[n]&~(mask<<shift))|(value<<shift)
                add(f'INCDEC{bits}-d{int(decrement)}-r{reg}',ins,regs,flags=flags)
            ins=['fa','f9',('c6'if bits==8 else prefix+'c7')+'06ff0f'+old.to_bytes(width,'little').hex(),prefix+bytes([0xfe if bits==8 else 0xff,6+int(decrement)*8]).hex()+'ff0f','f4']
            add(f'INCDEC{bits}-d{int(decrement)}-cross',ins,[0,0,0,0,0x7c00,0,0,0],{0xfff:value.to_bytes(width,'little')},flags)
    for bits in (16,32):
        prefix='66'if bits==32 else'';width=bits//8
        for reg in range(8):
            regs=[0,0,0,0,0x7c00,0,0,0];regs[reg]=0x7c40
            setup=['fa',prefix+bytes([0xb8+reg]).hex()+(0x7c40).to_bytes(width,'little').hex()]
            ins=setup+[prefix+'ff'+bytes([0xd0+reg]).hex(),'f4'];return_ip=0x7c00+sum(len(bytes.fromhex(s))for s in ins[:-1])
            add(f'CALL-indirect{bits}-r{reg}',ins,regs,{regs[4]-width:return_ip.to_bytes(width,'little')},retired=6,tail=bytes.fromhex('90'+prefix+'c3'))
            add(f'JMP-indirect{bits}-r{reg}',setup+[prefix+'ff'+bytes([0xe0+reg]).hex()],regs,ip=0x7c41,retired=4,tail=b'\xf4')
            source=regs[reg];regs[1]=source
            add(f'PUSH-indirect{bits}-r{reg}',setup+[prefix+'ff'+bytes([0xf0+reg]).hex(),prefix+'59','f4'],regs,{regs[4]-width:source.to_bytes(width,'little')})
    add('CALL-memory-frame-alias',['fa','c706fe7b407c','ff16fe7b','f4'],[0,0,0,0,0x7c00,0,0,0],{0x7bfe:b'\x0b\x7c'},retired=6,tail=b'\x90\xc3')
    for wide in (False,True):
        prefix='66'if wide else'';width=4 if wide else 2
        jump=prefix+'ea'+(0x40).to_bytes(width,'little').hex()+'c007'
        # Physical7C40 contains the target; logical CS07C0:0040.
        code=bytes.fromhex('fa'+jump).ljust(0x40,b'\x00')+bytes.fromhex('b83412f4')
        state=literal([0x1234,0,0,0,0x7c00,0,0,0],ip=0x44,retired=4)
        state['segments'][1]=0x7c0;state['bases'][1]=0x7c00
        cases.append((f'far-JMP{width*8}-new-CS',code.hex(),state,{}))
    return cases


def return_cases():
    cases=[]
    for bits in (16,32):
        width=bits//8;prefix='66'if bits==32 else''
        for flags in (2,0x202,0xed7,0x7003):
            for ss in (0,0x1000):
                ins=['fa']
                regs=[0,0,0,0,0x7c00,0,0,0]
                if ss:ins+=['b80010','8ed0','66bc007c3412'];regs[0]=0x1000;regs[4]=0x12347c00
                image_flags=flags|(0xfffc0000 if bits==32 else 0)
                selector=0xbeef07c0 if bits==32 else 0x7c0
                values=(image_flags,selector,0x40)
                ins += [prefix+'68'+value.to_bytes(width,'little').hex()for value in values]
                ins += ['6736'+prefix+'cf']
                code=bytes.fromhex(''.join(ins)).ljust(0x40,b'\x00')+b'\xf4'
                state=literal(regs,flags=flags,ip=0x41,retired=len(ins)+1)
                state['segments'][1]=0x7c0;state['bases'][1]=0x7c00
                state['segments'][2]=ss;state['bases'][2]=ss*16
                changes={ss*16+0x7c00-width*(i+1):v.to_bytes(width,'little')for i,v in enumerate(values)}
                cases.append((f'IRET{bits}-flags{flags:x}-SS{ss:x}',code.hex(),state,changes))
    return cases


def event_cases():
    cases=[]
    for bits in (16,32):
        prefix='66'if bits==32 else'';width=bits//8
        for ss in (0,0x1000):
            ins=['fa'];regs=[0xbeef,0,0,0,0x7c00,0,0,0]
            if ss:ins+=['b80010','8ed0','66bc007c3412'];regs[4]=0x12347c00
            ins+=['c706cc008000','c706ce00c007',prefix+'cd33','f4']
            return_ip=0x7c00+sum(len(bytes.fromhex(s))for s in ins[:-1])
            code=bytes.fromhex(''.join(ins)).ljust(0x80,b'\x00')+bytes.fromhex('b8efbe'+prefix+'cf')
            state=literal(regs,ip=return_ip+1,retired=len(ins)+2);state['segments'][2]=ss;state['bases'][2]=ss*16
            changes={0xcc:bytes.fromhex('8000c007')}
            for n,value in enumerate((2,0,return_ip)):changes[ss*16+0x7c00-width*(n+1)]=value.to_bytes(width,'little')
            cases.append((f'INT33-{bits}-SS{ss:x}',code.hex(),state,changes))
        sp=0xd8 if bits==32 else 0xd2
        ins=['fa','bc'+sp.to_bytes(2,'little').hex(),'c706cc008000','c706ce00c007',prefix+'cd33','f4']
        return_ip=0x7c00+sum(len(bytes.fromhex(s))for s in ins[:-1])
        code=bytes.fromhex(''.join(ins));state=literal([0,0,0,0,sp-3*width,0,0,0],ip=return_ip+1,retired=len(ins))
        changes={0xcc:bytes.fromhex('8000c007')}
        for n,value in enumerate((2,0,return_ip)):changes[sp-width*(n+1)]=value.to_bytes(width,'little')
        cases.append((f'INT33-{bits}-vector-stack-alias',code.hex(),state,changes))
    ins=['fa','bcd100','c6067c20f4','c706cc008000','c706ce00c007','cd33','f4'];return_ip=0x7c00+sum(len(bytes.fromhex(s))for s in ins[:-1])
    code=bytes.fromhex(''.join(ins));state=literal([0,0,0,0,0xcb,0,0,0],ip=0x7d,retired=len(ins))
    state['segments'][1]=0x200;state['bases'][1]=0x2000
    changes={0xcc:bytes.fromhex('8000c007'),0x207c:b'\xf4',0xcf:b'\x02\x00',0xcd:b'\x00\x00',0xcb:return_ip.to_bytes(2,'little')}
    cases.append(('INT33-odd-byte-vector-alias',code.hex(),state,changes))
    code=bytes.fromhex('fabcffffcef4');cases.append(('INTO-not-taken-no-stack',code.hex(),literal([0,0,0,0,65535,0,0,0],ip=0x7c06,retired=4),{}))
    for bits,sp in ((16,0x0e),(16,0x14),(32,0x18)):
        prefix='66'if bits==32 else'';width=bits//8
        ins=['fa','b8ffff','8ed0','bc'+sp.to_bytes(2,'little').hex(),'c706cc008000','c706ce00c007',prefix+'cd33']
        code=bytes.fromhex(''.join(ins)).ljust(0x80,b'\x00')+b'\xf4'
        state=literal([65535,0,0,0,sp-width*3,0,0,0],ip=0x81,retired=8)
        state['segments'][1]=0x7c0;state['bases'][1]=0x7c00;state['segments'][2]=65535;state['bases'][2]=0xffff0
        changes={0xcc:bytes.fromhex('8000c007')}
        for i,v in enumerate((2,0,0x7c00+sum(len(bytes.fromhex(s))for s in ins))):
            address=0xffff0+sp-width*(i+1)
            if address>=0x100000:changes[address]=v.to_bytes(width,'little')
        cases.append((f'INT33-{bits}-ROM-SP{sp:x}',code.hex(),state,changes))
    return cases


def scan_cases():
    """Original K literal zero/destination/FLAGS policy;new v2 BSF/BSR forms."""
    rows=[]
    def add(op,width,value,*,dest=7,source=1,memory=None,address32=False,flags=0x8d7,seed=True,prefix=b''):
        mask=(1<<(width*8))-1;value&=mask
        regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x17000,0x12345678,0xabcdef01,0x88776655]
        if memory is None:regs[source]=(0xa5a50000|value)if width==2 else value
        code=b'\xfa\x68'+struct.pack('<H',flags)+b'\x9d'+b''.join(bytes((0x66,0xb8+n))+struct.pack('<I',v)for n,v in enumerate(regs));count=11
        changes={0x7bfe:struct.pack('<H',flags)}
        if memory is not None and seed:
            code+=(b'\x66'if width==4 else b'')+b'\xc7\x06'+struct.pack('<H',memory)+value.to_bytes(width,'little');count+=1;changes[memory]=value.to_bytes(width,'little')
        modrm=(0xc0|dest<<3|source)if memory is None else(dest<<3|(5 if address32 else 6))
        code+=prefix+(b'\x67'if address32 else b'')+(b'\x66'if width==4 else b'')+bytes((15,0xbc+(op=='bsr'),modrm))
        if memory is not None:code+=memory.to_bytes(4 if address32 else 2,'little')
        code+=b'\xf4'
        if value:
            index=(value&-value).bit_length()-1 if op=='bsf'else value.bit_length()-1
            regs[dest]=(regs[dest]&~mask)|index
        expected=literal(regs,flags=flags&~64|(0 if value else 64),ip=0x7c00+len(code),retired=count+2)
        name=f'scan-{op}-{width*8}-{value:x}-r{dest}-'+('reg'+str(source)if memory is None else f'mem{memory:x}-a{32 if address32 else 16}')+f'-f{flags:x}-p{prefix.hex()}'
        rows.append((name,code.hex(),expected,changes))
    for op in('bsf','bsr'):
        for width in(2,4):
            mask=(1<<(width*8))-1
            for value in dict.fromkeys((0,mask,0xaaaa5555&mask,*[1<<n for n in range(width*8)])):
                add(op,width,value);add(op,width,value,dest=1)
            for dest in range(8):add(op,width,0x8001,dest=dest,prefix=b'\x3e')
            add(op,width,0,flags=0x897)
            for address32 in(False,True):
                for at in(0xfff,0x2000,0x10000-width):add(op,width,0x8001,memory=at,address32=address32)
            add(op,width,0x68fa if width==2 else 0x08d768fa,memory=0x7c00,seed=False,prefix=b'\x36')
            add(op,width,0x8001,memory=0x7c10) # rewrite already-executed code,then read it
    return rows


def bit_cases():
    """Integer bit-string equations, not the native implementation's masks.

    Deliberately preserve all policy flags literally. The v1 comparison
    excludes only OF/SF/AF/PF, undefined by these original instructions.
    """
    cases=[]
    def add(name,width,kind,index,*,memory=False,immediate=False,base=0x1000,address32=False,alias=False):
        bits=8*width;mask=(1<<bits)-1;value=0xa5a55a5a&mask
        if alias:value=index&mask
        signed=index&mask
        if signed&(1<<(bits-1)):signed-=1<<bits
        target=(base+(width*(signed//bits)if memory and not immediate else 0))&((1<<(32 if address32 else 16))-1)
        bit=index%bits;old=(value>>bit)&1
        changed=value if kind==0 else(value|(1<<bit)if kind==1 else(value&~(1<<bit)if kind==2 else value^(1<<bit)))
        regs=[0xaabb0000|value if width==2 else value,index&0xffffffff,0,0,0x7c00,0,0,0]
        ins=['fa','66b8'+struct.pack('<I',regs[0]).hex(),'66b9'+struct.pack('<I',regs[1]).hex()]
        changes={0x7bfe:bytes.fromhex('d70c')}
        if memory:
            ins.append(('66'if width==4 else'')+'c706'+struct.pack('<H',target).hex()+value.to_bytes(width,'little').hex())
            changes[target]=changed.to_bytes(width,'little')
        ins+=['68d70c','9d']
        prefix=('67'if address32 else'')+('66'if width==4 else'')
        modrm=(0x06 if memory else 0xc0)|((kind+4)<<3 if immediate else(0 if alias else 8))
        if memory and address32:modrm=(modrm&0xf8)|5
        encoded=prefix+'0f'+('ba'if immediate else('a3','ab','b3','bb')[kind])+bytes([modrm]).hex()
        if memory:encoded+=base.to_bytes(4 if address32 else 2,'little').hex()
        if immediate:encoded+=bytes([index&255]).hex()
        ins +=[encoded,'f4']
        if not memory:regs[0]=(regs[0]&~mask)|changed
        code=bytes.fromhex(''.join(ins))
        cases.append((name,code.hex(),literal(regs,flags=(0xcd7&~1)|old,ip=0x7c00+len(code),retired=len(ins)),changes))
    for width in (2,4):
        for kind,label in enumerate(('BT','BTS','BTR','BTC')):
            add(f'bit-{label}-{width*8}-register',width,kind,31 if width==4 else 15)
            add(f'bit-{label}-{width*8}-immE3',width,kind,0xe3,immediate=True)
        add(f'bit-alias-{width*8}',width,3,0x1f if width==4 else 0x0f,alias=True)
        for index,base,label in ((-1,0x1001,'negative-cross'),(-17,0x1004,'negative-floor'),(33,0xffff,'EA16-wrap')):
            add(f'bit-memory-{width*8}-'+label,width,3,index,base=base,memory=True)
        add(f'bit-memory-{width*8}-immE3',width,2,0xe3,immediate=True,memory=True,base=0x1001)
        add(f'bit-memory-{width*8}-EA32',width,1,17,memory=True,address32=True,base=0x1001)
    add('bit-memory-32-full-signed-index',4,3,0x80000000,memory=True,address32=True,base=0x10001001)
    add('bit-memory-32-high-index-EA16-wrap',4,2,0x1001f,memory=True,base=0xf001)
    ins=['fa','c706012e0800','66b900010000','2e670fbaB1012d000003','f4']
    code=bytes.fromhex(''.join(ins))
    cases.append(('bit-EMM-CS-EA32-shape',code.hex(),literal([0,0x100,0,0,0x7c00,0,0,0],flags=3,ip=0x7c00+len(code),retired=5),{0x2e01:b'\0\0'}))
    code=bytes.fromhex('fa0fba36077c00f5')
    cases.append(('bit-next-instruction-SMC',code.hex(),literal(flags=3,ip=0x7c08,retired=3),{0x7c07:b'\xf4'}))
    ins=['fa','c706ff0f0800','66c706fb7f0fba36ff','c706ff7f0f03','c6060180f4','eafb7f0000']
    code=bytes.fromhex(''.join(ins))
    cases.append(('bit-immediate-refill-crossed-data',code.hex(),literal(flags=3,ip=0x8002,retired=8),{0xfff:b'\0\0',0x7ffb:bytes.fromhex('0fba36ff0f03f4')}))
    return cases


def stack_group_cases():
    cases=[]
    original=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0,0x12345678,0xcafebabe,0xdeadbeef]
    order=[7,6,5,4,3,2,1,0]
    for width in (2,4):
        for sp,poison in ((0x9000,False),(0x100c,True),(0x1009 if width==2 else 0x1013,True),(0,False)):
            regs=original.copy();regs[4]=0x77880000|sp
            ins=['fa','fd','f9']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]
            prefix='66'if width==4 else'';ins.append(prefix+'60')
            frame=(sp-8*width)&65535;stack=bytearray(b''.join((regs[i]&((1<<(width*8))-1)).to_bytes(width,'little')for i in order))
            if poison:
                value=0xd00d if width==2 else 0xd00dbeef
                ins.append(prefix+'c706'+struct.pack('<H',frame+3*width).hex()+value.to_bytes(width,'little').hex())
                stack[3*width:4*width]=value.to_bytes(width,'little')
            expected_regs=regs.copy()
            for i in range(8):
                if i==4:continue
                value=(0x10200000+i*0x01000000)|0xa5a5
                ins.append('66'+bytes([0xb8+i]).hex()+struct.pack('<I',value).hex())
                if width==2:expected_regs[i]=(value&0xffff0000)|(regs[i]&65535)
            ins += [prefix+'61','f4'];code=bytes.fromhex(''.join(ins))
            label='zero-SP'if sp==0 else('skip-slot-cross'if sp not in(0x9000,0x100c)else('cross-poison'if poison else'high-halves'))
            cases.append((f'stack-group-{width*8}-'+label,code.hex(),literal(expected_regs,flags=0x403,ip=0x7c00+len(code),retired=22 if poison else 21),{frame:bytes(stack)}))
    regs=[0x1111,0x2222,0x3333,0x4444,0x7c40,0x5555,0x6666,0xf4]
    code=bytes.fromhex('fa'+''.join(bytes([0xb8+i]).hex()+struct.pack('<H',v).hex()for i,v in enumerate(regs)))
    assert len(code)==25
    code=code+b'\x90'*22+bytes.fromhex('600f0b')
    expected_regs=regs.copy();expected_regs[4]=0x7c30
    stack=struct.pack('<8H',*(regs[i]for i in order))
    cases.append(('stack-group-current-code-SMC',code.hex(),literal(expected_regs,ip=0x7c31,retired=33),{0x7c30:stack}))
    return cases


def paging_cases(build,out,rom=None):
    """Literal original386 supervisor mappings, constructed by actual guest code.

    Counts enumerate source instructions. A/D/physical results below are
    independent page-table equations, not native walker output.
    """
    cases=[]
    for name in ('basic','supervisor-readonly','supervisor-PDE-readonly','supervisor-PTE-readonly','AD-already','cross-page','high-linear','high-code','full-tag-collision','stale-CR3','PG-flush','A20-flush','AD-once','A20-alias','SMC-alias'):
        bits=1 if name=='supervisor-readonly'else(0x67 if name=='AD-already'else(7 if name in ('supervisor-PDE-readonly','supervisor-PTE-readonly')else 3))
        alias=name=='A20-alias';high=name=='high-linear';highcode=name=='high-code';collision=name=='full-tag-collision';remap=name in ('stale-CR3','PG-flush','A20-flush');once=name=='AD-once';smc=name=='SMC-alias'
        stack=not(high or collision or remap or once or smc)
        la=0x80405000 if high else(0x5ffe if name=='cross-page'else 0x5000)
        entries={0x9000:(0x10a000 if alias else 0xa000)|bits,0xa01c:(0x107000 if alias else 0x7000)|bits}
        if high:entries.update({0x9804:0xb000|bits,0xb014:0x31000|bits})
        elif collision:entries.update({0xa014:0x7000|bits,0x9800:0xb000|bits,0xb014:0x31000|bits})
        else:entries[0xa014]=(0x7000 if smc else(0x131000 if alias else 0x31000))|bits
        if stack:entries[0xa018]=(0x130000 if alias else 0x30000)|bits
        if highcode:entries.update({0x9804:0xb000|bits,0xb01c:0x7000|bits})
        if remap or once:entries[0xa028]=0xa000|bits
        if name=='supervisor-PDE-readonly':entries[0x9000]=0xa001
        if name=='supervisor-PTE-readonly':entries[0xa014]=0x31001
        prep=['cli','mov ax,3100h','mov es,ax',('mov word [es:0ffeh],0cdefh'if name=='cross-page'else'mov dword [es:0],89abcdefh')]
        changes={0x31ffe:bytes.fromhex('efcd')}if name=='cross-page'else{0x31000:bytes.fromhex('efcdab89')}
        if name=='cross-page':prep+=['mov ax,3000h','mov es,ax','mov word [es:0],89abh'];changes[0x30000]=bytes.fromhex('ab89')
        if remap:prep+=['mov ax,3200h','mov es,ax','mov dword [es:0],01234567h'];changes[0x32000]=bytes.fromhex('67452301')
        prep+=['mov ax,0','mov es,ax']
        if collision:prep+=['mov dword [7000h],11223344h'];changes[0x7000]=bytes.fromhex('44332211')
        prep +=[f'mov dword [{at}],{v}'for at,v in entries.items()]
        if alias:prep+=['mov al,0','out 92h,al']
        cr3=0x109000 if alias else 0x9000
        prep+=['lgdt [7da0h]',f'mov eax,{cr3}','mov cr3,eax','mov eax,80000011h','mov cr0,eax','jmp dword 8:7c80h']
        body=['mov ax,10h','mov ds,ax','mov ax,18h','mov ss,ax','mov eax,0dead1234h','mov ecx,11223344h','mov edx,55667788h','mov ebx,99aabbcch','mov esp,7000h','mov ebp,12345678h','mov esi,0abcdef01h','mov edi,88776655h']
        regs=[0xdead1234,0x11223344,0x55667788,0x89abcdef,0x7000,0x12345678,0xabcdef01,0x88776655];flags=0x96
        final={at:v|0x20 for at,v in entries.items()}
        final[0xa01c]|=0x40 # actual descriptor accessed writes to code/GDT page
        if smc:
            body+=['mov byte [5000h+((smc-$$+7c00h)&0fffh)],0f4h','smc: db 0f5h'];regs[3]=0x99aabbcc;flags=2;changes[0x7cbb]=b'\xf4';final[0xa014]|=0x40
        elif once:
            body+=['mov dword [5000h],11111111h','mov dword [0a014h],31003h','mov dword [5000h],22222222h','mov ebx,[0a014h]','mov eax,9000h','mov cr3,eax','mov dword [5000h],33333333h','mov ecx,[0a014h]'];regs[0]=0x9000;regs[1]=0x31063;regs[3]=0x31003;flags=2;changes[0x31000]=bytes.fromhex('33333333');final[0xa014]=0x31063;final[0xa028]|=0x40
        elif collision:
            body+=['mov eax,[5000h]','mov ebx,[80005000h]','mov edx,[5000h]'];regs[0]=regs[2]=0x11223344;flags=2
        elif remap:
            body+=['mov ebx,[5000h]','mov dword [0a014h],32003h']
            if name=='PG-flush':body+=['mov eax,11h','mov cr0,eax','mov edx,[5000h]','mov eax,80000011h','mov cr0,eax'];regs[2]=0
            elif name=='A20-flush':body+=['mov edx,[5000h]','mov al,0','out 92h,al'];regs[2]=0x89abcdef
            else:body+=['mov edx,[5000h]','mov eax,9000h','mov cr3,eax'];regs[2]=0x89abcdef
            body+=['mov eax,[5000h]'];regs[0]=0x1234567;flags=2;final[0xa014]=0x32023;final[0xa028]|=0x40
        else:
            body +=[f'mov ebx,[{la}]',f'add dword [{la}],1']
            if name=='cross-page':changes[0x31ffe]=bytes.fromhex('f0cd');final[0xa018]|=0x40
            else:changes[0x31000]=bytes.fromhex('f0cdab89')
            final[0xb014 if high else 0xa014]|=0x40
            if stack:body+=['pushfd','pop edx'];regs[2]=flags;changes[0x30ffc]=struct.pack('<I',flags);final[0xa018]|=0x40
        body+=['jmp stop']
        source='bits16\norg7c00h\n'+'\n'.join(prep)+'\ntimes 80h-($-$$) db 90h\nbits32\n'+'\n'.join(body)+'''\ntimes 0f0h-($-$$) db 90h
stop: hlt
times 180h-($-$$) db 0
dq 0
db 0ffh,0ffh,0,0,0,09ah,040h,0
db 0ffh,0ffh,0,0,0,092h,0cfh,0
db 0ffh,0ffh,0,0,0,092h,0,0
dw 1fh
dd 7d80h
times 510-($-$$) db 0
dw 0aa55h
'''
        if highcode:source=source.replace('db 0ffh,0ffh,0,0,0,09ah,040h,0','db 0ffh,0ffh,0,0,040h,09ah,040h,080h')
        if once:source=source.replace('times 0f0h-','times 0f8h-')
        source=source.replace('bits16','bits 16').replace('bits32','bits 32').replace('org7c00h','org 7c00h')
        endpoint=0xf8 if once else 0xf0
        asm=out/('paging-'+name+'.asm');sector=out/('paging-'+name+'.sector');asm.write_text(source);build(asm,sector);raw=sector.read_bytes();assert len(raw)==512 and raw[endpoint]==0xf4
        expected=literal(regs,flags=flags,ip=0x7cbc if smc else 0x7c01+endpoint,retired=len(prep)+14 if smc else len(prep)+len(body)+1)
        expected.update(segments=[0,8,0x18,0x10,0,0],limits=[65535,65535,65535,0xffffffff,65535,65535],attributes=[1,0x41,1,0xc1,1,1],tables=[[0x1f,0x7d80],[0x3ff,0]],cr0=0x80000011,cr3=cr3,A20=0 if alias or name=='A20-flush'else 1)
        if highcode:expected['bases'][1]=0x80400000
        changes.update({at:struct.pack('<I',v)for at,v in final.items()});changes.update({0x7d8d:b'\x9b',0x7d95:b'\x93',0x7d9d:b'\x93'})
        walks={'basic':3,'supervisor-readonly':3,'supervisor-PDE-readonly':3,'supervisor-PTE-readonly':3,'AD-already':3,'cross-page':3,'high-linear':2,'high-code':4,'full-tag-collision':4,'stale-CR3':5,'PG-flush':5,'A20-flush':5,'AD-once':6,'A20-alias':3,'SMC-alias':2}[name]
        keys=[7,0x80405]if high else([7,5]if collision or remap or smc else([7,5,10]if once else[7,5,6]))
        if highcode:keys+=[0x80407]
        rights=[]
        for key in sorted(keys):
            pde=final[0x9000+(key>>10)*4];pt=(pde&0xfffff000)&(~0x100000 if alias else 0xffffffff);pte=final[pt+(key&1023)*4]
            pa=(pte&0xfffff000)&(~0x100000 if alias else 0xffffffff)
            rights.append([key,pa>>12,bool(pde&pte&4),bool(pde&pte&2),bool(pte&64),pt>>12])
        cases.append(('paging-'+name,raw[:510].hex(),expected,changes,{},dict(walks=walks,keys=sorted(keys),rights=rights)))
    base=next(c for c in cases if c[0]=='paging-basic')
    source=(out/'paging-basic.asm').read_text().replace('dd 7d80h','dd 1ff4h')
    source=source.replace('lgdt [7da0h]','mov dword [0a004h],4003h\nmov dword [0a008h],8003h\nmov si,7d80h\nmov di,4ff4h\nmov cx,6\nrep movsw\nmov si,7d8ch\nmov di,8000h\nmov cx,10\nrep movsw\nlgdt [7da0h]')
    asm=out/'paging-cross-descriptor.asm';target=out/'paging-cross-descriptor.sector';asm.write_text(source);build(asm,target);raw=target.read_bytes()
    expected=json.loads(json.dumps(base[2]));expected['tables'][0]=[0x1f,0x1ff4];expected['retired']=44
    changes={k:v for k,v in base[3].items()if k not in (0x7d8d,0x7d95,0x7d9d)};part=bytearray(raw[0x18c:0x1a0]);part[1]=0x9b;part[9]=part[17]=0x93
    changes.update({0x4ff4:raw[0x180:0x18c],0x8000:bytes(part),0xa004:struct.pack('<I',0x4023),0xa008:struct.pack('<I',0x8063),0xa01c:struct.pack('<I',0x7023)})
    cases.append(('paging-cross-descriptor',raw[:510].hex(),expected,changes,{},dict(walks=5,keys=[1,2,5,6,7])))
    source=(out/'paging-basic.asm').read_text()
    source=source.replace('mov dword [es:0],89abcdefh','mov word [es:0ffeh],2211h\nmov ax,3000h\nmov es,ax\nmov dword [es:0],66554433h\nmov word [es:4],8877h')
    source=source.replace('lgdt [7da0h]','mov dword [0a020h],32003h\nmov dword [0a024h],33003h\nlgdt [7da0h]').replace('mov ds,ax','mov ds,ax\nmov es,ax')
    old='mov ebx,[20480]\nadd dword [20480],1\npushfd\npop edx\njmp stop'
    assert old in source;source=source.replace(old,'mov esi,5ffeh\nmov edi,8ffeh\nmov ecx,2\nrep movsd\njmp stop')
    asm=out/'paging-noncontiguous-REP.asm';target=out/'paging-noncontiguous-REP.sector';asm.write_text(source);build(asm,target);raw=target.read_bytes()
    expected=json.loads(json.dumps(base[2]));expected.update(retired=41,EFLAGS=2);expected['registers']=[0xdead1234,0,0x55667788,0x99aabbcc,0x7000,0x12345678,0x6006,0x9006];expected['segments'][0]=0x10;expected['limits'][0]=0xffffffff;expected['attributes'][0]=0xc1
    changes={k:v for k,v in base[3].items()if k not in (0x31000,0x30ffc)}
    changes.update({0x31ffe:bytes.fromhex('1122'),0x30000:bytes.fromhex('334455667788'),0x32ffe:bytes.fromhex('1122'),0x33000:bytes.fromhex('334455667788'),0xa014:struct.pack('<I',0x31023),0xa018:struct.pack('<I',0x30023),0xa020:struct.pack('<I',0x32063),0xa024:struct.pack('<I',0x33063)})
    cases.append(('paging-noncontiguous-REP',raw[:510].hex(),expected,changes,{},dict(walks=5,keys=[5,6,7,8,9])))
    if rom is not None:
        source=(out/'paging-basic.asm').read_text().replace('mov dword [40980],200707','mov dword [40980],1044483')
        source=source.replace('mov ebx,[20480]\nadd dword [20480],1\npushfd\npop edx','mov ebx,[5000h]\nmov dword [5000h],0a5a55a5ah\nmov edx,[5000h]')
        asm=out/'paging-readonly-ROM.asm';target=out/'paging-readonly-ROM.sector';asm.write_text(source);build(asm,target);raw=target.read_bytes()
        value=int.from_bytes(owned_firmware(initial(bytes(512),rom,9))[0xff000:0xff004],'little')
        expected=json.loads(json.dumps(base[2]));expected.update(EFLAGS=2,retired=33);expected['registers'][2]=expected['registers'][3]=value
        changes={k:v for k,v in base[3].items()if k not in (0x30ffc,0x31000)};changes.update({0x31000:bytes.fromhex('efcdab89'),0xa014:struct.pack('<I',0xff063),0xa018:struct.pack('<I',0x30003)})
        cases.append(('paging-readonly-ROM',raw[:510].hex(),expected,changes,{},dict(walks=2,keys=[5,7])))
    return cases


def paging_eviction_case(build,out):
    base=next(c for c in paging_cases(build,out)if c[0]=='paging-basic')
    source=(out/'paging-basic.asm').read_text()
    source=source.replace('lgdt [7da0h]','mov dword [0a004h],1003h\nmov dword [0a008h],2003h\nmov dword [0a00ch],3003h\nlgdt [7da0h]')
    source=source.replace('jmp stop','\n'.join(['mov eax,[1000h]','mov eax,[2000h]','mov eax,[3000h]']*4)+'\njmp stop').replace('times 0f0h-','times 120h-')
    asm=out/'paging-pointer-eviction.asm';target=out/'paging-pointer-eviction.sector';asm.write_text(source);build(asm,target);sector=target.read_bytes();assert sector[0x120]==0xf4
    expected=json.loads(json.dumps(base[2]));expected['registers'][0]=0;expected.update(EIP=0x7d21,retired=49)
    changes=dict(base[3]);changes.update({0xa004:struct.pack('<I',0x1023),0xa008:struct.pack('<I',0x2023),0xa00c:struct.pack('<I',0x3023)})
    return ('paging-pointer-eviction',sector[:510].hex(),expected,changes)


def paging_boundary_cases(build,out):
    paging_cases(build,out) # create public source inputs, never execute them
    rows=[]
    for name,early,stop,error,reason in [('missing-PDE',True,2,0,1),('missing-PTE-A0',True,2,0,3),('missing-PTE-A1',True,2,0,2),('reserved-PDE',True,2,0,4),('reserved-PTE',True,2,0,4),('last-page-read',False,2,0,2),('last-page-write',False,2,0,2),('segment-before-page',False,5,0,0),('physical-outside',False,3,0xfe01,0),('fault-keeps-SS-shadow',False,2,0,2)]:
        cross=name in ('last-page-read','last-page-write','segment-before-page')
        source=(out/('paging-'+('cross-page'if cross else'basic')+'.asm')).read_text()
        table={0x9000:0xa003,0xa01c:0x7003,0xa014:0x31003,0xa018:0x30003}
        replacements={}
        if name=='missing-PDE':replacements[0x9000]=0
        if name in ('missing-PTE-A0','missing-PTE-A1'):replacements[0xa01c]=0
        if name=='missing-PTE-A1':replacements[0x9000]=0xa023
        if name=='reserved-PDE':replacements[0x9000]=0xa083
        if name=='reserved-PTE':replacements[0xa01c]=0x7083
        if name.startswith('last-page-'):replacements[0xa018]=0
        if name=='physical-outside':replacements[0xa014]=0x800003
        if name=='fault-keeps-SS-shadow':
            replacements[0xa014]=0
            for line in ['mov eax,0dead1234h','mov ecx,11223344h','mov edx,55667788h','mov ebx,99aabbcch','mov esp,7000h','mov ebp,12345678h','mov esi,0abcdef01h','mov edi,88776655h']:source=source.replace(line+'\n','')
        for at,val in replacements.items():
            old=f'mov dword [{at}],{table[at]}';assert old in source;source=source.replace(old,f'mov dword [{at}],{val}');table[at]=val
        if name=='last-page-write':source=source.replace('mov ebx,[24574]','mov [24574],eax')
        if name=='segment-before-page':source=source.replace('db 0ffh,0ffh,0,0,0,092h,0cfh,0','db 0ffh,05fh,0,0,0,092h,0,0')
        asm=out/('PG-boundary-'+name+'.asm');target=out/('PG-boundary-'+name+'.sector');asm.write_text(source);build(asm,target);sector=target.read_bytes()
        expected=literal([0x80000011,0,0,0,0x7c00,0,0,0],ip=0x7c50,retired=15);expected.update(cr0=0x80000011,cr3=0x9000,tables=[[0x1f,0x7d80],[0x3ff,0]])
        changes={0x31000:bytes.fromhex('efcdab89')}
        if not early:
            expected.update(registers=[0xdead1234,0x11223344,0x55667788,0x99aabbcc,0x7000,0x12345678,0xabcdef01,0x88776655],segments=[0,8,0x18,0x10,0,0],limits=[65535,65535,65535,0xffffffff,65535,65535],attributes=[1,0x41,1,0xc1,1,1],EIP=0x7cb4,retired=31 if cross else 28)
            table[0x9000]|=0x20;table[0xa01c]|=0x60
            changes.update({0x7d8d:b'\x9b',0x7d95:b'\x93',0x7d9d:b'\x93'})
            if cross:changes={k:v for k,v in changes.items()if k!=0x31000};changes[0x31ffe]=bytes.fromhex('efcd');changes[0x30000]=bytes.fromhex('ab89')
            if name.startswith('last-page-'):table[0xa014]|=0x60 if name.endswith('write')else 0x20
            if name=='physical-outside':table[0xa014]|=0x20
            if name=='segment-before-page':expected['limits'][3]=0x5fff;expected['attributes'][3]=1
            if name=='fault-keeps-SS-shadow':expected.update(registers=[0x80000018,0,0,0,0x7c00,0,0,0],EIP=0x7c8c,retired=20)
        changes.update({at:struct.pack('<I',val)for at,val in table.items()})
        rows.append((name,sector,expected,changes,stop,error,reason))
    source=(out/'paging-noncontiguous-REP.asm').read_text().replace('rep movsd','rep movsw')
    old='mov dword [40984],196611';assert old in source;source=source.replace(old,'mov dword [40984],0')
    asm=out/'PG-boundary-REP-partial.asm';target=out/'PG-boundary-REP-partial.sector';asm.write_text(source);build(asm,target);sector=target.read_bytes()
    assert sector[0xc5:0xc8]in(bytes.fromhex('f366a5'),bytes.fromhex('66f3a5'))
    expected=literal([0xdead1234,1,0x55667788,0x99aabbcc,0x7000,0x12345678,0x6000,0x9000],ip=0x7cc5,retired=38)
    expected.update(segments=[0x10,8,0x18,0x10,0,0],limits=[0xffffffff,65535,65535,0xffffffff,65535,65535],attributes=[0xc1,0x41,1,0xc1,1,1],tables=[[0x1f,0x7d80],[0x3ff,0]],cr0=0x80000011,cr3=0x9000)
    changes={0x31ffe:bytes.fromhex('1122'),0x30000:bytes.fromhex('334455667788'),0x32ffe:bytes.fromhex('1122'),0x9000:struct.pack('<I',0xa023),0xa01c:struct.pack('<I',0x7063),0xa014:struct.pack('<I',0x31023),0xa018:bytes(4),0xa020:struct.pack('<I',0x32063),0xa024:struct.pack('<I',0x33003),0x7d8d:b'\x9b',0x7d95:b'\x93',0x7d9d:b'\x93'}
    rows.append(('REP-earlier-element-survives',sector,expected,changes,2,0,2))
    source=(out/'paging-basic.asm').read_text().replace('mov ebx,[20480]','sti\nnop\nmov ebx,[20480]')
    asm=out/'PG-boundary-protected-IRQ.asm';target=out/'PG-boundary-protected-IRQ.sector';asm.write_text(source);build(asm,target);sector=target.read_bytes()
    expected=literal([0xdead1234,0x11223344,0x55667788,0x99aabbcc,0x7000,0x12345678,0xabcdef01,0x88776655],flags=0x202,ip=0x7cb6,retired=30)
    expected.update(segments=[0,8,0x18,0x10,0,0],limits=[65535,65535,65535,0xffffffff,65535,65535],attributes=[1,0x41,1,0xc1,1,1],tables=[[0x1f,0x7d80],[0x3ff,0]],cr0=0x80000011,cr3=0x9000)
    changes={0x31000:bytes.fromhex('efcdab89'),0x9000:struct.pack('<I',0xa023),0xa01c:struct.pack('<I',0x7063),0xa014:struct.pack('<I',0x31003),0xa018:struct.pack('<I',0x30003),0x7d8d:b'\x9b',0x7d95:b'\x93',0x7d9d:b'\x93'}
    rows.append(('protected-IRQ-pending-frontier',sector,expected,changes,4,0,0))
    return rows


def nmi_cases():
    cases=[]
    for name,port,ops,al,final,changed_al in [('disable-immediate',0x170,'e670',0x80,0x80,None),('enable-DX',0x70,'ee',0,0,None),('raw-lower',0x70,'ee',0x7f,0x7f,None),('all-bits',0x70,'e670',0xff,0xff,None),('operand-prefix',0x70,'66e670',1,1,None),('disable-enable',0x70,'e670b000ee',0x80,0,0),('enable-disable',0x70,'e670b080ee',0,0x80,0x80)]:
        regs=[0xdead1200|al,0x11223344,0x55660000|port,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
        ins=['fa']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]+['68d70c','9d']
        code=bytes.fromhex(''.join(ins)+ops+'f4')
        if changed_al is not None:regs[0]=0xdead1200|changed_al
        cases.append(('nmi-'+name,code.hex(),literal(regs,flags=0xcd7,ip=0x7c00+len(code),retired=15 if changed_al is not None else 13),{0x7bfe:bytes.fromhex('d70c')},{},final))
    code=bytes.fromhex('fa66b88012addeba7000e670b000eef4')
    cases.append(('nmi-native-disable-enable',code.hex(),literal([0xdead1200,0,0x70,0,0x7c00,0,0,0],ip=0x7c00+len(code),retired=7),{},{},0))
    return cases


def absent_network_cases():
    cases=[]
    for port in (0xa20,0xa24):
        for prefix in ('','66'):
            regs=[0xdead1234,0x11223344,0x55660000|port,0x99aabbcc,0x77887c00,0x12345678,0xcafebabe,0xdeadbeef]
            ins=['fa']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]+['68d708','9d',prefix+'ec','f4']
            code=bytes.fromhex(''.join(ins));regs[0]=0xdead12ff
            cases.append((f'absent-network-{port:x}-{prefix or "byte"}',code.hex(),literal(regs,flags=0x8d7,ip=0x7c00+len(code),retired=13),{0x7bfe:struct.pack('<H',0x8d7)}))
    code=bytes.fromhex('fa66b83412adde66ba200a6655ec6689c3ba240aece420f4')
    cases.append(('absent-network-both-PIC-distinct',code.hex(),literal([0xdead1200,0,0x55660a24,0xdead12ff,0x7c00,0,0,0],ip=0x7c18,retired=9),{}))
    return cases


def protected_cases(build, out):
    """Literal cold GDT/PE programs; high code is copied by the guest itself.

    Counts enumerate actual instruction paths, never product disassembly.
    No cached-segment, RAM or return-frame injection.
    """
    cases=[]
    def assemble(name, source):
        asm=out/(name+'.asm');sector=out/(name+'.sector')
        asm.write_text('bits 16\norg 7c00h\n'+source+'\ntimes 510-($-$$) db 0\ndw 0aa55h\n')
        build(asm,sector);raw=sector.read_bytes();assert len(raw)==512
        return raw
    for name,base,code_access in [('PE16',0,0x9a),('PE16-high-data',0x200000,0x9a),('PE16-conforming',0,0x9e),('PE16-A20-off',0x100000,0x9a),('PE16-GDT-cross-page',0,0x9a)]:
        desc=struct.pack('<HHBBBB',0xffff,base&65535,(base>>16)&255,0x92,0,(base>>24)&255)
        a20=name=='PE16-A20-off';cross=name=='PE16-GDT-cross-page';table=0x7ff7 if cross else 0x7d08
        prelude='mov al,0\nout 92h,al\n'if a20 else('mov si,7d08h\nmov di,7ff7h\nmov cx,24\nrep movsb\n'if cross else'')
        source=f'''cli
{prelude}
lgdt [7d00h]
mov eax,11h
mov cr0,eax
jmp 8:entry
entry:
mov ax,10h
mov ds,ax
mov es,ax
mov ss,ax
mov eax,12345678h
push eax
pop ebx
hlt
times 100h-($-$$) db 0
dw 17h
dd {table}
dw 0
dq 0
db 0ffh,0ffh,0,0,0,{code_access},0,0
db {','.join(str(b)for b in desc)}'''
        sector=assemble(name,source)
        expected=literal([0x12345678,0,0,0x12345678,0x7c00,0,0,0],ip=0x7c28,retired=13)
        expected.update(segments=[0x10,8,0x10,0x10,0,0],bases=[base,0,base,base,0,0],cr0=0x11,tables=[[0x17,0x7d08],[0x3ff,0]])
        expected['access'][1]=code_access|1
        changes={table+13:bytes([code_access|1]),table+21:b'\x93',(base&~0x100000 if a20 else base)+0x7bfc:bytes.fromhex('78563412')}
        if a20:expected.update(A20=0,EIP=0x7c2c,retired=15)
        if cross:
            expected.update(EIP=0x7c33,retired=17,tables=[[0x17,table],[0x3ff,0]])
            expected['registers'][6:8]=[0x7d20,0x800f]
            copied=bytearray(sector[0x108:0x120]);copied[13]|=1;copied[21]|=1;changes={table:bytes(copied),0x7bfc:bytes.fromhex('78563412')}
        cases.append((name,sector[:510].hex(),expected,changes))
    item=cases[0];raw=bytes.fromhex(item[1]);assert bytes.fromhex('6650665bf4')in raw
    raw=raw.replace(bytes.fromhex('6650665bf4'),bytes.fromhex('66606661f4'),1)
    e=json.loads(json.dumps(item[2]));e['registers'][3]=0
    changes=dict(item[3]);changes[0x7be0]=struct.pack('<8I',0,0,0,0x7c00,0,0,0,0x12345678)
    cases.append(('PE16-stack-group',raw.hex(),e,changes))
    name='PE32-high-EIP-return'
    sector=assemble(name,'''cli
lgdt [7d00h]
mov eax,11h
mov cr0,eax
jmp 8:entry
entry:
mov ax,10h
mov es,ax
mov si,7d80h
xor di,di
mov cx,36
rep movsb
jmp dword 18h:10000h
times 80h-($-$$) db 0
bits 16
return16:
mov eax,10h
mov cr0,eax
jmp 0:7ca0h
times 0a0h-($-$$) db 0
hlt
times 100h-($-$$) db 0
dw 1fh
dd 7d08h
dw 0
dq 0
db 0ffh,0ffh,0,0,0,09ah,0,0
db 0ffh,0ffh,0,0,1,092h,0,0
db 0ffh,0ffh,0,0,0,09ah,041h,0
times 180h-($-$$) db 0
bits 32
mov eax,11223344h
push eax
pop edx
mov ecx,2
again: loop again
mov ax,0beefh
jmp short skip
db 0fh,0bh
skip: db 66h
mov ax,1234h
mov ebx,eax
jmp 8:7c80h
''')
    payload=sector[0x180:0x180+36]
    assert payload.hex()=='b844332211505ab902000000e2fe66b8efbeeb020f0b6666b8341289c3ea807c00000800'
    expected=literal([0x10,0,0x11223344,0x11221234,0x7c00,0,0x7da4,36],flags=0x46,ip=0x7ca1,retired=27)
    expected.update(segments=[0x10,0,0,0,0,0],bases=[0x10000,0,0,0,0,0],tables=[[0x1f,0x7d08],[0x3ff,0]])
    cases.append((name,sector[:510].hex(),expected,{0x7d15:b'\x9b',0x7d1d:b'\x93',0x7d25:b'\x9b',0x7bfc:bytes.fromhex('44332211'),0x10000:payload}))
    grouped=bytearray(sector);assert grouped.count(bytes.fromhex('b92400f3a4'))==1
    grouped=grouped.replace(bytes.fromhex('b92400f3a4'),bytes.fromhex('b92600f3a4'),1)
    grouped_payload=payload[:7]+bytes.fromhex('6061')+payload[7:]
    grouped[0x180:0x180+38]=grouped_payload
    e=json.loads(json.dumps(expected));e.update(retired=29);e['registers'][6:8]=[0x7da6,38]
    changes={0x7d15:b'\x9b',0x7d1d:b'\x93',0x7d25:b'\x9b',0x10000:grouped_payload,0x7be0:struct.pack('<8I',38,0x7da6,0,0x7c00,0,0x11223344,0,0x11223344)}
    cases.append(('PE32-high-EIP-stack-group',grouped[:510].hex(),e,changes))
    name='PE16-unreal-dword-16K'
    sector=assemble(name,'''cli
lgdt [7d00h]
mov eax,11h
mov cr0,eax
jmp 8:enter
enter:
mov ax,10h
mov ds,ax
mov es,ax
mov eax,10h
mov cr0,eax
jmp 0:copy
copy:
mov eax,0a1b2c3d4h
mov edi,200000h
mov ecx,4096
a32 rep stosd
mov esi,200000h
mov edi,300000h
mov ecx,4096
a32 rep movsd
hlt
times 100h-($-$$) db 0
dw 17h
dd 7d08h
dw 0
dq 0
db 0ffh,0ffh,0,0,0,09ah,0,0
db 0ffh,0ffh,0,0,0,092h,0cfh,0
''')
    expected=literal([0xa1b2c3d4,0,0,0,0x7c00,0,0x204000,0x304000],ip=0x7c56,retired=20)
    expected.update(segments=[0x10,0,0,0x10,0,0],limits=[0xffffffff,65535,65535,0xffffffff,65535,65535],attributes=[0xc1,1,1,0xc1,1,1],tables=[[0x17,0x7d08],[0x3ff,0]])
    payload=bytes.fromhex('d4c3b2a1')*4096
    cases.append((name,sector[:510].hex(),expected,{0x7d15:b'\x9b',0x7d1d:b'\x93',0x200000:payload,0x300000:payload}))
    wrap=bytearray(sector)
    tail=bytes.fromhex('66b8d4c3b2a166bff8ffcdab66b90400feca66f3abf4')
    wrap[0x29:0x100]=tail.ljust(0x100-0x29,b'\0');wrap[0x11a:0x11c]=b'\x00\x01'
    expected=literal([0xa1b2c3d4,0xcafe0000,0,0,0x7c00,0,0,0xabcd0008],ip=0x7c3f,retired=16)
    expected.update(segments=[0x10,0,0,0x10,0,0],bases=[0x100,0,0,0x100,0,0],limits=[0xffffffff,65535,65535,0xffffffff,65535,65535],attributes=[0xc1,1,1,0xc1,1,1],tables=[[0x17,0x7d08],[0x3ff,0]])
    cases.append(('PE16-unreal-index16-wrap',wrap[:510].hex(),expected,{0x7d15:b'\x9b',0x7d1d:b'\x93',0x100f8:bytes.fromhex('d4c3b2a1')*2,0x100:bytes.fromhex('d4c3b2a1')*2}))
    disk=bytearray(sector);tail=bytes.fromhex('b80102bb0010b90200ba0000cd13f4');disk[0x29:0x100]=tail.ljust(0x100-0x29,b'\0')
    expected=literal([1,2,0,0x1000,0x7c00,0,0,0],ip=0x7c38,retired=29)
    expected.update(segments=[0x10,0,0,0x10,0,0],limits=[0xffffffff,65535,65535,0xffffffff,65535,65535],attributes=[0xc1,1,1,0xc1,1,1],tables=[[0x17,0x7d08],[0x3ff,0]])
    payload=bytes(range(256))*2
    changes={0x7d15:b'\x9b',0x7d1d:b'\x93',0x1000:payload,0x7bf4:struct.pack('<6H',2,1,0,0x7c37,0,2)}
    cases.append(('PE16-unreal-disk-read',disk[:510].hex(),expected,changes,{512:payload}))
    limited=bytearray(disk);limited[0x118:0x11a]=struct.pack('<H',0x11ff);limited[0x11e]=0
    e=json.loads(json.dumps(expected));e['limits'][0]=e['limits'][3]=0x11ff;e['attributes'][0]=e['attributes'][3]=1
    cases.append(('PE16-retained-limit-disk-exact',limited[:510].hex(),e,changes,{512:payload}))
    for name,tail,retired,regs,data_changes,cs_attr in (
            ('PE-bit16-cross',bytes.fromhex('b810008ed8c706ff0f08000fba36ff0f03f4'),10,[0x10,0,0,0,0x7c00,0,0,0],{0xfff:b'\0\0',0x7d1d:b'\x93'},0),
            ('PE-bit32-default',bytes.fromhex('b85a5aa5a5b91f0000000fb3c8f4'),9,[0x25a55a5a,31,0,0,0x7c00,0,0,0],{},0x40)):
        raw=bytearray(512);code=bytes.fromhex('fa0f0116007d66b8110000000f22c0ea147c0800')+tail
        raw[:len(code)]=code;struct.pack_into('<HI',raw,0x100,0x17,0x7d08)
        raw[0x110:0x118]=bytes([255,255,0,0,0,0x9a,cs_attr,0]);raw[0x118:0x120]=bytes.fromhex('ffff000000920000')
        e=literal(regs,flags=3,ip=0x7c00+len(code),retired=retired);e['cr0']=0x11;e['segments'][1]=8;e['tables'][0]=[0x17,0x7d08];e['attributes'][1]=1|cs_attr
        if name=='PE-bit16-cross':e['segments'][3]=0x10
        cases.append((name,raw[:510].hex(),e,{0x7d15:b'\x9b'}|data_changes))
    raw=bytearray(512);code=bytes.fromhex('fa0f0116007d66b8110000000f22c0ea147c080066b88012addee670f4')
    raw[:len(code)]=code;struct.pack_into('<HI',raw,0x100,0x17,0x7d08);raw[0x110:0x118]=bytes.fromhex('ffff0000009a0000')
    e=literal([0xdead1280,0,0,0,0x7c00,0,0,0],ip=0x7c00+len(code),retired=8);e['cr0']=0x11;e['segments'][1]=8;e['tables'][0]=[0x17,0x7d08]
    cases.append(('PE-NMI-latch',raw[:510].hex(),e,{0x7d15:b'\x9b'}))
    return cases


def protected_boundaries():
    """Literal priority/cache/PIC nonpublication oracles for the admitted slice."""
    rows=[]
    header=bytes.fromhex('fa0f0116007d66b8110000000f22c0')
    descriptor=lambda access=0x9a,attr=0,limit=0xffff:struct.pack('<HHBBBB',limit&65535,0,0,access,attr|(limit>>16),0)
    def sector(code,cs=None,data=None,limit=0x17):
        s=bytearray(512);s[:len(code)]=code;s[0x100:0x106]=struct.pack('<HI',limit,0x7d08)
        s[0x110:0x118]=descriptor()if cs is None else cs
        s[0x118:0x120]=descriptor(0x92)if data is None else data
        s[510:]=b'\x55\xaa';return s
    def expected(ip=0x7c0f,retired=4,ax=0x11,entered=False,limit=0x17):
        e=literal([ax,0,0,0,0x7c00,0,0,0],ip=ip,retired=retired)
        e.update(cr0=0x11,tables=[[limit,0x7d08],[0x3ff,0]])
        if entered:e['segments'][1]=8
        return e
    for name,selector,cs,table_limit,target,diag in [
        ('CS-null',0,descriptor(),0x17,0x7c14,(13,0,0)),
        ('GDT-bounds',8,descriptor(),0,0x7c14,(13,8,0)),
        ('CS-data-type',8,descriptor(0x92),0x17,0x7c14,(13,8,0)),
        ('CS-privilege-before-present',8,descriptor(0x7a),0x17,0x7c14,(13,8,0)),
        ('CS-not-present',8,descriptor(0x1a),0x17,0x7c14,(11,8,0)),
        ('CS-target-limit',8,descriptor(limit=0x7c13),0x17,0x7c14,(13,0,0)),
        ('LDT-unimplemented',0xc,descriptor(),0x17,0x7c14,(65535,0,1)),
        ('CS-execute-only-frontier',8,descriptor(0x98),0x17,0x7c14,(65535,0,10)),
        ('CS-conforming-RPL-frontier',0xb,descriptor(0x9e),0x17,0x7c14,(65535,0,2))]:
        s=sector(header+b'\xea'+struct.pack('<HH',target,selector),cs,limit=table_limit)
        rows.append((name,s,expected(limit=table_limit),{},diag,5 if diag[0]!=65535 else 2,'010000'))
    far=header+bytes.fromhex('ea147c0800')
    for name,selector,reg,data,after,diag in [
        ('DS-null-use',0,0xd8,descriptor(0x92),'a10000',(13,0,0)),
        ('DS-RPL',0x13,0xd8,descriptor(0x92),'',(13,0x10,0)),
        ('DS-not-present',0x10,0xd8,descriptor(0x12),'',(11,0x10,0)),
        ('DS-execute-only',0x10,0xd8,descriptor(0x98),'',(13,0x10,0)),
        ('DS-readonly-write',0x10,0xd8,descriptor(0x90),'a30005',(13,0,0)),
        ('SS-null',0,0xd0,descriptor(0x92),'',(13,0,0)),
        ('SS-not-present',0x10,0xd0,descriptor(0x12),'',(12,0x10,0)),
        ('SS-type-before-present',0x10,0xd0,descriptor(0x10),'',(13,0x10,0)),
        ('SS32-stack-user-frontier',0x10,0xd0,descriptor(0x92,0x40),'50',(65535,0,0))]:
        code=far+b'\xb8'+struct.pack('<H',selector)+bytes([0x8e,reg])+bytes.fromhex(after)+b'\xf4'
        s=sector(code,data=data);loaded=bool(after)
        e=expected(ip=0x7c19 if loaded else 0x7c17,retired=7 if loaded else 6,ax=selector,entered=True)
        changes={0x7d15:b'\x9b'}
        if name=='SS32-stack-user-frontier':
            e['segments'][2]=0x10;e['attributes'][2]=0x41;changes[0x7d1d]=b'\x93'
        elif loaded:
            if selector==0:e['access'][3]=e['attributes'][3]=e['limits'][3]=0
            else:
                e['segments'][3]=0x10;e['access'][3]=0x91;changes[0x7d1d]=b'\x91'
        rows.append((name,s,e,changes,diag,5 if diag[0]!=65535 else 2,'010001'if name=='SS32-stack-user-frontier'else'010000'))
    for name,op in [('software-INT8','cd08'),('IRET','cf'),('RETF','cb'),('far-CALL','9a00000000')]:
        s=sector(far+bytes.fromhex(op));rows.append((name,s,expected(ip=0x7c14,retired=5,entered=True),{0x7d15:b'\x9b'},(65535,0,0),4,'010000'))
    s=sector(far+bytes.fromhex('fb90f4'));e=expected(ip=0x7c16,retired=7,entered=True);e['EFLAGS']=0x202
    rows.append(('eligible-IRQ-pending-retained',s,e,{0x7d15:b'\x9b'},(65535,0,0),4,'010000'))
    code=far+bytes.fromhex('b810008ec0be0000bfffffa5f4');e=expected(ip=0x7c1f,retired=9,ax=0x10,entered=True)
    e['registers'][7]=65535;e['segments'][0]=0x10
    rows.append(('protected-MOVSW-limit-no-real-frame',sector(code),e,{0x7d15:b'\x9b',0x7d1d:b'\x93'},(13,0,0),5,'010000'))
    code=far+bytes.fromhex('beffffbf000036a5f4');e=expected(ip=0x7c1a,retired=7,entered=True);e['registers'][6]=65535
    rows.append(('protected-SS-source-limit',sector(code),e,{0x7d15:b'\x9b'},(12,0,0),5,'010000'))
    code=far+bytes.fromhex('be1300b810008ed08edef4');e=expected(ip=0x7c1c,retired=8,ax=0x10,entered=True)
    e['registers'][6]=0x13;e['segments'][2]=0x10
    rows.append(('fault-keeps-MOVSS-shadow',sector(code),e,{0x7d15:b'\x9b',0x7d1d:b'\x93'},(13,0x10,0),5,'010001'))
    code=far+bytes.fromhex('bb607dc507f4');s=sector(code,data=descriptor(0x12));s[0x160:0x164]=bytes.fromhex('efbe1000')
    e=expected(ip=0x7c17,retired=6,entered=True);e['registers'][3]=0x7d60
    rows.append(('LDS-failure-GPR-unpublished',s,e,{0x7d15:b'\x9b'},(11,0x10,0),5,'010000'))
    for value,diag,stop in ((0x80000010,(13,0,0),5),(0x80000011,(65535,0,0),2)):
        code=b'\xfa\x66\xb8'+struct.pack('<I',value)+bytes.fromhex('0f22c0f4')
        s=bytearray(512);s[:len(code)]=code;s[510:]=b'\x55\xaa'
        e=literal([value,0,0,0,0x7c00,0,0,0],ip=0x7c07,retired=2)
        if value==0x80000011:e.update(cr0=value,EIP=0x7c0a,retired=3) # accepted PG now reaches its absent-directory frontier
        rows.append(('PG-write-'+hex(value),s,e,{},diag,stop,'010000'))
    code=bytes.fromhex('fa0f0116007d66b8110000000f22c0ea147c0800b810008ed88ec066b8100000000f22c0ea297c0000b80102bb0010b90200ba0000cd13f4')
    s=sector(code,data=descriptor(0x92,limit=0x11fe))
    e=literal([0x201,2,0,0x1000,0x7bfa,0,0,0],ip=0xfe00,retired=16)
    e.update(segments=[0x10,0xf000,0,0x10,0,0],bases=[0,0xf0000,0,0,0,0],tables=[[0x17,0x7d08],[0x3ff,0]])
    e['limits'][0]=e['limits'][3]=0x11fe
    rows.append(('disk-retained-limit-one-byte-short',s,e,{0x7d15:b'\x9b',0x7d1d:b'\x93',0x7bfa:struct.pack('<3H',0x7c37,0,2)},(65535,0,0),2,'010000'))
    s=sector(far+bytes.fromhex('ba200aecf4'));e=expected(ip=0x7c17,retired=6,entered=True);e['registers'][2]=0xa20
    rows.append(('absent-network-PE-profile-frontier',s,e,{0x7d15:b'\x9b'},(65535,0,0),2,'010000'))
    for name,tail,vector in [('bit-CS-write-rights','2e0fba36001003',13),('bit-SS-whole-span','360fba36ffff03',12)]:
        e=expected(ip=0x7c14,retired=5,ax=0x11,entered=True)
        rows.append((name,sector(far+bytes.fromhex(tail)),e,{0x7d15:b'\x9b'},(vector,0,0),5,'010000'))
    return rows


