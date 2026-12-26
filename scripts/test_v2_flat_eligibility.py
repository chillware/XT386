"""Literal flat32 lane classification/lifetime,not an ISA or speed proof.

The optional --cache-proof checks the isolated eligibility cache. The
revised 0.25% DIR/EMM tolerance admits 419's 1.05..1.15% Windows gain with
its 0.005% EMM cost;the earlier strict-rule rejection remains historical.

Execute the real native entry only as far as its checked/proved continuation.
Architectural fields are public helper inputs;no guest instruction or result
is injected. Full cold CPU/RAM comparisons remain separate.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re,struct,subprocess
from pathlib import Path
from common import ROOT
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--cache-proof',action='store_true');p.add_argument('--rom',type=Path);a=p.parse_args()
    assert not a.out.exists();a.out.mkdir()
    raw=a.exe.read_bytes();m=layout(raw[32:]);text=a.map.read_text();code=code_symbols(text,m)
    sy={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    rows=[];result=dict(complete=False,scope=__doc__,EXE_SHA256=hashlib.sha256(raw).hexdigest(),cases=rows)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    try:
        for name,cr0,flags,cpl,base,limit,want in (
            ('flat-kernel',0x11,2,0,0,0xffffffff,True),
            ('paged-flat-kernel',0x80000011,2,0,0,0xffffffff,True),
            ('real',0x10,2,0,0,0xffffffff,False),
            ('V86',0x11,0x23002,3,0,0xffffffff,False),
            ('ring3',0x11,2,3,0,0xffffffff,True),
            ('ring2',0x11,2,2,0,0xffffffff,False),
            ('low-base',0x11,2,0,1,0xffffffff,False),
            ('high-base',0x11,2,0,0x10000,0xffffffff,False),
            ('low-limit',0x11,2,0,0,0xfffffffe,False),
            ('high-limit',0x11,2,0,0,0xfffeffff,False)):
            assert time.monotonic()-START<30
            address=0x10100;data=address+m['data_file_offset'];u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(address,raw[32:])
            def put(n,v,w=2,offset=0):u.mem_write(data+sy[n]+offset,v.to_bytes(w,'little'))
            for reg,v in((UC_X86_REG_CS,address>>4),(UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_SP,m['stack_top']),(UC_X86_REG_EFLAGS,2)):u.reg_write(reg,v)
            def invoke(name):
                site=code[name];cs=(address>>4)+site['paragraph'];target=cs*16+0xfff0;done=[]
                u.reg_write(UC_X86_REG_CS,cs);u.reg_write(UC_X86_REG_SP,m['stack_top']-2)
                u.mem_write(data+m['stack_top']-2,b'\xf0\xff')
                def returned(machine,pc,size,unused):
                    if pc==target:done.append(pc);machine.emu_stop()
                hook=u.hook_add(UC_HOOK_CODE,returned,begin=target,end=target)
                try:u.emu_start(address+site['PC'],0xfffff,count=300000,timeout=1000000)
                finally:u.hook_del(hook)
                assert done and u.reg_read(UC_X86_REG_SP)==m['stack_top'],name
            invoke('v2_cold_link_init')
            invoke('v2_flat32_link_init')
            put('v2_cr0',cr0,4);put('v2_eflags',flags,4);put('v2_cpl',cpl,1);put('v2_code32',1,1)
            put('v2_segment_bases',base,4,4);put('v2_segment_limits',limit,4,4)
            put('v2_eip',0x1000,4);put('v2_direct_linear_page',0x1000,4);put('v2_direct_page',1);put('v2_direct_frame',0x3000);put('v2_direct_safe_end',4095)
            stops=[];classifications=[]
            end={address+code['v2_flat32_entry.proved']['PC']:True,address+code['v2_tight_checked_entry']['PC']:False}
            classify=address+code['v2_flat32_entry.classify']['PC']if 'v2_flat32_entry.classify'in code else None
            def observe(machine,pc,size,unused):
                if pc==classify:classifications.append(pc)
                if pc in end:stops.append(end[pc]);machine.emu_stop()
            u.hook_add(UC_HOOK_CODE,observe)
            arch=bytes(u.mem_read(data+m['arch'],142))
            for repeat in range(3):
                u.reg_write(UC_X86_REG_CS,(address>>4)+code['v2_flat32_entry']['paragraph'])
                u.emu_start(address+code['v2_flat32_entry']['PC'],0xfffff,count=10000,timeout=1000000)
                assert stops==[want]*(repeat+1) and bytes(u.mem_read(data+m['arch'],142))==arch,(name,stops)
            if a.cache_proof:
                assert classify and len(classifications)==1,(name,len(classifications))
                assert u.mem_read(data+sy['v2_flat32_eligible'],1)==bytes([1 if want else 2])
                expected_classifications=1
                for notification in('v2_mapping_changed','v2_tlb_flush','v2_pm_reset'):
                    invoke(notification)
                    # CR3/A20 expire pointers,not this PE/VM/CPL/CS predicate.
                    expired=notification!='v2_tlb_flush'
                    if expired:expected_classifications+=1
                    assert u.mem_read(data+sy['v2_flat32_eligible'],1)==bytes([0 if expired else 1 if want else 2]),(name,notification)
                    # Republish this helper fixture's resident code-page proof.
                    # Notification effects are real;this is not a guest run.
                    put('v2_code32',1,1);put('v2_direct_linear_page',0x1000,4);put('v2_direct_page',1);put('v2_direct_frame',0x3000);put('v2_direct_safe_end',4095)
                    u.reg_write(UC_X86_REG_CS,(address>>4)+code['v2_flat32_entry']['paragraph'])
                    u.emu_start(address+code['v2_flat32_entry']['PC'],0xfffff,count=10000,timeout=1000000)
                    assert stops[-1]==want and len(classifications)==expected_classifications
                    assert bytes(u.mem_read(data+m['arch'],142))==arch
            rows.append(dict(name=name,PASS=True,classifications=len(classifications)));save()
        if a.rom:
            from v2_harness import run
            from test_bios_post import initial
            from test_v2_floppy_media import owned_removable_firmware
            from test_v2_core import literal
            rom=a.rom.read_bytes();result['ROM_SHA256']=hashlib.sha256(rom).hexdigest()
            for name,descriptor,offset in(('nonzero-base',0x00cf9a001000ffff,0x1000),('narrow-limit',0x00409a000000ffff,0)):
                asm=a.out/(name+'.asm');binary=a.out/(name+'.sector')
                asm.write_text('''bits 16
org 7c00h
cli
lgdt [gdtr]
mov eax,11h
mov cr0,eax
jmp dword 8:flat
bits 32
flat:
mov ax,10h
mov ds,ax
mov es,ax
mov ss,ax
mov esp,17000h
mov eax,12345678h
mov ecx,3
warm: inc eax
loop warm
jmp dword 18h:nonflat-'''+str(offset)+'''
nonflat: inc ebx
jmp dword 8:again
again: inc edx
hlt
endpoint:
align 8
gdt: dq 0,00cf9a000000ffffh,00cf92000000ffffh,'''+str(descriptor)+'''
gdtr: dw 31
dd gdt
db 'FLATCTX1'
dw endpoint,gdt
times 510-($-$$)db 0
dw 0aa55h
''')
                with (a.out/(name+'.stdout')).open('xb')as sout,(a.out/(name+'.stderr')).open('xb')as serr:
                    child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(asm),'-o',str(binary)],stdout=sout,stderr=serr)
                    receipt=dict(PID=child.pid,name=name);result.setdefault('builds',[]).append(receipt);save()
                    wait=child.wait(timeout=10);receipt.update(numeric_wait=wait,forced=False,EOF=True);save();assert wait==0
                sector=binary.read_bytes();end,gdt=struct.unpack_from('<2H',sector,sector.index(b'FLATCTX1')+8)
                cold=owned_removable_firmware(initial(sector,rom,18));ram=bytearray(cold)
                for displacement in(13,21,29):ram[gdt+displacement]|=1
                want=literal([0x1234567b,0,1,1,0x17000,0,0,0],flags=2,ip=end,retired=23)
                want.update(segments=[16,8,16,16,0,0],bases=[0]*6,limits=[0xffffffff]*4+[65535]*2,attributes=[0xc1]*4+[1]*2,cr0=0x11,tables=[[31,gdt],[0x3ff,0]])
                observed=[]
                def probe(machine,pc,size,md):
                    data=0x10100+md['data_file_offset']
                    def entry(machine,pc,size,unused):
                        cs=int.from_bytes(machine.mem_read(data+md['arch']+34,2),'little')
                        if a.cache_proof:
                            flag=machine.mem_read(data+sy['v2_flat32_eligible'],1)[0]
                            assert flag in((0,1)if cs==8 else(0,2)),(name,cs,flag)
                            observed.append((cs,flag))
                    at=0x10100+code['v2_flat32_entry']['PC']
                    machine.hook_add(UC_HOOK_CODE,entry,begin=at,end=at)
                g=run(raw,sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=16000000,observer=probe,observer_points=('start',))
                row=dict(name='cold-CS-roundtrip-'+name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,observed=observed);rows.append(row);save()
                assert g['state']==want and row['RAM_equal'],row
                assert g['native_completed']and g['exit_code']==0 and g['stop']==1 and g['pending']==g['ISR']==g['shadow']==0
                assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
                if a.cache_proof:assert {cs for cs,_ in observed}=={8,24},observed
                row['PASS']=True;save()
        result['complete']=True;print('PASS',len(rows),'flat32 classification/CS-roundtrip'+('/cached reuse'if a.cache_proof else''),flush=True)
    except BaseException as error:result['error']=repr(error);raise
    finally:result['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
