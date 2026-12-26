"""Rejected 413/415 prototype proof-lifetime controls,not the selected runtime.

Use --exe with the retained prototype build. Its context-bank redesign lost
the DIR/EMM performance comparison;keeping this oracle does not adopt it.

Publish completed checked intervals through the real scalar publisher,change
the declared segment context,and require a recent proof only in its exact
context. Full cold CPU/RAM and permission/provider controls remain separate.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re,struct
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for name in('exe','out'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    raw=a.exe.read_bytes();m=layout(raw[32:]);text=a.exe.with_name('native.map').read_text();code=code_symbols(text,m)
    names={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    base=0x10100;data=base+m['data_file_offset'];rows=[]
    result=dict(complete=False,EXE_SHA256=hashlib.sha256(raw).hexdigest(),scope=__doc__,cases=rows)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    def fresh(segment,intent):
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,raw[32:])
        u.mem_write(data+m['bss_start'],bytes(m['stack_top']-m['bss_start']))
        for r in(UC_X86_REG_DS,UC_X86_REG_SS):u.reg_write(r,data>>4)
        u.reg_write(UC_X86_REG_SP,m['stack_top']-32)
        def put(n,v,w=2,offset=0):u.mem_write(data+names[n]+offset,v.to_bytes(w,'little'))
        def invoke(n):
            s=code[n];sp=u.reg_read(UC_X86_REG_SP);done=[];u.reg_write(UC_X86_REG_CS,(base>>4)+s['paragraph'])
            def stop(v,pc,length,unused):
                if v.reg_read(UC_X86_REG_SP)==sp and v.mem_read(pc,1)==b'\xc3':done.append(pc);v.emu_stop()
            h=u.hook_add(UC_HOOK_CODE,stop,begin=base,end=data-1)
            try:u.emu_start(base+s['PC'],data,count=300000,timeout=1000000)
            finally:u.hook_del(h)
            assert len(done)==1,n
        invoke('v2_cold_link_init')
        put('v2_first_frame',0x4000);put('v2_frame_count',64)
        put('v2_data_segment',segment,1);put('v2_operand_write',intent,1)
        put('v2_operand_width',1,1);put('v2_operand_second_count',0)
        put('v2_clock_pending',1,1);put('v2_irq_inservice',1,1);put('v2_interrupt_shadow',2,1)
        cell=names['v2_scalar_memos']+(segment*2+intent)*32
        def context(base_value=0,limit=65535,access=0x93,attrs=1,cpl=0,flags=2,selector=0x10):
            put('v2_segments',selector,2,segment*2);put('v2_segment_bases',base_value,4,segment*4)
            put('v2_segment_limits',limit,4,segment*4);put('v2_segment_access',access,1,segment)
            put('v2_segment_attributes',attrs,1,segment);put('v2_cpl',cpl,1);put('v2_eflags',flags,4);put('v2_cr0',0x11,4)
        def publish(offset,physical,frame):
            put('v2_immediate',offset,4);put('v2_operand_first',physical,4);put('v2_operand_first_frame',frame)
            u.reg_write(UC_X86_REG_SI,cell);invoke('v2_scalar_prepare.publish')
            assert int.from_bytes(u.mem_read(data+cell,2),'little')==frame
        def expire():
            u.reg_write(UC_X86_REG_BX,segment*2);u.reg_write(UC_X86_REG_EFLAGS,0x447)
            regs=(UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_SI,UC_X86_REG_DI,UC_X86_REG_BP,UC_X86_REG_ES)
            before=[u.reg_read(r)for r in regs];invoke('v2_scalar_forget_segment')
            assert [u.reg_read(r)for r in regs]==before and u.reg_read(UC_X86_REG_EFLAGS)&65535==0x447
            assert u.mem_read(data+cell,2)==b'\0\0'
        def lookup(offset):
            u.reg_write(UC_X86_REG_BP,cell);u.reg_write(UC_X86_REG_DI,offset&65535);u.reg_write(UC_X86_REG_AX,offset>>16)
            invoke('v2_scalar_recent')
            # The helper may copy an invalid slot with CF=0;the real caller
            # still validates FRAME and the complete interval before use.
            proof=bytes(u.mem_read(data+cell,26));frame,first,span=struct.unpack_from('<HIH',proof)
            return not(u.reg_read(UC_X86_REG_EFLAGS)&1)and bool(frame)and 0<=offset-first<=span
        return u,put,invoke,context,publish,expire,lookup,cell
    try:
        for segment in range(6):
            for intent in(0,1):
                for field,value in(('base_value',0x20000),('selector',0x20),('limit',32767),('access',0x91),('attrs',0x41),('cpl',3),('flags',0x23002)):
                    assert time.monotonic()-START<60
                    u,put,invoke,context,publish,expire,lookup,cell=fresh(segment,intent)
                    context();publish(0x1000,0x1000,0x4400);proof=bytes(u.mem_read(data+cell,26));expire()
                    context(**{field:value});assert not lookup(0x1000),'A proof reused in a different context'
                    # A hashes to slot1;B uses slot2(or0 with base20000h).
                    # A deliberate same-slot replacement is a separate case.
                    publish(0x2000,0x22000,0x4500);expire();context()
                    row=dict(segment=segment,intent=intent,changed=field,PASS=False);rows.append(row);save()
                    assert lookup(0x1000),('Original exact context was unnecessarily discarded',row)
                    assert bytes(u.mem_read(data+cell,26))==proof
                    assert u.mem_read(data+names['v2_clock_pending'],1)==u.mem_read(data+names['v2_irq_inservice'],1)==b'\1'
                    assert u.mem_read(data+names['v2_interrupt_shadow'],1)==b'\2'
                    row['PASS']=True
        for expiry in('v2_scalar_clear','v2_tlb_flush'):
            u,put,invoke,context,publish,expire,lookup,cell=fresh(3,0)
            context();publish(0x1000,0x1000,0x4400);expire();invoke(expiry)
            assert not lookup(0x1000),expiry
            rows.append(dict(expiry=expiry,PASS=True))
        u,put,invoke,context,publish,expire,lookup,cell=fresh(3,0)
        context();publish(0x1000,0x1000,0x4400);expire()
        u.reg_write(UC_X86_REG_AX,0x4400);invoke('v2_scalar_forget_frame')
        assert not lookup(0x1000);rows.append(dict(expiry='frame eviction',PASS=True))
        for target in('kernel','V86'):
            u,put,invoke,context,publish,expire,lookup,cell=fresh(3,0)
            context();publish(0x1000,0x1000,0x4400);proof=bytes(u.mem_read(data+cell,26))
            context(cpl=3,flags=0x23002 if target=='V86'else 2)
            invoke('v2_mapping_changed');assert not lookup(0x1000)
            publish(0x2000,0x2000,0x4500)
            context();invoke('v2_mapping_changed')
            row=dict(roundtrip=target,PASS=False);rows.append(row);save()
            assert lookup(0x1000)and bytes(u.mem_read(data+cell,26))==proof
            row['PASS']=True
        u,put,invoke,context,publish,expire,lookup,cell=fresh(3,0)
        for selector,offset in((0x10,0x1000),(0x20,0x2000),(0x30,0x3000)):
            context(selector=selector);publish(offset,offset,0x4400);expire()
        context(selector=0x20);assert lookup(0x2000)
        expire();context(selector=0x10);assert not lookup(0x1000)
        rows.append(dict(replacement='third context evicts oldest key,retains other key',PASS=True))
        u,put,invoke,context,publish,expire,lookup,cell=fresh(3,0)
        context();publish(0x1000,0x1000,0x4400);expire()
        context(selector=0x20);publish(0x2000,0x2000,0x4400);expire()
        u.reg_write(UC_X86_REG_AX,0x4400);invoke('v2_scalar_forget_frame')
        assert not lookup(0x2000)
        context();expire();assert not lookup(0x1000)
        rows.append(dict(expiry='same physical frame in both saved contexts',PASS=True))
        result['complete']=True;print('PASS',len(rows),'exact-context proof lifetime questions')
    except BaseException as e:result['error']=repr(e);raise
    finally:result['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
