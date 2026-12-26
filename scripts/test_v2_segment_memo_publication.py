"""Literal native publication-helper ABI controls,not guest segment-load proof.

Inputs exercise the nonvalidating publication ABI,including field-mismatch
probes;they do not admit those descriptors. Cold CPU/provider tests own
descriptor validity,fault order and integration. No guest state is injected
into a claimed DOS/Windows run by this helper fixture.
"""
import argparse,hashlib,json,re,struct,time
from pathlib import Path
from common import ROOT
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in('exe','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--baseline',action='store_true',help='Record the existing always-expire publication behavior before the replacement')
    p.add_argument('--implicit-reads',action='store_true',help='Retained closed373 trial lifetime oracle,not a selected-delivery invariant;native ABI only')
    a=p.parse_args();started=time.monotonic();assert not a.out.exists()
    raw=a.exe.read_bytes();m=layout(raw[32:]);text=a.exe.with_name('native.map').read_text();syms=code_symbols(text,m)
    names={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',text,re.M)}
    base=0x10100;data=base+m['data_file_offset'];rows=[]
    def invoke(u,name):
        site=syms[name];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph']);sp=u.reg_read(UC_X86_REG_SP);done=[]
        def stop(v,pc,length,unused):
            if v.reg_read(UC_X86_REG_SP)==sp and v.mem_read(pc,1)[0]==0xc3:done.append(pc);v.emu_stop()
        h=u.hook_add(UC_HOOK_CODE,stop,begin=base,end=data-1)
        try:u.emu_start(base+site['PC'],data,count=50000)
        finally:u.hook_del(h)
        assert len(done)==1,(name,'Root native RET not reached')
    if a.implicit_reads:
        assert not a.baseline
        for pg in(False,True):
            for cpl in(0,3):
                for width in(2,6,8):
                    u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,raw[32:])
                    u.mem_write(data+m['bss_start'],bytes(m['stack_top']-m['bss_start']))
                    for reg in(UC_X86_REG_DS,UC_X86_REG_SS):u.reg_write(reg,data>>4)
                    u.reg_write(UC_X86_REG_SP,m['stack_top']-32);invoke(u,'v2_cold_link_init')
                    def put(n,v,width=2,index=0):u.mem_write(data+names[n]+index,v.to_bytes(width,'little'))
                    put('v2_cr0',0x80000011 if pg else 0x11,4);put('v2_cpl',cpl,1)
                    put('v2_first_frame',0x4000);put('v2_frame_count',64)
                    put('v2_clock_pending',1,1);put('v2_irq_inservice',1,1);put('v2_interrupt_shadow',2,1)
                    linear=0x80003fc0 if pg else 0x31fc0;slot=((linear>>12)&2047)*2
                    put('v2_physical_frames',0x4400,index=0x31*2)
                    put('v2_frame_pages',0x31,index=4*2)
                    put('v2_tlb_tags',linear>>16,index=slot);put('v2_tlb_page_rights',0x4031,index=slot)
                    source=bytes.fromhex('0305080d15223759');u.mem_write(0x44fc0,source)
                    # Unrelated already-published explicit read/write intervals.
                    # This ABI fixture never executes a guest through these seeds.
                    seed=bytearray(12*32)
                    for i in range(12):
                        struct.pack_into('<H',seed,i*32,0x5000)
                        struct.pack_into('<3H',seed,i*32+20,4096,4095,4095)
                    u.mem_write(data+m['scalar_memos'],bytes(seed));u.mem_write(data+m['scalar_masks'],b'\xff'*24)
                    u.mem_write(data+m['scalar_saved_active'],b'\1\0')
                    arch=bytes(u.mem_read(data+m['arch'],142));out=names['v2_pm_descriptor']
                    u.mem_write(data+out,b'\xa5'*8)
                    u.reg_write(UC_X86_REG_AX,linear&65535);u.reg_write(UC_X86_REG_DX,linear>>16)
                    u.reg_write(UC_X86_REG_CX,width);u.reg_write(UC_X86_REG_DI,out);u.reg_write(UC_X86_REG_BP,0xabcd)
                    invoke(u,'v2_complex_ve_read')
                    actual=bytes(u.mem_read(data+m['scalar_memos'],len(seed)));mask=bytes(u.mem_read(data+m['scalar_masks'],24))
                    row=dict(PG=pg,CPL=cpl,width=width,PASS=False,unrelated_memos_preserved=actual==seed,unrelated_masks_preserved=mask==b'\xff'*24)
                    rows.append(row)
                    a.out.write_text(json.dumps(dict(complete=False,cases=rows,EXE_SHA256=hashlib.sha256(raw).hexdigest(),scope='Native implicit-read ABI;not guest permission/frame/CPU proof'),indent=2)+'\n')
                    assert bytes(u.mem_read(data+out,width))==source[:width]
                    assert bytes(u.mem_read(data+m['arch'],142))==arch
                    assert u.reg_read(UC_X86_REG_BP)==0xabcd and u.mem_read(data+names['v2_page_system'],1)==b'\0'
                    assert u.mem_read(data+m['pending'],1)==u.mem_read(data+m['isr'],1)==b'\1'and u.mem_read(data+m['shadow'],1)==b'\2'
                    assert actual==seed and mask==b'\xff'*24 and u.mem_read(data+m['scalar_saved_active'],2)==b'\1\0',row
                    row['PASS']=True
        a.out.write_text(json.dumps(dict(complete=True,cases=rows,EXE_SHA256=hashlib.sha256(raw).hexdigest(),seconds=time.monotonic()-started,scope='Native implicit-read proof lifetime ABI only;real cold fault/provider/frame tests remain required'),indent=2)+'\n')
        print('PASS',len(rows),'implicit reads retain unrelated explicit proofs');return
    for mode in('real','V86','protected'):
        kinds=('same','base')if mode=='real'else('same','selector','base','limit','rights','attributes')
        for seg in range(6):
            for kind in kinds:
                assert time.monotonic()-started<60
                u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,raw[32:])
                u.mem_write(data+m['bss_start'],bytes(m['stack_top']-m['bss_start']))
                for r in(UC_X86_REG_DS,UC_X86_REG_SS):u.reg_write(r,data>>4)
                u.reg_write(UC_X86_REG_SP,m['stack_top']-32);invoke(u,'v2_cold_link_init')
                def put(n,v,width=2,index=0):u.mem_write(data+names[n]+index,v.to_bytes(width,'little'))
                def get(n,width=2,index=0):return int.from_bytes(u.mem_read(data+names[n]+index,width),'little')
                def expected_field(want,n,v,width=2,index=0):
                    at=names[n]-m['arch']+index;want[at:at+width]=v.to_bytes(width,'little')
                put('v2_cr0',0x10 if mode=='real'else 0x11,4);put('v2_eflags',0x20002 if mode=='V86'else 2,4);put('v2_cpl',3 if mode=='V86'else 0,1)
                put('v2_irq_pending',1,1)if'v2_irq_pending'in names else u.mem_write(data+m['pending'],b'\1')
                u.mem_write(data+m['isr'],b'\1');u.mem_write(data+m['shadow'],b'\2')
                put('v2_direct_safe_end',1234);put('v2_work_pending',0,1);put('v2_code32',int(mode=='protected'),1)
                selector=0x1000 if mode!='protected'else 0x10
                old_base=0x10000;old_limit=0x1ffff if mode=='protected'else 0xffff
                old_access=0x9b if seg==1 else 0x93;old_attr=0x41 if mode=='protected'and seg==1 else 1
                new_base=old_base;new_limit=old_limit;new_access=old_access;new_attr=old_attr
                if kind=='base':
                    if mode=='protected':new_base=0x20000
                    else:old_base=0x20000
                if kind=='limit':
                    if mode=='protected':new_limit=0xffff
                    else:old_limit=0x1ffff
                if kind=='rights':
                    if mode=='protected':new_access^=2
                    else:old_access^=2
                if kind=='attributes':
                    if mode=='protected':new_attr^=0x40
                    else:old_attr^=0x40
                put('v2_segments',selector,index=seg*2);put('v2_segment_bases',old_base,4,seg*4);put('v2_segment_limits',old_limit,4,seg*4)
                put('v2_segment_access',old_access,1,seg);put('v2_segment_attributes',old_attr,1,seg)
                for n,v in(('v2_segment_frames',0x5000),('v2_segment_page_keys',0x20),('v2_segment_references',0x1234)):put(n,v,index=seg*2)
                seed=bytearray(12*32)
                for i in range(12):struct.pack_into('<H',seed,i*32,0x5000);struct.pack_into('<3H',seed,i*32+20,4096,4095,4095)
                u.mem_write(data+m['scalar_memos'],bytes(seed));u.mem_write(data+m['scalar_masks'],b'\xff'*24)
                if'scalar_saved_active'in m:u.mem_write(data+m['scalar_saved_active'],b'\1\0')
                want=bytearray(u.mem_read(data+m['arch'],142))
                if mode=='protected':
                    selector+=8 if kind=='selector'else 0
                    for n,v,width in(('v2_pm_selector',selector,2),('v2_pm_destination',seg*2,2),('v2_pm_new_base',new_base,4),('v2_pm_new_limit',new_limit,4),('v2_pm_new_access',new_access,1),('v2_pm_new_attributes',new_attr,1)):put(n,v,width)
                else:
                    selector+=1 if kind=='selector'else 0;new_base=selector*16
                    if mode=='real'and seg!=1:new_limit=old_limit;new_access=old_access;new_attr=old_attr
                    elif mode=='real':new_limit=65535;new_access=0x9b;new_attr=1
                for n,v,width,index in(('v2_segments',selector,2,seg*2),('v2_segment_bases',new_base,4,seg*4),('v2_segment_limits',new_limit,4,seg*4),('v2_segment_access',new_access,1,seg),('v2_segment_attributes',new_attr,1,seg)):expected_field(want,n,v,width,index)
                u.reg_write(UC_X86_REG_AX,selector);u.reg_write(UC_X86_REG_BX,seg*2)
                invoke(u,'v2_checked_protected_commit'if mode=='protected'else'v2_complex_publish_real_segment')
                same=(old_base,old_limit,old_access,old_attr)==(new_base,new_limit,new_access,new_attr)
                keep=not a.baseline and same and not(mode=='real'and seg==1)
                cache=bytearray(seed);mask=bytearray(b'\xff'*24)
                if not keep:
                    for bank in(seg*2,seg*2+1):cache[bank*32:bank*32+2]=bytes(2);cache[bank*32+20:bank*32+26]=bytes(6)
                    mask[seg*4:seg*4+4]=bytes(4)
                actual=bytes(u.mem_read(data+m['arch'],142));assert actual==want,(mode,seg,kind,'architectural publication')
                assert bytes(u.mem_read(data+m['scalar_memos'],len(seed)))==cache,(mode,seg,kind,'memo proof lifetime')
                assert bytes(u.mem_read(data+m['scalar_masks'],24))==mask,(mode,seg,kind,'recent bank lifetime')
                for n,v in(('v2_segment_frames',0x5000),('v2_segment_page_keys',0x20),('v2_segment_references',0x1234)):
                    assert get(n,index=seg*2)==(v if keep else 65535 if n=='v2_segment_page_keys'else 0),(mode,seg,kind,n)
                assert u.mem_read(data+m['pending'],1)==b'\1'and u.mem_read(data+m['isr'],1)==b'\1'
                assert u.mem_read(data+m['shadow'],1)==bytes((3 if seg==2 else 2,))
                assert get('v2_direct_safe_end')==(0 if seg==1 else 1234)
                rows.append(dict(mode=mode,segment=seg,kind=kind,PASS=True,retained_proof=keep))
    a.out.write_text(json.dumps(dict(complete=True,EXE_SHA256=hashlib.sha256(raw).hexdigest(),baseline=a.baseline,cases=rows,seconds=time.monotonic()-started,scope=__doc__),indent=2)+'\n')
    print('PASS',len(rows),'native publication ABI cases')


if __name__=='__main__':main()
