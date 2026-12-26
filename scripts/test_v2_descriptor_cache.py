"""Literal descriptor-proof ABI and expiry controls;not a guest/native pass.

Seeded inputs model one already validated,byte-checked resident descriptor.
The independent cold GDT mutation/CPU/RAM programs prove guest integration.
"""
import argparse,hashlib,json,re,struct,time
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in('exe','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--decode-only',action='store_true',help='Independent internal decode ABI:it must not publish a descriptor-read/privilege proof')
    p.add_argument('--shared-data-keys',action=argparse.BooleanOptionalAction,default=True,help='Validation proofs share DS/ES/FS/GS keys only;CS/SS and all other proof fields remain distinct')
    a=p.parse_args();assert not a.out.exists();started=time.monotonic()
    raw=a.exe.read_bytes();m=layout(raw[32:]);text=a.exe.with_name('native.map').read_text();symbols=code_symbols(text,m)
    names={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',text,re.M)}
    base=0x10100;data=base+m['data_file_offset'];rows=[]
    def fresh(pg,cpl):
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,raw[32:])
        u.mem_write(data+m['bss_start'],bytes(m['stack_top']-m['bss_start']))
        for r in(UC_X86_REG_DS,UC_X86_REG_SS):u.reg_write(r,data>>4)
        u.reg_write(UC_X86_REG_SP,m['stack_top']-32);u.reg_write(UC_X86_REG_BP,0xabcd);u.reg_write(UC_X86_REG_ES,0x2345);u.reg_write(UC_X86_REG_EFLAGS,0x447)
        def put(n,value,width=2,offset=0):u.mem_write(data+names[n]+offset,value.to_bytes(width,'little'))
        def get(n,width=2,offset=0):return int.from_bytes(u.mem_read(data+names[n]+offset,width),'little')
        def call(n):
            site=symbols[n];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph']);sp=u.reg_read(UC_X86_REG_SP);ended=[]
            def stop(machine,at,size,unused):
                if machine.mem_read(at,1)==b'\xc3'and machine.reg_read(UC_X86_REG_SP)==sp:ended.append(at);machine.emu_stop()
            h=u.hook_add(UC_HOOK_CODE,stop,begin=base,end=base+m['data_file_offset']-1)
            try:u.emu_start(base+site['PC'],base+m['data_file_offset'],count=100000)
            finally:u.hook_del(h)
            assert len(ended)==1,n
            return bool(u.reg_read(UC_X86_REG_EFLAGS)&1)
        call('v2_cold_link_init');put('v2_cr0',0x80000011 if pg else 0x11,4);put('v2_cpl',cpl,1)
        put('v2_first_frame',0x4000);put('v2_frame_count',64);put('v2_eflags',2,4)
        put('v2_clock_pending',1,1);put('v2_irq_inservice',1,1);put('v2_interrupt_shadow',1,1)
        linear=0x80003fc0 if pg else 0x31fc0;selector=0x10|cpl;page=0x31;frame=0x4400;entry=names['v2_descriptor_memos']+8*64
        put('v2_pm_descriptor_address',linear,4);put('v2_pm_selector',selector);put('v2_pm_destination',6)
        put('v2_physical_frames',frame,2,page*2);put('v2_frame_descriptors',1,1,4)
        slot=((linear>>12)&2047)*2;put('v2_tlb_tags',linear>>16,2,slot);put('v2_tlb_page_rights',0x4000|page,2,slot)
        cell=bytearray(64);struct.pack_into('<I4HB',cell,0,linear,frame,page,selector,0 if a.shared_data_keys else 6,cpl)
        struct.pack_into('<II',cell,16,0x12345000,0xffff);cell[24:26]=bytes((0x93|(cpl<<5),1))
        descriptor=bytes.fromhex('ffff005034')+bytes((0x93|(cpl<<5),))+bytes.fromhex('0012');cell[26:34]=descriptor;struct.pack_into('<H',cell,34,names['v2_frame_reference']+4)
        u.mem_write(frame*16+(linear&4095),descriptor)
        struct.pack_into('<H',cell,14,1<<8)
        u.mem_write(data+entry,bytes(cell));put('v2_descriptor_live',1<<8)
        return u,put,get,call,entry,slot,descriptor
    if a.decode_only:
        u,put,get,call,entry,slot,descriptor=fresh(False,0)
        put('v2_descriptor_live',0);put('v2_descriptor_memos',0,2,entry-names['v2_descriptor_memos']+4)
        put('v2_operand_first',0x31fc0,4);put('v2_operand_first_frame',0x4400)
        u.mem_write(data+names['v2_pm_descriptor'],descriptor)
        call('v2_checked_protected_validate_entry.decode')
        record=dict(complete=False,EXE=hashlib.sha256(raw).hexdigest(),scope='Native decode-only ABI,not guest validation or CPU execution;last operand latches must not authorize a descriptor cache entry',actual_mask=get('v2_descriptor_live'))
        a.out.write_text(json.dumps(record,indent=2)+'\n')
        assert record['actual_mask']==0,'Pure decoding published an unchecked descriptor proof'
        record['complete']=True;a.out.write_text(json.dumps(record,indent=2)+'\n');print('PASS decode-only ABI publishes no validation proof');return
    conditions=('hit','unrelated-byte-write','modified-descriptor','inactive-mask','address-low','address-high','selector','destination','destination-code','data-ES','data-FS','data-GS','odd-destination','large-destination','CPL','return-kind','not-resident','reused-frame','not-watched','provider','TLB-invalid','TLB-tag','TLB-page')
    for pg in(False,True):
        for cpl in(0,3):
            for condition in conditions:
                if not pg and condition.startswith('TLB-'):continue
                u,put,get,call,entry,slot,descriptor=fresh(pg,cpl)
                if condition=='modified-descriptor':u.mem_write(0x44000+0xfc5,b'\0')
                elif condition=='unrelated-byte-write':u.mem_write(0x44000+0xfd0,b'\xa5')
                elif condition=='inactive-mask':put('v2_descriptor_live',0)
                elif condition=='address-low':put('v2_pm_descriptor_address',get('v2_pm_descriptor_address',4)^8,4)
                elif condition=='address-high':put('v2_pm_descriptor_address',get('v2_pm_descriptor_address',4)^0x10000,4)
                elif condition=='selector':put('v2_pm_selector',0x20|cpl)
                elif condition=='destination':put('v2_pm_destination',4)
                elif condition=='destination-code':put('v2_pm_destination',2)
                elif condition in('data-ES','data-FS','data-GS'):put('v2_pm_destination',{'data-ES':0,'data-FS':8,'data-GS':10}[condition])
                elif condition=='odd-destination':put('v2_pm_destination',7)
                elif condition=='large-destination':put('v2_pm_destination',0xfffe)
                elif condition=='CPL':put('v2_cpl',3-cpl,1)
                elif condition=='return-kind':put('v2_pm_outer_return',1,1)
                elif condition=='not-resident':put('v2_physical_frames',0,2,0x31*2)
                elif condition=='reused-frame':put('v2_physical_frames',0x4500,2,0x31*2)
                elif condition=='not-watched':put('v2_frame_descriptors',0,1,4)
                elif condition=='provider':put('v2_provider_active',1,1)
                elif condition=='TLB-invalid':put('v2_tlb_page_rights',0,2,slot)
                elif condition=='TLB-tag':put('v2_tlb_tags',0,2,slot)
                elif condition=='TLB-page':put('v2_tlb_page_rights',0x4032,2,slot)
                arch=bytes(u.mem_read(data+m['arch'],142));proof=bytes(u.mem_read(data+entry,64))
                published=bytes(u.mem_read(data+names['v2_pm_descriptor'],18));miss=call('v2_descriptor_lookup')
                hit=condition in('hit','unrelated-byte-write')or(a.shared_data_keys and condition.startswith('data-'))
                assert miss==(not hit),(pg,cpl,condition)
                assert bytes(u.mem_read(data+m['arch'],142))==arch and bytes(u.mem_read(data+entry,64))==proof
                if miss:assert bytes(u.mem_read(data+names['v2_pm_descriptor'],18))==published
                else:
                    assert bytes(u.mem_read(data+names['v2_pm_descriptor'],8))==descriptor
                    assert get('v2_pm_new_base',4)==0x12345000 and get('v2_pm_new_limit',4)==0xffff
                    assert get('v2_pm_new_access',1)==(0x93|(cpl<<5))and get('v2_pm_new_attributes',1)==1
                    assert get('v2_frame_reference',1,4)==3
                assert u.reg_read(UC_X86_REG_BP)==0xabcd and u.reg_read(UC_X86_REG_ES)==0x2345
                assert get('v2_clock_pending',1)==get('v2_irq_inservice',1)==get('v2_interrupt_shadow',1)==1
                rows.append(dict(PG=pg,CPL=cpl,condition=condition,PASS=True))
    for routine in('v2_descriptor_forget_page','v2_descriptor_clear','v2_tlb_flush'):
        u,put,get,call,entry,slot,descriptor=fresh(True,3);u.reg_write(UC_X86_REG_BX,0x31)
        call(routine)
        assert get('v2_descriptor_live')==0
        if routine!='v2_tlb_flush':assert get('v2_descriptor_memos',2,entry-names['v2_descriptor_memos']+4)==0
        assert call('v2_descriptor_lookup'),'A stale record must be unusable after every expiry path'
        assert get('v2_clock_pending',1)==get('v2_irq_inservice',1)==get('v2_interrupt_shadow',1)==1
        if routine=='v2_descriptor_forget_page':assert get('v2_frame_descriptors',1,4)==0
        rows.append(dict(invalidation=routine,PASS=True))
    a.out.write_text(json.dumps(dict(complete=True,EXE=hashlib.sha256(raw).hexdigest(),shared_data_keys=a.shared_data_keys,cases=rows,seconds=time.monotonic()-started,qualification=__doc__),indent=2)+'\n')
    print('PASS',len(rows),'literal descriptor-proof hit/closed-miss/expiry questions')


if __name__=='__main__':main()
