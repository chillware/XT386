"""Literal native-helper ABI oracles for page-proof selection/invalidation.

Registers are intentional helper inputs,not injected guest state. This does
not claim DOS/Windows execution or replace the cold CPU/full-RAM matrix.
"""
import argparse,hashlib,json,re,struct,time
from pathlib import Path
from common import ROOT
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE
from unicorn.x86_const import *


def check(exe_path,expected_pages,expect_reuse=False):
    exe=exe_path.read_bytes();body=exe[32:];m=layout(body);maps=exe_path.with_name('native.map').read_text()
    symbols=code_symbols(maps,m)
    names={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',maps,re.M)}
    pages=m.get('scalar_pages',1);assert pages==expected_pages
    width=m.get('scalar_entry_bytes',26);masked=width==32;split='scalar_saved_memos'in m
    base=0x10100;data=base+m['data_file_offset'];records=12*pages+(12 if split else 0);size=records*width;at=data+names['v2_scalar_memos']
    regs=(UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_SI,UC_X86_REG_DI,UC_X86_REG_BP)
    def fresh():
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,body)
        u.mem_write(data+m['bss_start'],bytes(m['stack_top']-m['bss_start']))
        for r in(UC_X86_REG_DS,UC_X86_REG_SS):u.reg_write(r,data>>4)
        u.reg_write(UC_X86_REG_CS,base>>4);u.reg_write(UC_X86_REG_SP,m['stack_top']-32)
        for r,v in zip(regs,(0x1234,0x2345,0x3456,0x4567,0x5678,0x6789,0x789a)):u.reg_write(r,v)
        u.reg_write(UC_X86_REG_EFLAGS,0x447)
        return u
    seed=bytearray((i*37+11)&255 for i in range(size))
    for i in range(records):
        struct.pack_into('<H',seed,i*width,0x4400 if i%3==0 else 0x3300)
        struct.pack_into('<3H',seed,i*width+20,4096,4095,4095)
        if masked:
            bank=i if split and i<12 else((i-12)//16 if split else i//16)
            struct.pack_into('<3H',seed,i*width+26,names['v2_scalar_banks']+bank*64,1<<(i%16),names['v2_scalar_current']+(bank^1)*2)
    def seed_machine(u):
        u.mem_write(at,bytes(seed))
        if masked:
            u.mem_write(data+m['scalar_masks'],b'\xff'*24)
            if'scalar_saved_active'in m:u.mem_write(data+m['scalar_saved_active'],b'\1\0')
            u.mem_write(data+m['scalar_current'],struct.pack('<12H',*(names['v2_scalar_memos']+(i if split else i*16+15)*width for i in range(12))))
    def invoke(u,name):
        site=symbols[name];assert site['section']=='.text'
        ended=[];entry_sp=u.reg_read(UC_X86_REG_SP)
        def stop(machine,address,length,unused):
            if machine.mem_read(address,1)[0]==0xc3 and machine.reg_read(UC_X86_REG_SP)==entry_sp:ended.append(address);machine.emu_stop()
        hook=u.hook_add(UC_HOOK_CODE,stop,begin=base,end=base+m['code_end']-1)
        try:u.emu_start(base+site['PC'],base+m['code_end'],count=100000)
        finally:u.hook_del(hook)
        assert len(ended)==1,'Helper did not reach its own near RET'
    def expired(want,indices):
        for i in indices:want[i*width:i*width+2]=bytes(2);want[i*width+20:i*width+26]=bytes(6)
    def current_reset(want,banks):
        expired(want,[bank if split else bank*16+15 for bank in banks])
    u=fresh();seed_machine(u);saved=[u.reg_read(r)for r in regs]
    invoke(u,'v2_scalar_clear');want=bytearray(seed)
    if masked:
        current_reset(want,range(12));assert bytes(u.mem_read(data+m['scalar_masks'],24))==bytes(24)
        if'scalar_saved_active'in m:assert u.mem_read(data+m['scalar_saved_active'],2)==bytes(2)
        assert list(struct.unpack('<12H',u.mem_read(data+m['scalar_current'],24)))==[names['v2_scalar_memos']+(i if split else i*16+15)*width for i in range(12)]
    else:expired(want,range(records))
    assert bytes(u.mem_read(at,size))==want
    assert [u.reg_read(r)for r in regs]==saved and u.reg_read(UC_X86_REG_EFLAGS)&0xffff==0x447
    u=fresh();seed_machine(u);u.reg_write(UC_X86_REG_AX,0x4400)
    invoke(u,'v2_scalar_forget_frame');want=bytearray(seed);expired(want,range(0,records,3))
    assert bytes(u.mem_read(at,size))==want and u.reg_read(UC_X86_REG_AX)==0x4400
    for segment in range(6):
        u=fresh();seed_machine(u);u.reg_write(UC_X86_REG_BX,segment*2);saved=[u.reg_read(r)for r in regs]
        invoke(u,'v2_scalar_forget_segment');want=bytearray(seed)
        if masked:
            current_reset(want,range(segment*2,segment*2+2));mask=bytearray(b'\xff'*24);mask[segment*4:segment*4+4]=bytes(4)
            assert bytes(u.mem_read(data+m['scalar_masks'],24))==mask
        else:expired(want,range(segment*2*pages,(segment+1)*2*pages))
        assert bytes(u.mem_read(at,size))==want,(segment,'unrelated proof changed or stale proof survived')
        assert [u.reg_read(r)for r in regs]==saved and u.reg_read(UC_X86_REG_EFLAGS)&0xffff==0x447
    selected=0;displacements=0;reused=0
    if pages>1:
        begin=symbols['v2_tight_memory_preflight.select']['PC'];end=symbols['v2_tight_memory_preflight.memo']['PC']
        for bank in range(12):
            for segment_base in(0,1,0x7f0,0xf80,0xfffff001,0x80003001):
                for offset in(0,1,0xfff,0x1000,0x1fff,0x8000,0xfffe):
                    u=fresh()
                    if masked:
                        seed_machine(u);invoke(u,'v2_scalar_clear')
                    u.mem_write(data+names['v2_segment_bases']+(bank//2)*4,struct.pack('<I',segment_base))
                    u.reg_write(UC_X86_REG_BP,names['v2_scalar_banks']+bank*(64 if masked else 34));u.reg_write(UC_X86_REG_DI,offset)
                    saved={r:u.reg_read(r)for r in(UC_X86_REG_AX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_SI,UC_X86_REG_DI,UC_X86_REG_ES)}
                    if masked:invoke(u,'v2_scalar_bank_select')
                    else:u.emu_start(base+begin,base+end,count=100)
                    linear=(segment_base+offset)&0xffffffff;slot=linear>>12&15
                    if m.get('scalar_hash_fold'):
                        for shift in(16,20,24,28):slot^=linear>>shift&15
                    assert u.reg_read(UC_X86_REG_BP)==names['v2_scalar_memos']+((12 if split else 0)+bank*16+slot)*width
                    if masked:
                        cell=bytes(u.mem_read(data+u.reg_read(UC_X86_REG_BP),width));assert cell[:2]==bytes(2)and cell[20:26]==bytes(6)
                        assert int.from_bytes(u.mem_read(data+m['scalar_current']+bank*2,2),'little')==(names['v2_scalar_memos']+bank*width if split else u.reg_read(UC_X86_REG_BP))
                        assert u.mem_read(data+m['scalar_masks'],24)==bytes(24),'A selection must not publish validity before the checked walk'
                    assert all(u.reg_read(r)==v for r,v in saved.items())
                    selected+=1
        if m.get('scalar_hash_fold'):
            # Independent literal full32-address hash vectors. In particular,
            # 64KiB-strided pages no longer all collide in the same slot.
            vectors=((0,0x1000,1),(0,0x11000,0),(0,0x21000,3),(0,0x31000,2),
                     (0,0x81000,9),(0,0x100000,1),(0,0x80001000,9),
                     (0xfffff001,0x2000,1),(0x80003001,0xdfff,8),
                     (0,0x12345000,1),(0,0xffffffff,15),(0xfff,0xfffff001,0))
            for bank in range(12):
                for segment_base,offset,want_slot in vectors:
                    u=fresh();seed_machine(u);invoke(u,'v2_scalar_clear')
                    u.mem_write(data+names['v2_segment_bases']+(bank//2)*4,struct.pack('<I',segment_base))
                    u.reg_write(UC_X86_REG_BP,names['v2_scalar_banks']+bank*64)
                    u.reg_write(UC_X86_REG_DI,offset&65535);u.reg_write(UC_X86_REG_AX,offset>>16)
                    saved={r:u.reg_read(r)for r in(UC_X86_REG_AX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_SI,UC_X86_REG_DI,UC_X86_REG_ES)}
                    invoke(u,'v2_scalar_bank_select32')
                    cell=names['v2_scalar_saved_memos']+(bank*16+want_slot)*32
                    assert u.reg_read(UC_X86_REG_BP)==cell,(bank,hex(segment_base),hex(offset),want_slot)
                    assert int.from_bytes(u.mem_read(data+cell+28,2),'little')==1<<want_slot
                    assert all(u.reg_read(r)==v for r,v in saved.items())
                    selected+=1
        if masked:
            for bank in range(12):
                u=fresh();seed_machine(u);slot=7;cell=names['v2_scalar_memos']+((12 if split else 0)+bank*16+slot)*width
                u.reg_write(UC_X86_REG_BP,names['v2_scalar_banks']+bank*64);u.reg_write(UC_X86_REG_DI,slot*4096)
                invoke(u,'v2_scalar_bank_select')
                assert u.reg_read(UC_X86_REG_BP)==cell
                index=(12 if split else 0)+bank*16+slot
                assert bytes(u.mem_read(data+cell,26))==seed[index*width:index*width+26]
                assert u.mem_read(data+m['scalar_masks'],24)==b'\xff'*24
    if m.get('scalar_recent_on_miss'):
        # Independent native ABI exercise: poison operand scratch so saving
        # cannot accidentally hash the new EA or the last checked segment.
        # No guest execution/descriptor admission is claimed by these inputs.
        for bank in range(12):
            u=fresh();cell=names['v2_scalar_memos']+bank*32;owner=names['v2_scalar_banks']+bank*64
            if m.get('scalar_hash_fold'):u.reg_write(UC_X86_REG_AX,0) # Defined address16 high half.
            u.mem_write(data+names['v2_data_segment'],b'\x05')
            u.mem_write(data+names['v2_operand_write'],b'\x01')
            u.mem_write(data+names['v2_immediate'],struct.pack('<I',0xb123))
            def proof(first,frame):
                return struct.pack('<HIHHI6H3H',frame,first,4095,0,first,0x2210,0,first>>11,4096,4095,4095,owner,0,names['v2_scalar_current']+(bank^1)*2)
            first=proof(0x1000,0x3300);second=proof(0x3000,0x4400)
            u.mem_write(data+cell,first);u.reg_write(UC_X86_REG_BP,cell);u.reg_write(UC_X86_REG_DI,0x3456)
            saved={r:u.reg_read(r)for r in(regs[0],regs[2],regs[3],regs[4],regs[5],regs[6],UC_X86_REG_ES)}
            invoke(u,'v2_scalar_recent')
            assert u.reg_read(UC_X86_REG_EFLAGS)&1,'First displacement cannot hit a previously empty bank'
            assert bytes(u.mem_read(data+cell,26))==first[:26]
            table=names['v2_scalar_saved_memos']+bank*16*32
            assert bytes(u.mem_read(data+table+32,26))==first[:26]
            assert int.from_bytes(u.mem_read(data+m['scalar_masks']+bank*2,2),'little')==2
            assert all(u.reg_read(r)==v for r,v in saved.items())
            # Actual replacement with page3,then a request for the saved page1.
            u.mem_write(data+cell,second);u.reg_write(UC_X86_REG_DI,0x1456)
            saved[UC_X86_REG_DI]=0x1456
            invoke(u,'v2_scalar_recent')
            assert not u.reg_read(UC_X86_REG_EFLAGS)&1
            assert bytes(u.mem_read(data+cell,26))==first[:26]
            assert bytes(u.mem_read(data+table+3*32,26))==second[:26]
            assert int.from_bytes(u.mem_read(data+m['scalar_masks']+bank*2,2),'little')==10
            assert all(u.reg_read(r)==v for r,v in saved.items())
            displacements+=2
            if expect_reuse:
                # Both pages already have live proofs. Switching again must
                # leave the saved bank intact and avoid copying page 1 back.
                before=bytes(u.mem_read(data+table,16*32))
                u.reg_write(UC_X86_REG_DI,0x3456)
                saved[UC_X86_REG_DI]=0x3456
                saves=[]
                site=base+symbols['v2_scalar_save']['PC']
                hook=u.hook_add(UC_HOOK_CODE,lambda *_:saves.append(True),begin=site,end=site)
                try:invoke(u,'v2_scalar_recent')
                finally:u.hook_del(hook)
                assert not saves and not u.reg_read(UC_X86_REG_EFLAGS)&1
                assert bytes(u.mem_read(data+cell,26))==second[:26]
                assert bytes(u.mem_read(data+table,16*32))==before
                assert all(u.reg_read(r)==v for r,v in saved.items())
                reused+=1
    assert not expect_reuse or reused==12
    return dict(PASS=True,pages_per_bank=pages,proof_records=records,lookup_vectors=selected,invalidation_questions=8,displacement_questions=displacements,reused_proof_questions=reused,EXE_SHA256=hashlib.sha256(exe).hexdigest(),scope=__doc__)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--expect-pages',type=int,required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--expect-reuse',action='store_true',help='Check repeated switches between already saved page proofs')
    a=p.parse_args();assert not a.out.exists();started=time.monotonic();r=check(a.exe,a.expect_pages,a.expect_reuse);r['seconds']=time.monotonic()-started
    a.out.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r))
