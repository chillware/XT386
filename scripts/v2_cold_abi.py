"""Read-only native near/far bridge ABI checks on the actual v2 MZ.

Check compiled relocation and exact registers/FLAGS/SS:SP across RETF. Guest
semantics still require independent literal CPU/fullRAM and cold comparisons.
"""
import re,struct
from collections import Counter
from common import ROOT
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn.x86_const import *


class ColdLinkABI:
    def __init__(self,exe,map_text,sample_all_stack=False):
        self.m=layout(exe[32:]);self.code=code_symbols(map_text,self.m)
        assert 'cold_file_offset'in self.m
        self.data=0x10100+self.m['data_file_offset'];self.data_segment=self.data>>4
        self.sample_all_stack=sample_all_stack;self.low_SP=self.m['stack_top']
        self.fields=(UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_SI,UC_X86_REG_DI,UC_X86_REG_BP,UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS,UC_X86_REG_EFLAGS)
        self.far_returns={};self.stub_returns={};self.pointers=[];self.pending={};self.counts=Counter();self.carry=Counter();self.initialized=False
        source=(ROOT/'src/v2/cold_links.inc').read_text()
        virtual={row[-1]:int(row[1],16)for line in map_text.splitlines()if len(row:=line.split())==3 and re.fullmatch('[0-9A-Fa-f]+',row[1])}
        self.near_tables={}
        for table,prefix,section in(('v2_checked_shift_table','v2_checked_','.cold'),('v2_shift_table','v2_complex_','.text')):
            assert table in virtual,'Each code segment needs its own near shift vector'
            targets=[prefix+'shift_'+n if n else None for n in('rol','ror','rcl','rcr','shl','shr',None,'sar')]
            expected=[]
            for name in targets:
                if name is None:expected.append(0);continue
                assert self.code[name]['section']==section
                expected.append(self.code[name]['offset'])
            actual=struct.unpack_from('<8H',exe,32+self.m['data_file_offset']+virtual[table])
            assert list(actual)==expected,'Near shift vector must address its actual code segment'
            self.near_tables[table]=dict(section=section,entries=8,offsets_equal=True)
        for direction,stub_section,target_section in(('IN','.text','.cold'),('OUT','.cold','.text')):
            block=source.split('%macro V2_COLD_'+direction+'_LIST 0',1)[1].split('%endmacro',1)[0]
            for target,stub in re.findall(r'V2_CS_LINK (\S+),(\S+)',block):
                a,b,c=self.code[stub],self.code[stub+'_far'],self.code[target]
                assert a['section']==stub_section and b['section']==c['section']==target_section
                # Two hot paths inline the hit and call across segments on a miss.
                if target in ('v2_checked_pm_memory_rights','v2_checked_translate_linear'):
                    a=self.code[stub+'.checked']
                    assert a['section']==stub_section
                    if target=='v2_checked_translate_linear':
                        # Restore BX from DI and DI from ES before the call.
                        assert exe[32+a['PC']:36+a['PC']]==bytes.fromhex('89fb8cc7')
                        a=dict(a,PC=a['PC']+4,offset=a['offset']+4)
                pointer=virtual[stub+'_ptr'];self.pointers.append((pointer,b['offset'],0x1010+b['paragraph']))
                assert exe[32+a['PC']:32+a['PC']+5]==b'\xff\x1e'+struct.pack('<H',pointer)+b'\xc3'
                raw=exe[32+b['PC']:32+b['PC']+4];assert raw[0]==0xe8 and raw[3]==0xcb
                assert(b['offset']+3+struct.unpack('<h',raw[1:3])[0])&65535==c['offset']
                assert struct.unpack_from('<HH',exe,32+self.m['data_file_offset']+pointer)==(b['offset'],0)
                retPC=a['PC']+4;farPC=b['PC']+3
                info=dict(name=target,return_PC=retPC,return_IP=a['offset']+4,return_CS=0x1010+a['paragraph'])
                self.far_returns[farPC]=info;self.stub_returns[retPC]=info

    def observe(self,u,pc,size,m):
        if not self.sample_all_stack and pc not in self.far_returns and pc not in self.stub_returns:return
        sp=u.reg_read(UC_X86_REG_SP);ss=u.reg_read(UC_X86_REG_SS)
        if self.sample_all_stack and ss==self.data_segment:
            assert self.m['stack_bottom']<=sp<=self.m['stack_top'],'Native stack escaped2048byte interval'
            self.low_SP=min(self.low_SP,sp)
        if not self.initialized and(pc in self.far_returns or pc in self.stub_returns):
            for at,off,seg in self.pointers:assert struct.unpack('<HH',bytes(u.mem_read(self.data+at,4)))==(off,seg)
            self.initialized=True
        if pc in self.far_returns:
            info=self.far_returns[pc];assert ss==self.data_segment
            assert self.m['stack_bottom']<=sp and sp+4<=self.m['stack_top']
            assert struct.unpack('<HH',bytes(u.mem_read(ss*16+sp,4)))==(info['return_IP'],info['return_CS'])
            key=(ss,sp+4,info['return_PC']);assert key not in self.pending
            self.pending[key]=tuple(u.reg_read(r)for r in self.fields)
        elif pc in self.stub_returns:
            key=(ss,sp,pc);assert key in self.pending,'No matching actual RETF frame'
            before=self.pending.pop(key);after=tuple(u.reg_read(r)for r in self.fields)
            assert after==before,'RETF linkage changed native registers/FLAGS'
            info=self.stub_returns[pc];self.counts[info['name']]+=1;self.carry[after[-1]&1]+=1

    def report(self):
        assert self.initialized and self.counts and not self.pending
        return dict(compiled_links=len(self.pointers),near_tables=self.near_tables,actual_returns=sum(self.counts.values()),targets=dict(self.counts),CF_values=dict(self.carry),all_return_registers_FLAGS_SS_SP_equal=True,
                    observed_native_stack_bytes=self.m['stack_top']-self.low_SP if self.sample_all_stack else None,
                    qualification='Actual callee-finished RETF through its calling stub;complete native GPR/segment/FLAGS preservation and exact far return words. Stack watermark only when all-instruction sampling enabled. Not guest state injection or universal path coverage.')
