"""Literal checked-word reader ABI: exact bytes, boundary, native flags/RAM.

This calls the assembled native helper on already resident frames. It is not
a guest paging/provider or 86Box test. Guest integration remains the frozen
CPU matrix and cold DIR/EMM comparisons.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from cycles8088 import BlockCycle8088Profiler
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn.x86_const import *


def increment_flags(old,carry,original=0x647):
    result=(old+1)&65535
    return ((original&~0x8d5)|carry|((result==0)<<6)|(result&0x8000)>>8
            |((result&255).bit_count()%2==0)<<2|((old&15)==15)<<4
            |(old==0x7fff)<<11)


def main():
    p=argparse.ArgumentParser()
    for n in('exe','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();assert not a.out.exists()
    raw=a.exe.read_bytes();maps=a.exe.with_name('native.map');text=maps.read_text()
    sha=lambda x:hashlib.sha256(x).hexdigest()
    pins={str(a.exe):sha(raw),str(maps):sha(maps.read_bytes())}
    m=layout(raw[32:]);symbols=code_symbols(text,m)
    names={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',text,re.M)}
    base=0x10100;data=base+m['data_file_offset'];site=symbols['v2_pointer_word'];rows=[]
    first=bytes((i*37+11)&255 for i in range(4096))
    other=bytes((i*19+7)&255 for i in range(4096))
    for alias in(False,True):
        for offset in(0,1,14,15,126,127,254,255,2047,4093,4094,4095,4096):
            assert time.monotonic()-START<60
            u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,raw[32:])
            u.mem_write(data+m['bss_start'],bytes(m['stack_top']-m['bss_start']))
            second=0x4000 if alias else 0x4900
            u.mem_write(0x40000,first)
            if not alias:u.mem_write(0x49000,other)
            u.mem_write(data+names['v2_operand_last_frame'],second.to_bytes(2,'little'))
            for r,v in((UC_X86_REG_CS,(base>>4)+site['paragraph']),(UC_X86_REG_DS,data>>4),
                        (UC_X86_REG_SS,data>>4),(UC_X86_REG_SP,m['stack_top']-32),
                        (UC_X86_REG_ES,0x4000),(UC_X86_REG_SI,offset),(UC_X86_REG_AX,0xdead),
                        (UC_X86_REG_BX,0x1234),(UC_X86_REG_CX,0x2345),(UC_X86_REG_DX,0x3456),
                        (UC_X86_REG_BP,0x4567),(UC_X86_REG_DI,0x5678),(UC_X86_REG_EFLAGS,0x647)):
                u.reg_write(r,v)
            regs=(UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_BP,UC_X86_REG_DI,UC_X86_REG_DS,UC_X86_REG_SS,UC_X86_REG_SP)
            before_regs=[u.reg_read(r)for r in regs];before=bytes(u.mem_read(0,1048576));reads=[];stopped=[]
            prices=BlockCycle8088Profiler(u,raw[32:])
            def read(machine,access,at,size,value,unused):reads.extend(range(at,at+size))
            u.hook_add(UC_HOOK_MEM_READ,read,begin=0x40000,end=0x49fff)
            def stop(machine,at,size,unused):
                if machine.mem_read(at,1)==b'\xc3':stopped.append(at);machine.emu_stop()
            u.hook_add(UC_HOOK_CODE,stop,begin=base+site['PC'],end=base+symbols['v2_data_width']['PC']-1)
            u.emu_start(base+site['PC'],base+m['data_file_offset'],count=100)
            assert len(stopped)==1
            cost=prices.finish()
            addresses=[0x40000+i if i<4096 else second*16+i-4096 for i in(offset,offset+1)]
            assert reads==addresses,(alias,offset,reads,addresses)
            expected=int.from_bytes(bytes(before[i]for i in addresses),'little')
            end=offset+2 if offset<4095 else offset-4094
            carry=0 if offset==4095 else 1
            assert u.reg_read(UC_X86_REG_AX)==expected
            assert u.reg_read(UC_X86_REG_SI)==end
            assert u.reg_read(UC_X86_REG_ES)==(0x4000 if offset<4095 else second)
            assert u.reg_read(UC_X86_REG_EFLAGS)==increment_flags(end-1,carry)
            assert [u.reg_read(r)for r in regs]==before_regs
            # The VGA read guard saves FLAGS and AX below SP, even on RAM.
            sp=data+m['stack_top']-32
            saved_ax=0xdead if offset<4095 else 0xde00|(expected&255)
            if offset==4095:
                saved_flags=0x646  # XOR SI,SI
            else:
                # Last comparison before PUSHF, SI against 4095 or 4096.
                left,right=(offset,4095) if offset<4095 else (1,4096)
                diff=(left-right)&0xffff
                saved_flags=0x603 | ((diff&0x8000)>>8) | (int(left&15 < right&15)<<4)
                saved_flags|=int((diff&255).bit_count()%2==0)<<2
            stack=saved_ax.to_bytes(2,'little')+saved_flags.to_bytes(2,'little')
            assert bytes(u.mem_read(0,1048576))==before[:sp-4]+stack+before[sp:]
            rows.append(dict(alias=alias,offset=offset,PASS=True,clocks_min=cost['clocks_min'],clocks_max=cost['clocks_max']))
    assert all(sha(Path(k).read_bytes())==v for k,v in pins.items())
    a.out.write_text(json.dumps(dict(complete=True,cases=rows,pins=pins,source_bookends=True,seconds=time.monotonic()-START,scope=__doc__),indent=2)+'\n')
    print('PASS',len(rows),'word-reader byte order/register/native-FLAGS/fullRAM literals')


if __name__=='__main__':main()
