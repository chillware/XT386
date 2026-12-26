"""Literal Microsoft two-button serial packets;no host mouse/Windows proof.

Microchip AN519 DS00519C Table1 describes the three7-bit byte format and
signed X/right,Y/down fields. This is packet arithmetic,not the supplied
MouseSystems8N2 program or a claim of original Microsoft electrical timing.
Check actual8086 helper execution,unconsumed motion and independent state.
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
    for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    blob=a.exe.read_bytes();m=layout(blob[32:]);text=a.map.read_text();code=code_symbols(text,m)
    symbols={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    rows=[];r=dict(complete=False,cases=rows,scope=__doc__,EXE_SHA256=hashlib.sha256(blob).hexdigest(),bound_seconds=30)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    try:
        assert 'v2_mouse_encode_packet'in code,'Mouse packet codec not implemented'
        base=0x10100;data=base+m['data_file_offset'];sp=m['stack_top']-2
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
        def put(n,v,w=2):u.mem_write(data+symbols[n],int(v&((1<<(w*8))-1)).to_bytes(w,'little'))
        def get(n,w=2):return int.from_bytes(u.mem_read(data+symbols[n],w),'little')
        fixtures=[(0,0,0,'400000',0,0),(1,1,1,'600101',0,0),(-1,-1,2,'5f3f3f',0,0),
                  (127,-128,3,'793f00',0,0),(-128,127,0,'46003f',0,0),
                  (-129,128,0,'46003f',-1,1),(32767,32767,3,'753f3f',32640,32640),
                  (-32768,-32768,3,'7a0000',-32640,-32640)]
        for buttons in range(4):
            for x in range(-128,128):
                y=127-x if x>=0 else -129-x
                packet=bytes([0x40|((buttons&1)<<5)|((buttons&2)<<3)|((y&0xc0)>>4)|((x&0xc0)>>6),x&63,y&63])
                fixtures.append((x,y,buttons,packet.hex(),0,0))
        for x,y,buttons,packet,rx,ry in fixtures:
            assert time.monotonic()-START<30
            for reg,v in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,0x900),
                          (UC_X86_REG_BP,0xa55a),(UC_X86_REG_SP,sp),(UC_X86_REG_SI,0x1234),
                          (UC_X86_REG_DI,0xabcd),(UC_X86_REG_DX,0x5678),(UC_X86_REG_EFLAGS,0x8d7)):
                u.reg_write(reg,v)
            put('v2_mouse_dx',x);put('v2_mouse_dy',y);put('v2_mouse_buttons',buttons,1)
            for n,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)):put(n,v,1)
            before=bytes(u.mem_read(data+m['arch'],142));guest=bytes(u.mem_read(0,65536));done=[]
            site=code['v2_mouse_encode_packet'];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph'])
            def stop(machine,pc,size,unused):
                assert m['stack_bottom']<=machine.reg_read(UC_X86_REG_SP)<=sp
                if machine.reg_read(UC_X86_REG_SP)==sp and machine.mem_read(pc,1)[0]==0xc3:
                    done.append(pc);machine.emu_stop()
            hook=u.hook_add(UC_HOOK_CODE,stop,begin=base,end=data-1)
            try:u.emu_start(base+site['PC'],data,count=1000,timeout=1000000)
            finally:u.hook_del(hook)
            actual=bytes(u.mem_read(data+symbols['v2_mouse_packet'],3)).hex()
            row=dict(x=x,y=y,buttons=buttons,expected=packet,actual=actual,PASS=False);rows.append(row)
            assert len(done)==1 and actual==packet and get('v2_mouse_dx')==(rx&65535)and get('v2_mouse_dy')==(ry&65535),row
            assert bytes(u.mem_read(data+m['arch'],142))==before and bytes(u.mem_read(0,65536))==guest
            assert all(get(n,1)==v for n,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)))
            assert all(u.reg_read(reg)==v for reg,v in ((UC_X86_REG_BP,0xa55a),(UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,0x900),(UC_X86_REG_SP,sp),(UC_X86_REG_SI,0x1234),(UC_X86_REG_DI,0xabcd),(UC_X86_REG_DX,0x5678)))
            row['PASS']=True
        r['complete']=True;print('PASS',len(rows),'literal serial mouse packets/residual motion/state ABI',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
