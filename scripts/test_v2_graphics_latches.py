"""Literal native VGA read-latch observation,not a graphics-menu PASS.

The menu cannot recreate unreadable VGA latches from current pixels after a
guest write. Capture all four at the actual read,without changing its result,
controller registers, pixels, native registers or FLAGS.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from v2_vga_ports_fixture import VgaPorts
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INSN
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    blob=a.exe.read_bytes();m=layout(blob[32:]);text=a.map.read_text();code=code_symbols(text,m)
    sy={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    rows=[];r=dict(complete=False,scope=__doc__,EXE_SHA256=hashlib.sha256(blob).hexdigest(),cases=rows,bound_seconds=30)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    try:
        assert 'v2_graphics_note_read'in code,'Graphics latch observer missing'
        for name,frame,offset,count,readmode,chain in (
            ('one-byte',0xa000,0x123,1,0,False),('last-byte-word',0xa100,0xffe,2,0,False),
            ('last-byte-dword',0xaff0,0xfc,4,8,False),('ordinary-RAM-no-effect',0x4000,0x123,4,0,False),
            ('text-aperture-no-effect',0xb800,0,2,0,False),('chained-mode-explicit-unavailable',0xa000,0,1,0,True)):
            assert time.monotonic()-START<30
            base=0x10100;data=base+m['data_file_offset'];u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
            card=VgaPorts(planar=True);card.seq[4]=0x0e if chain else 6;card.seq[2]=15;card.gc[5]=readmode;card.gc[6]=5;card.gc[4]=2
            card.seq_index=3;card.gc_index=7;card._text_live=False
            card.vram[:]=bytes((i*17+(i>>3))&255 for i in range(262144));card.latch[:]=b'\x12\x34\x56\x78'
            card.install(u,m,data)
            u.hook_add(UC_HOOK_INSN,lambda machine,port,size,unused:card.read(port,size),None,1,0,UC_X86_INS_IN)
            def output(machine,port,size,value,unused):
                for i in range(size):card.write(port+i,1,(value>>(8*i))&255)
            u.hook_add(UC_HOOK_INSN,output,None,1,0,UC_X86_INS_OUT)
            u.mem_write(data+sy['v2_vga_graphics'],b'\x01');u.mem_write(data+sy['v2_graphics_latches_valid'],b'\x01')
            regs=((UC_X86_REG_AX,0xa55a),(UC_X86_REG_BX,0x1234),(UC_X86_REG_CX,count),(UC_X86_REG_DX,0x2468),
                  (UC_X86_REG_SI,offset),(UC_X86_REG_DI,0x5678),(UC_X86_REG_BP,0x5aa5),
                  (UC_X86_REG_DS,data>>4),(UC_X86_REG_ES,frame),(UC_X86_REG_SS,data>>4),(UC_X86_REG_EFLAGS,0xad7))
            for reg,v in regs:u.reg_write(reg,v)
            sp=m['stack_top']-4;u.reg_write(UC_X86_REG_SP,sp);u.mem_write(data+sp,b'\x80\x00\x10\x10')
            site=code['v2_graphics_note_read'];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph']);done=[]
            pixels=bytes(card.vram);controller=(card.seq[:],card.gc[:],card.seq_index,card.gc_index)
            def stop(machine,pc,length,unused):
                if pc==0x10180:done.append(pc);machine.emu_stop()
            u.hook_add(UC_HOOK_CODE,stop,begin=0x10180,end=0x10180)
            u.emu_start(base+site['PC'],0xfffff,count=5000,timeout=1000000)
            assert done and u.reg_read(UC_X86_REG_SP)==sp+4 and all(u.reg_read(reg)==v for reg,v in regs)
            assert bytes(card.vram)==pixels and controller==(card.seq,card.gc,card.seq_index,card.gc_index)
            captured=bytes(u.mem_read(data+sy['v2_graphics_latches'],4));valid=u.mem_read(data+sy['v2_graphics_latches_valid'],1)[0]
            if frame in(0x4000,0xb800):
                assert card.planar_reads==0 and bytes(card.latch)==b'\x12\x34\x56\x78'
                assert valid==int(frame==0x4000)  # B800 has no admitted planar-latch proof
            elif chain:assert valid==0 and card.planar_reads==0 and bytes(card.latch)==b'\x12\x34\x56\x78'
            else:
                at=(frame-0xa000)*16+offset+count-1
                assert valid==1 and captured==pixels[at*4:at*4+4] and bytes(card.latch)==captured
            rows.append(dict(name=name,PASS=True,reads=card.planar_reads,valid=valid,captured=captured.hex()));save()
        r['complete']=True;print('PASS6 native VGA latch/ABI/pixel/controller literals',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
