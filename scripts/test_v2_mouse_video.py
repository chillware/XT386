"""Literal outer mouse/video ownership transaction and ROM-map selection.

No ROM/TSR address is guessed. A simulated documented disable/enable unmasks
an original vector and restores the hook;only checksum-validated adapterROM
can be mapped. Full guest architecture/IRQ/shadow and other RAM stay exact.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,re,struct
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INTR
from unicorn.x86_const import *

def main():
 p=argparse.ArgumentParser()
 for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();assert not a.out.exists();a.out.mkdir()
 raw=a.exe.read_bytes();m=layout(raw[32:]);text=a.map.read_text();code=code_symbols(text,m)
 sy={q[2]:int(q[1],16)for l in text.splitlines()if len(q:=l.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
 rows=[];r=dict(complete=False,scope=__doc__,EXE_SHA256=hashlib.sha256(raw).hexdigest(),cases=rows,bound_seconds=60)
 def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
 try:
  assert 'v2_mouse_video_acquire'in code,'Missing checked mouse/video transaction'
  for name in ('no-ROM','direct-ROM','hooked-ROM','bad-disable','bad-enable','enable-recovery','changed-hook','changed-owner','underlying-RAM','corrupt-ROM','outside-ROM','hook-changed-later','owner-changed-later','inactive-owner'):
   assert time.monotonic()-START<60
   base=0x10100;data=base+m['data_file_offset'];sp=m['stack_top']-2
   u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,raw[32:])
   def put(n,v,w=1):u.mem_write(data+sy[n],int(v).to_bytes(w,'little'))
   def get(n,w=1):return int.from_bytes(u.mem_read(data+sy[n],w),'little')
   vector=lambda off:struct.unpack('<HH',bytes(u.mem_read(off,4)))
   hook=(0x222,0x9000);owner=(0x100,0x9100);under=(0x80,0xc000)
   if name=='underlying-RAM':under=(0x333,0x8000)
   if name=='outside-ROM':under=(0x1800,0xc000)
   rom=bytearray(4096);rom[:3]=b'\x55\xaa\x08';rom[-1]=(-sum(rom))&255
   if name=='corrupt-ROM':rom[-1]^=1
   if name!='no-ROM':u.mem_write(0xc0000,bytes(rom))
   u.mem_write(0x40,struct.pack('<HH',*(under if name=='direct-ROM'else hook)));u.mem_write(0xcc,struct.pack('<HH',*owner))
   for n,v,w in [('v2_mouse_host_binding',1,1),('v2_mouse_state_saved',1,1),('v2_clock_pending',1,1),('v2_irq_inservice',0x12,1),('v2_pic_extra_irr',0x90,1),('v2_interrupt_shadow',1,1)]:put(n,v,w)
   for reg,v in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_SP,sp),(UC_X86_REG_BP,0xa55a)):u.reg_write(reg,v)
   calls=[];enables=[0]
   def api(machine,n,unused):
    assert n==0x33;ax=machine.reg_read(UC_X86_REG_AX);calls.append(ax)
    if ax==0x1f:
     if name=='bad-disable':machine.reg_write(UC_X86_REG_AX,0xffff)
     else:machine.mem_write(0x40,struct.pack('<HH',*under))
    elif ax==0x20:
     enables[0]+=1
     if name=='bad-enable'or name=='enable-recovery'and enables[0]==1:machine.reg_write(UC_X86_REG_AX,0xffff)
     else:
      machine.mem_write(0x40,struct.pack('<HH',*((0x444,0x9000)if name=='changed-hook'else hook)))
      if name=='changed-owner':machine.mem_write(0xcc,struct.pack('<HH',0x500,0x9100))
    else:raise AssertionError(('unexpected API',ax))
    machine.reg_write(UC_X86_REG_DS,0x7000)
   u.hook_add(UC_HOOK_INTR,api)
   arch=bytes(u.mem_read(data+m['arch'],142));before=bytes(u.mem_read(0,65536))
   def call(n):
    site=code[n];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph']);u.reg_write(UC_X86_REG_EFLAGS,0x202);done=[]
    def stop(machine,pc,size,unused):
     assert m['stack_bottom']<=machine.reg_read(UC_X86_REG_SP)<=sp
     if machine.reg_read(UC_X86_REG_SP)==sp and machine.mem_read(pc,1)[0]==0xc3:done.append(pc);machine.emu_stop()
    h=u.hook_add(UC_HOOK_CODE,stop)
    try:u.emu_start(base+site['PC'],data,count=100000,timeout=1000000)
    finally:u.hook_del(h)
    assert len(done)==1 and u.reg_read(UC_X86_REG_BP)==0xa55a and u.reg_read(UC_X86_REG_DS)==u.reg_read(UC_X86_REG_SS)==data>>4
    assert bytes(u.mem_read(data+m['arch'],142))==arch
    assert all(get(k)==v for k,v in [('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)])
    return u.reg_read(UC_X86_REG_AX),bool(u.reg_read(UC_X86_REG_EFLAGS)&1)
   call('v2_cold_link_init')
   value,failed=call('v2_mouse_video_acquire')
   expected_fail=name in ('bad-disable','bad-enable','enable-recovery','changed-hook','underlying-RAM')
   assert failed==expected_fail and(not failed or value==0xfe0f),(name,value,failed)
   assert calls==([]if name in('no-ROM','direct-ROM')else[0x1f]if name=='bad-disable'else[0x1f,0x20]),(name,calls)
   if name in('bad-enable','enable-recovery'):
    assert get('v2_mouse_video_disabled')==1
    _,bad=call('v2_mouse_video_release');assert bad==(name=='bad-enable')
    assert get('v2_mouse_video_disabled')==int(bad)
   if not expected_fail:
    put('v2_mouse_host_active',0 if name=='inactive-owner'else 1)
    if name=='hook-changed-later':u.mem_write(0x40,struct.pack('<HH',0x555,0x9000))
    if name=='owner-changed-later':u.mem_write(0xcc,struct.pack('<HH',0x555,0x9100))
    call('v2_vga_map_rom')
    good=name in('direct-ROM','hooked-ROM')
    assert get('v2_vga_rom_end',2)==(4096 if good else 0),(name,get('v2_vga_rom_end',2))
    if good:
     assert get('v2_vga_bios_vector',4)==0xc0000080
     for i in range(2048):assert int.from_bytes(u.mem_read(data+sy['v2_physical_frames']+2*i,2),'little')==(0xc000 if i==0xc0 else 0)
     if name=='hooked-ROM':
      calls_before=calls.copy();call('v2_memory_discard')
      assert calls==calls_before and get('v2_mouse_video_valid')==get('v2_mouse_host_active')==1
      assert get('v2_vga_rom_end',2)==4096 and get('v2_vga_bios_vector',4)==0xc0000080
      for i in range(2048):
       want=i*256 if 0xa0<=i<0xc0 or i==0xc0 else 0
       assert int.from_bytes(u.mem_read(data+sy['v2_physical_frames']+2*i,2),'little')==want
   after=bytearray(u.mem_read(0,65536));expected=bytearray(before)
   for at in(0x40,0xcc):expected[at:at+4]=after[at:at+4]
   assert after==expected,'Unexpected outer memory change'
   rows.append(dict(name=name,PASS=True,calls=calls));save()
  r['complete']=True;print('PASS',len(rows),'mouse-hook/ROM-validation/ownership/failure literals',flush=True)
 except BaseException as e:r['error']=repr(e);raise
 finally:r['seconds']=time.monotonic()-START;save()
if __name__=='__main__':main()
