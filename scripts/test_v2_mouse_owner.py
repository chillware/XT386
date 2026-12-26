"""INT33 session ownership literals,not an installed driver/Windows proof.

Native driver state is opaque: save before reset/hide/register;disable the
callback and restore state before releasing its frame storage. Default backend
does nothing. The synthetic outer driver implements the documented15/16/17,
00/02/03/0B/14 APIs;it never implements a guest instruction or patches RAM.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re,struct
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INTR
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    blob=a.exe.read_bytes();m=layout(blob[32:]);text=a.map.read_text();code=code_symbols(text,m)
    sy={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    rows=[];r=dict(complete=False,cases=rows,scope=__doc__,EXE_SHA256=hashlib.sha256(blob).hexdigest(),bound_seconds=30)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    try:
        assert 'v2_mouse_host_begin'in code,'INT33 session ownership not implemented'
        for name,size,enabled,present,reset_ok,expected_error in (
            ('default-no-side-effects',5000,0,True,True,0),('no-driver',5000,1,False,True,0xfe0c),
            ('no-save-API',0,1,True,True,0xfe0c),('not-enough-frame-storage',65535,1,True,True,8),
            ('save-register-unregister-restore',5000,1,True,True,0),('reset-fails-restore-original',5000,1,True,False,0xfe0c)):
            assert time.monotonic()-START<30
            base=0x10100;data=base+m['data_file_offset'];sp=m['stack_top']-2
            u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
            # Direct calls skip the MZ entry that normally initializes this bridge.
            if 'v2_mouse_queue_reset_pointer' in sy:
                bridge=code['v2_mouse_queue_reset_far']
                u.mem_write(data+sy['v2_mouse_queue_reset_pointer'],
                            struct.pack('<HH',bridge['offset'],(base>>4)+bridge['paragraph']))
            if present:u.mem_write(0xcc,struct.pack('<HH',0x100,0xf000));u.mem_write(0xf0100,b'\x90\xcf')
            def put(n,v,w=1):u.mem_write(data+sy[n],int(v).to_bytes(w,'little'))
            def get(n,w=1):return int.from_bytes(u.mem_read(data+sy[n],w),'little')
            for n,v,w in (('v2_mouse_host_binding',enabled,1),('v2_uart_binding',2,1),('v2_frame_count',8,2),
                          ('v2_first_frame',0x5000,2),('v2_clock_pending',1,1),('v2_irq_inservice',0x12,1),
                          ('v2_pic_extra_irr',0x90,1),('v2_interrupt_shadow',1,1)):
                put(n,v,w)
            for reg,v in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,0x9000),(UC_X86_REG_SP,sp),(UC_X86_REG_BP,0xa55a)):
                u.reg_write(reg,v)
            trace=[];payload=bytes((i*11+7)&255 for i in range(size));registered=[False];restored=[False]
            def driver(machine,number,unused):
                assert number==0x33
                ax,bx,cx,dx,es=[machine.reg_read(k)for k in (UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_ES)]
                trace.append(ax)
                if ax==0x15:machine.reg_write(UC_X86_REG_BX,size)
                elif ax==0x16:
                    assert bx==size and dx==0 and es==0x5600
                    machine.mem_write(es*16,payload)
                elif ax==0:machine.reg_write(UC_X86_REG_AX,0xffff if reset_ok else 0);machine.reg_write(UC_X86_REG_BX,2)
                elif ax==2:pass
                elif ax==0xb:machine.reg_write(UC_X86_REG_CX,123);machine.reg_write(UC_X86_REG_DX,456)
                elif ax==3:machine.reg_write(UC_X86_REG_BX,3);machine.reg_write(UC_X86_REG_CX,320);machine.reg_write(UC_X86_REG_DX,100)
                elif ax==0x14:
                    if cx:
                        assert cx==0x1f and es==base>>4 and dx==code['v2_mouse_host_callback']['offset']
                        assert get('v2_mouse_host_active')==1;registered[0]=True
                    else:
                        assert dx==es==0 and get('v2_mouse_host_active')==0;registered[0]=False
                    machine.reg_write(UC_X86_REG_CX,0);machine.reg_write(UC_X86_REG_DX,0);machine.reg_write(UC_X86_REG_ES,0)
                elif ax==0x17:
                    assert not registered[0]and bx==size and dx==0 and es==0x5600 and bytes(machine.mem_read(es*16,size))==payload
                    restored[0]=True
                else:raise AssertionError(('Unexpected INT33 API',ax))
                # These native helpers explicitly restore their own DS after
                # outer calls;no reliance on a driver's private data segment.
                machine.reg_write(UC_X86_REG_DS,0x7000)
            u.hook_add(UC_HOOK_INTR,driver)
            def call(n):
                site=code[n];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph']);u.reg_write(UC_X86_REG_EFLAGS,0x202);done=[]
                before=bytes(u.mem_read(data+m['arch'],142));guest=bytes(u.mem_read(0,65536))
                def stop(machine,pc,length,unused):
                    assert m['stack_bottom']<=machine.reg_read(UC_X86_REG_SP)<=sp
                    if machine.reg_read(UC_X86_REG_SP)==sp and machine.mem_read(pc,1)[0]==0xc3:done.append(pc);machine.emu_stop()
                h=u.hook_add(UC_HOOK_CODE,stop)
                try:u.emu_start(base+site['PC'],data,count=20000,timeout=1000000)
                finally:u.hook_del(h)
                assert len(done)==1 and u.reg_read(UC_X86_REG_DS)==data>>4 and u.reg_read(UC_X86_REG_BP)==0xa55a
                assert bytes(u.mem_read(data+m['arch'],142))==before and bytes(u.mem_read(0,65536))==guest
                assert all(get(k)==v for k,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)))
                return u.reg_read(UC_X86_REG_AX),bool(u.reg_read(UC_X86_REG_EFLAGS)&1)
            value,failed=call('v2_mouse_host_begin')
            assert failed==bool(expected_error)and(not failed or value==expected_error),(name,value,failed)
            started=enabled and present and size==5000
            assert get('v2_frame_count',2)==(6 if started else 8)
            if started:
                assert get('v2_mouse_state_saved')==1 and get('v2_mouse_host_active')==int(reset_ok)
                if reset_ok:assert get('v2_mouse_host_buttons')==3 and get('v2_mouse_prev_x',2)==get('v2_mouse_prev_y',2)==0
            _,failed=call('v2_mouse_host_finish');assert not failed
            assert get('v2_mouse_state_saved')==get('v2_mouse_host_active')==0 and get('v2_mouse_state_segment',2)==0
            assert restored[0]==bool(started)and not registered[0]
            previous=trace.copy();call('v2_mouse_host_finish');assert trace==previous
            rows.append(dict(name=name,PASS=True,trace=trace,usable_frames=get('v2_frame_count',2)));save()
        r['complete']=True;print('PASS6 native mouse ownership/restore/failure literals',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
