"""Literal native INT33 callback ABI;not an installed/physical mouse proof.

FDOS/mouse ctmouse.asm blob309ff6d044b144aebdb27738c9660688f045ce07,
lines934..965 and264/2709..2722: SI/DI are accumulated mickeys since access.
Check full native FAR return,foreign DS/ES/SS,FLAGS and ordered button transitions.
No OS input route,guest CPU state or guest memory is injected.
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
    p.add_argument('--single-pending', action='store_true')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    blob=a.exe.read_bytes();m=layout(blob[32:]);text=a.map.read_text();code=code_symbols(text,m)
    sy={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    pressure = 'v2_mouse_merges' if 'v2_mouse_merges' in sy else 'v2_mouse_overflow'
    rows=[];r=dict(complete=False,cases=rows,scope=__doc__,EXE_SHA256=hashlib.sha256(blob).hexdigest(),bound_seconds=30)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    try:
        assert 'v2_mouse_host_callback'in code,'INT33 callback not implemented'
        base=0x10100;data=base+m['data_file_offset'];u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
        def put(n,v,w=1):u.mem_write(data+sy[n],int(v&((1<<(8*w))-1)).to_bytes(w,'little'))
        def get(n,w=1):return int.from_bytes(u.mem_read(data+sy[n],w),'little')
        def call(x,y,buttons):
            assert time.monotonic()-START<30
            registers=((UC_X86_REG_AX,0x1f),(UC_X86_REG_BX,buttons),(UC_X86_REG_CX,0x1357),(UC_X86_REG_DX,0x2468),
                       (UC_X86_REG_SI,x&65535),(UC_X86_REG_DI,y&65535),(UC_X86_REG_BP,0xa55a),
                       (UC_X86_REG_DS,0x7000),(UC_X86_REG_ES,0x9000),(UC_X86_REG_SS,0xf000),(UC_X86_REG_EFLAGS,0xad7))
            for reg,v in registers:u.reg_write(reg,v)
            u.reg_write(UC_X86_REG_SP,0x6ffc);u.mem_write(0xf6ffc,struct.pack('<HH',0x80,base>>4))
            before=bytes(u.mem_read(data+m['arch'],142));guest=bytes(u.mem_read(0,65536));done=[]
            site=code['v2_mouse_host_callback'];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph'])
            def stop(machine,pc,size,unused):
                if pc==base+0x80:done.append(pc);machine.emu_stop()
            def no_interrupt(machine,number,unused):raise AssertionError(('No DOS/BIOS calls permitted inside mouse callback',number))
            hooks=[u.hook_add(UC_HOOK_CODE,stop),u.hook_add(UC_HOOK_INTR,no_interrupt)]
            try:u.emu_start(base+site['PC'],0x100000,count=5000,timeout=1000000)
            finally:
                for h in hooks:u.hook_del(h)
            assert len(done)==1 and u.reg_read(UC_X86_REG_SP)==0x7000
            assert all(u.reg_read(reg)==v for reg,v in registers)
            assert bytes(u.mem_read(data+m['arch'],142))==before and bytes(u.mem_read(0,65536))==guest
            assert all(get(n)==v for n,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)))
        def reset(active,prevx=0):
            for n,v,w in (('v2_mouse_host_active',active,1),('v2_mouse_prev_x',prevx,2),('v2_mouse_prev_y',0,2),
                          ('v2_mouse_host_buttons',0,1),('v2_mouse_head',0,1),('v2_mouse_tail',0,1),(pressure,0,1),
                          ('v2_work_pending',0,1),('v2_serial_due',0,1),('v2_direct_safe_end',0x1234,2),('v2_clock_pending',1,1),
                          ('v2_irq_inservice',0x12,1),('v2_pic_extra_irr',0x90,1),('v2_interrupt_shadow',1,1)):
                put(n,v,w)
        def records():
            if pressure == 'v2_mouse_merges':
                return [list(struct.unpack('<bbB', bytes(u.mem_read(data+sy['v2_mouse_queue']+i*4, 3))))
                        for i in range(get('v2_mouse_tail'))]
            return [list(struct.unpack('<hhB',bytes(u.mem_read(data+sy['v2_mouse_queue']+i*8,5))))for i in range(get('v2_mouse_tail'))]
        reset(1)
        for x,y,b in ((1,2,0),(3,4,1),(4,5,1),(5,6,1)):call(x,y,b)
        assert records()==([[5,6,1]] if a.single_pending else [[1,2,0], [2,2,1], [2,2,1]]) and get('v2_work_pending')==1 and get('v2_direct_safe_end',2)==0,records()
        rows.append(dict(name='cumulative-motion-and-buttons-full-FAR-ABI',PASS=True));save()
        reset(1,32767);call(-32768,0,0);call(-32767,0,0);assert records()==[[2,0,0]],records()
        rows.append(dict(name='counter-wrap-is-relative-motion',PASS=True));save()
        reset(1);call(0,0,1);call(0,0,0);assert records()==([[0,0,0]] if a.single_pending else [[0,0,1], [0,0,0]]),records()
        rows.append(dict(name='press-release-without-motion',PASS=True));save()
        reset(1);put('v2_mouse_host_buttons',1);call(0,0,0)
        assert records()==[[0,0,0]] and get('v2_mouse_host_buttons')==0
        assert get('v2_serial_due')==get('v2_work_pending')==1 and get('v2_direct_safe_end',2)==0
        rows.append(dict(name='release-only-callback-arms-guest-time-service',PASS=True));save()
        reset(0);call(256,-256,3);assert get('v2_mouse_tail')==0 and get('v2_mouse_prev_x',2)==get('v2_mouse_prev_y',2)==0 and get('v2_work_pending')==0 and get('v2_direct_safe_end',2)==0x1234
        rows.append(dict(name='inactive-handler-has-no-effect',PASS=True));r['complete']=True
        print('PASS5 native mouse callback full-register/FLAGS/FAR-return/pending-packet literals',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
