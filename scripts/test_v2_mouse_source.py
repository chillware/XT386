"""Literal virtual Microsoft serial source,not physical mouse/Windows proof.

Power transition follows selected DTR+RTS/external-line profile. Sender frames
are1200baud/7N1,8949 selected PIT CLK per byte;the receiver is not bypassed.
The new virtual-mouse profile waits for an RBR read before the next frame.
--legacy-contiguous retains the former source oracle for pinned old builds.
Generic/loopback8250 overruns remain covered by unchanged UART controls.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re,struct
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INTR,UC_HOOK_INSN
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--legacy-contiguous',action='store_true')
    p.add_argument('--legacy-framing-stop', action='store_true',
                   help='Check the wrong-baud stop on an older executable')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    blob=a.exe.read_bytes();m=layout(blob[32:]);text=a.map.read_text();code=code_symbols(text,m)
    sy={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    pressure = 'v2_mouse_merges' if 'v2_mouse_merges' in sy else 'v2_mouse_overflow'
    rows=[];r=dict(complete=False,cases=rows,scope=__doc__,EXE_SHA256=hashlib.sha256(blob).hexdigest(),bound_seconds=30)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    try:
        assert 'v2_mouse_advance'in code,'Timed external mouse source not implemented'
        base=0x10100;data=base+m['data_file_offset'];sp=m['stack_top']-2
        def fixture():
            u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
            def put(n,v,w=1):u.mem_write(data+sy[n],int(v).to_bytes(w,'little'))
            def get(n,w=1):return int.from_bytes(u.mem_read(data+sy[n],w),'little')
            for reg,v in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,data>>4),(UC_X86_REG_SP,sp),(UC_X86_REG_BP,0xa55a)):
                u.reg_write(reg,v)
            for n,v,w in (('v2_uart_binding',2,1),('v2_uart_lcr',2,1),('v2_uart_divisor',96,2),('v2_uart_lsr',0x60,1),
                          ('v2_uart_rbr',0x55,1),('v2_uart_ier',5,1),('v2_uart_mcr',0xb,1),
                          ('v2_clock_pending',1,1),('v2_irq_inservice',0x12,1),('v2_pic_extra_irr',0x90,1),('v2_interrupt_shadow',1,1)):
                put(n,v,w)
            def clock(machine,number,unused):
                assert number==0x1a;machine.reg_write(UC_X86_REG_CX,0);machine.reg_write(UC_X86_REG_DX,0)
            def counter(machine,port,width,unused):assert(port,width)==(0x40,1);return 0
            def latch(machine,port,width,value,unused):assert(port,width,value)==(0x43,1,0)
            u.hook_add(UC_HOOK_INTR,clock);u.hook_add(UC_HOOK_INSN,counter,None,1,0,UC_X86_INS_IN);u.hook_add(UC_HOOK_INSN,latch,None,1,0,UC_X86_INS_OUT)
            def call(n,ax=0,dx=0,bx=0):
                assert time.monotonic()-START<30
                site=code[n];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph'])
                for reg,v in ((UC_X86_REG_AX,ax),(UC_X86_REG_DX,dx),(UC_X86_REG_BX,bx),(UC_X86_REG_EFLAGS,2)):u.reg_write(reg,v)
                before=bytes(u.mem_read(data+m['arch'],142));guest=bytes(u.mem_read(0,65536));done=[]
                def stop(machine,pc,size,unused):
                    assert m['stack_bottom']<=machine.reg_read(UC_X86_REG_SP)<=sp
                    if machine.reg_read(UC_X86_REG_SP)==sp and machine.mem_read(pc,1)[0]==0xc3:done.append(pc);machine.emu_stop()
                h=u.hook_add(UC_HOOK_CODE,stop)
                try:u.emu_start(base+site['PC'],data,count=20000,timeout=1000000)
                finally:u.hook_del(h)
                assert len(done)==1 and bytes(u.mem_read(data+m['arch'],142))==before and bytes(u.mem_read(0,65536))==guest
                assert all(get(k)==v for k,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)))
                assert u.reg_read(UC_X86_REG_BP)==0xa55a and u.reg_read(UC_X86_REG_DS)==data>>4 and u.reg_read(UC_X86_REG_SS)==data>>4
                return u.reg_read(UC_X86_REG_AX)&255,bool(u.reg_read(UC_X86_REG_EFLAGS)&1)
            call('v2_cold_link_init');call('v2_pit_reset');return put,get,call
        put,get,call=fixture();call('v2_mouse_modem_changed')
        assert get('v2_mouse_powered')==get('v2_mouse_rx_active')==1 and get('v2_mouse_rx_left',4)==8949 and get('v2_uart_lsr')==0x60
        call('v2_mouse_advance',8948);assert get('v2_mouse_rx_left',4)==1 and get('v2_uart_rbr')==0x55
        call('v2_mouse_advance',1);assert get('v2_uart_rbr')==0x4d and get('v2_uart_lsr')==0x61 and get('v2_mouse_rx_active')==0
        answer=call('v2_uart_in',0x3f8)
        r['last_ID_read']=dict(answer=answer,LSR=get('v2_uart_lsr'),stop=get('v2_stop',2),PIT_mode=get('v2_pit_mode'),PIT_active=get('v2_pit_active'))
        save();assert answer==(0x4d,False)and get('v2_uart_lsr')==0x60,r['last_ID_read']
        rows.append(dict(name='power-ID-only-after-complete-frame',PASS=True));save()
        call('v2_mouse_enqueue',1,0xffff,1);call('v2_mouse_advance');packet=[]
        for value in (0x6c,1,0x3f):
            call('v2_mouse_advance',8949);assert get('v2_uart_rbr')==value and get('v2_uart_lsr')==0x61
            packet.append(call('v2_uart_in',0x3f8)[0])
        assert packet==[0x6c,1,0x3f]and get('v2_mouse_rx_active')==0 and get('v2_mouse_last_buttons')==1
        rows.append(dict(name='packet-through-UART-receiver',PASS=True,packet=packet));save()
        put,get,call=fixture();put('v2_mouse_powered',1);call('v2_mouse_enqueue',1,0xffff,1);call('v2_mouse_advance')
        call('v2_mouse_advance',3*8949)
        if a.legacy_contiguous:
            assert get('v2_uart_rbr')==0x3f and get('v2_uart_lsr')==0x63 and get('v2_uart_iir')==6 and get('v2_mouse_rx_active')==0
        else:
            assert get('v2_uart_rbr')==0x6c and get('v2_uart_lsr')==0x61 and get('v2_uart_iir')==4 and get('v2_mouse_rx_active')==0
        rows.append(dict(name='missed-service-legacy-overrun'if a.legacy_contiguous else'missed-service-mouse-holds-unread-header',PASS=True));save()
        put,get,call=fixture();call('v2_mouse_modem_changed');call('v2_mouse_advance',3000);put('v2_uart_lsr',0x61);put('v2_uart_mcr',0)
        call('v2_mouse_modem_changed');assert get('v2_mouse_powered')==get('v2_mouse_rx_active')==0 and get('v2_uart_rbr')==0x55 and get('v2_uart_lsr')==0x61
        rows.append(dict(name='power-off-does-not-ack-UART-or-PIC',PASS=True));save()
        put,get,call=fixture();put('v2_uart_divisor',12,2);call('v2_mouse_modem_changed');_,failed=call('v2_mouse_advance',8949)
        if a.legacy_framing_stop:
            assert failed and get('v2_stop',2)==2 and get('v2_mouse_reason',2)==1 and get('v2_uart_rbr')==0x55 and get('v2_uart_lsr')==0x60
            rows.append(dict(name='wrong-baud-explicit-not-fake-ID',PASS=True))
        else:
            assert not failed and not get('v2_stop', 2) and not get('v2_mouse_reason', 2)
            assert get('v2_uart_rbr') == 0x4d and get('v2_uart_lsr') == 0x69
            assert get('v2_uart_iir') == 6 and not get('v2_mouse_rx_active')
            rows.append(dict(name='wrong-baud-line-status-interrupt', PASS=True))
        save()
        if pressure == 'v2_mouse_merges':
            put,get,call=fixture()
            put('v2_mouse_powered',1)
            put(pressure, 1)
            _,failed=call('v2_mouse_advance')
            assert not failed and not get('v2_stop',2) and not get('v2_mouse_reason',2)
            assert get('v2_uart_lsr')==0x60
            rows.append(dict(name='merge-count-never-stops-source',PASS=True))
            r['complete']=True
        else:
            put,get,call=fixture();put('v2_mouse_powered',1);put(pressure,1);_,failed=call('v2_mouse_advance')
            assert failed and get('v2_stop',2)==4 and get('v2_mouse_reason',2)==2 and get('v2_uart_lsr')==0x60
            rows.append(dict(name='source-overflow-stop-not-IRQ-clear',PASS=True));r['complete']=True
        print('PASS6 timed serial source/data/overrun/power/fault literals',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
