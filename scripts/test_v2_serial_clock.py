"""Literal cold serial service deadlines;not a hardware timing benchmark.

Active serial frames need sub-frame service while the timer retains its own
256-retirement sampling and IRQ pacing. Budget uses the existing boundary
countdown,never a per-instruction clock read or a dropped pending tick.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re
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
    sy={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    pressure = 'v2_mouse_merges' if 'v2_mouse_merges' in sy else 'v2_mouse_overflow'
    rows=[];r=dict(complete=False,cases=rows,scope=__doc__,EXE_SHA256=hashlib.sha256(blob).hexdigest(),bound_seconds=30)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    try:
        assert 'v2_serial_sampled'in code,'Serial boundary scheduler not implemented'
        base=0x10100;data=base+m['data_file_offset'];sp=m['stack_top']-2
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
        def put(n,v,w=1):u.mem_write(data+sy[n],int(v).to_bytes(w,'little'))
        def get(n,w=1):return int.from_bytes(u.mem_read(data+sy[n],w),'little')
        for reg,v in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,data>>4),(UC_X86_REG_SP,sp),(UC_X86_REG_BP,0xa55a)):
            u.reg_write(reg,v)
        for n,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)):put(n,v)
        def call(n):
            assert time.monotonic()-START<30
            site=code[n];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph']);u.reg_write(UC_X86_REG_EFLAGS,0x202);done=[]
            before=bytes(u.mem_read(data+m['arch'],142));guest=bytes(u.mem_read(0,65536))
            shadow=get('v2_interrupt_shadow')
            def stop(machine,pc,size,unused):
                assert m['stack_bottom']<=machine.reg_read(UC_X86_REG_SP)<=sp
                if machine.reg_read(UC_X86_REG_SP)==sp and machine.mem_read(pc,1)[0]==0xc3:done.append(pc);machine.emu_stop()
            h=u.hook_add(UC_HOOK_CODE,stop)
            try:u.emu_start(base+site['PC'],data,count=20000,timeout=1000000)
            finally:u.hook_del(h)
            assert len(done)==1 and bytes(u.mem_read(data+m['arch'],142))==before and bytes(u.mem_read(0,65536))==guest
            assert all(get(k)==v for k,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',shadow)))
            assert u.reg_read(UC_X86_REG_BP)==0xa55a and u.reg_read(UC_X86_REG_DS)==data>>4 and u.reg_read(UC_X86_REG_SS)==data>>4
        call('v2_cold_link_init')
        for name,tx,rx,power,tail,overflow,active,due,left in (
            ('inactive',0,0,0,0,0,0,0,0),('TX',1,0,0,0,0,1,0,4),
            ('RX',0,1,1,0,0,1,0,4),('queued-host-input',0,0,1,1,0,0,1,0),
            (('past-merge-idle',0,0,1,0,1,0,0,0) if pressure == 'v2_mouse_merges'
             else ('source-overflow-needs-service',0,0,1,0,1,0,1,0)),('off-queue-not-powered',0,0,0,1,0,0,0,0)):
            for n,v in (('v2_uart_tx_active',tx),('v2_mouse_rx_active',rx),('v2_mouse_powered',power),
                        ('v2_mouse_head',0),('v2_mouse_tail',tail),(pressure,overflow),('v2_serial_due',1)):
                put(n,v)
            call('v2_serial_sampled')
            assert get('v2_serial_active')==active and get('v2_serial_due')==due and get('v2_serial_countdown',2)==left,name
            rows.append(dict(name=name,PASS=True));save()
        put('v2_mouse_rx_active',0);put('v2_mouse_powered',0);put('v2_mouse_tail',0);put(pressure,0)
        put('v2_serial_active',1);put('v2_serial_due',0);put('v2_serial_countdown',4,2)
        put('v2_clock_countdown',256,2);put('v2_clock_pace',10,2);put('v2_clock_accounted',100,2);put('v2_retired',101,4);put('v2_work_pending',0)
        call('v2_clock_account');assert get('v2_clock_countdown',2)==255 and get('v2_clock_pace',2)==9 and get('v2_serial_countdown',2)==3 and get('v2_sample_countdown')==3
        rows.append(dict(name='serial-deadline-shares-existing-budget',PASS=True));save()
        put('v2_retired',104,4);call('v2_clock_account')
        assert get('v2_clock_countdown',2)==252 and get('v2_clock_pace',2)==6 and get('v2_serial_countdown',2)==0 and get('v2_serial_due')==get('v2_work_pending')==1
        rows.append(dict(name='due-serial-does-not-reset-timer-or-pace',PASS=True));save()
        put('v2_serial_active',0);put('v2_clock_countdown',256,2);put('v2_clock_pace',10,2);put('v2_clock_accounted',104,2);put('v2_retired',105,4)
        call('v2_clock_account');assert get('v2_clock_countdown',2)==255 and get('v2_clock_pace',2)==9 and get('v2_sample_countdown')==9
        rows.append(dict(name='inactive-source-keeps-original-budget',PASS=True));save()
        put('v2_clock_countdown',173,2);put('v2_clock_pace',29,2);put('v2_sample_countdown',0)
        call('v2_serial_poll')
        assert get('v2_sample_countdown')==29 and get('v2_clock_countdown',2)==173 and get('v2_clock_pace',2)==29
        rows.append(dict(name='main-serial-poll-cold-schedule-FAR-ABI',PASS=True));save()
        # A due powered mouse must stay on the checked path after post-retirement
        # classification, even in an otherwise quiescent IF=0 context.
        put('v2_interrupt_shadow',0)
        put('v2_clock_countdown',252,2)
        put('v2_serial_countdown',0,2)
        put('v2_serial_due',1)
        put('v2_sample_countdown',0)
        for helper in ('v2_recheck_work','v2_checked_recheck_work'):
            for powered in (1,0):
                put('v2_mouse_powered',powered)
                put('v2_work_pending',1)
                call(helper)
                row=dict(name=helper+'-due-serial',powered=powered,PASS=False,
                         pending=get('v2_work_pending'),timer=get('v2_clock_countdown',2),
                         pacing=get('v2_clock_pace',2),serial_due=get('v2_serial_due'))
                rows.append(row);save()
                assert row['pending']==powered and row['serial_due']==1 and row['timer']==252 and row['pacing']==29,row
                row['PASS']=True;save()
        # A transmit deadline uses zero for "due" even without mouse power.
        for helper in ('v2_recheck_work', 'v2_checked_recheck_work'):
            put('v2_uart_tx_active',1)
            put('v2_serial_active',1)
            put('v2_serial_due',0)
            put('v2_serial_countdown',4,2)
            put('v2_clock_countdown',256,2)
            put('v2_clock_pace',0,2)
            put('v2_clock_accounted',100,2)
            put('v2_retired',104,4)
            call('v2_clock_account')
            call(helper)
            assert get('v2_sample_countdown') == 0 and get('v2_clock_countdown',2) == 252
            assert get('v2_serial_due') == get('v2_work_pending') == 1, helper
            rows.append(dict(name=helper+'-unpowered-TX',PASS=True))
        r['complete']=True
        print(f'PASS {len(rows)} serial boundary/timer/pending-state/FAR-link literals',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
