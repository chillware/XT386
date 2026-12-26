"""Focused native selection/read/EOI ABI checks, NOT guest IRQ-frame proof.

Stops before IRQ entry or retirement. Cold full guest IRQ09/frame/EOI/IRET
is separately exercised by test_v2_keyboard_events.py. No silicon claim.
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
    p.add_argument('--portb-clear',action='store_true',help='Include sourced XT PB7 clear/pending independence controls')
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    blob=a.exe.read_bytes();m=layout(blob[32:]);symbols={};text=a.map.read_text()
    code=code_symbols(text,m)
    for line in text.splitlines():
        q=line.split()
        if len(q)==3 and re.fullmatch('[0-9A-Fa-f]+',q[1]):symbols[q[2]]=int(q[1],16)
    # name,ISR,timerIRR,keyphase,shadow,IF,port,expectedISR,vector,AL
    cases=[('timer-over-keyboard',0,1,1,0,1,0,0,32,None),
           ('timer-preempts-keyboard',2,1,2,0,1,0,2,32,None),
           ('keyboard-alone',0,0,1,0,1,0,0,36,None),
           ('timer-inservice-blocks',1,1,1,0,1,0,1,None,None),
           ('same-keyboard-blocks',2,0,1,0,1,0,2,None,None),
           ('shadow-blocks',0,0,1,1,1,0,0,None,None),
           ('IF0-blocks',0,0,1,0,0,0,0,None,None),
           ('EOI-both',3,1,3,0,1,0x20,2,None,None),
           ('EOI-keyboard',2,1,3,0,1,0x20,0,None,None),
           ('IRR-no-ack',2,1,3,0,1,0x20,2,None,3),
           ('data60-no-ack',2,1,2,0,1,0x60,2,None,0x1e),
           ('status64-no-ack',2,1,2,0,1,0x64,2,None,0x15),
           ('response-before-key',2,1,2,0,1,0x60,2,None,0x55)]
    if a.portb_clear:
        assert 'v2_keyboard_output_full'in symbols,'PB7 controls require the explicit output-buffer ABI'
        cases += [('PB7-clear-inservice',2,1,2,0,1,0x61,2,None,None),
                  ('PB7-clear-pending',0,1,1,0,1,0x61,0,None,None)]
    # Older ABI has no keyboard OBF. Its original eleven expectations remain;
    # these new controller/frontend distinctions apply to the repaired ABI.
    if 'v2_keyboard_output_full'not in symbols:cases=cases[:11]
    rows=[]
    for name,isr,pending,phase,shadow,enabled,port,want_isr,vector,al in cases:
        assert time.monotonic()-START<25
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);base=0x10100;data=base+m['data_file_offset']
        u.mem_write(base,blob[32:]);sp=m['stack_top']-2
        for reg,value in ((UC_X86_REG_CS,base>>4),(UC_X86_REG_DS,data>>4),
                          (UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,data>>4),
                          (UC_X86_REG_SP,sp),(UC_X86_REG_EFLAGS,2)):
            u.reg_write(reg,value)
        # The checked decoder moved to .cold. Initialize its actual far
        # links and use file-relative PCs/CS-relative offsets separately.
        for initializer in ('v2_cold_link_init','v2_pic_reset'):
            init=code[initializer];done=[]
            u.reg_write(UC_X86_REG_CS,(base>>4)+init['paragraph'])
            def init_stop(machine,address,size,unused):
                if machine.reg_read(UC_X86_REG_SP)==sp and machine.mem_read(address,1)[0]==0xc3:
                    done.append(address);machine.emu_stop()
            hook=u.hook_add(UC_HOOK_CODE,init_stop,begin=base,end=data-1)
            try:u.emu_start(base+init['PC'],data,count=50000)
            finally:u.hook_del(hook)
            assert len(done)==1,(initializer,'Actual initializer did not return')
        def put(label,value,width=1):u.mem_write(data+symbols[label],int(value).to_bytes(width,'little'))
        def get(label,width=1):return int.from_bytes(u.mem_read(data+symbols[label],width),'little')
        regs=[0xdead5520,0x11223344,0x55660000+port,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
        clear=name.startswith('PB7-')
        if clear:regs[0]=0xdead55c0
        u.mem_write(data+symbols['v2_regs'],struct.pack('<8I',*regs))
        put('v2_cr0',0x10,4);put('v2_eflags',0x247 if enabled else 0x47,4)
        put('v2_work_pending',1);put('v2_clock_countdown',256,2)
        put('v2_irq_inservice',isr);put('v2_clock_pending',pending)
        put('v2_keyboard_phase',phase);put('v2_keyboard_data',0x1e)
        put('v2_keyboard_word',0x1e61,2);put('v2_interrupt_shadow',shadow)
        put('v2_kbc_command',4) ; put('v2_kbc_last',0)
        put('v2_portB',0x40)
        if 'v2_keyboard_output_full'in symbols:put('v2_keyboard_output_full',1)
        if name=='response-before-key':put('v2_kbc_full',1);put('v2_kbc_response',0x55)
        put('v2_opcode',0xee if name.startswith('EOI')or clear else 0xec)
        selection=[];reached=[]
        stop_names=('v2_checked_irq_selected','v2_checked_step.start','v2_checked_retire')
        stops={code[n]['PC']:n for n in stop_names}
        def observe(machine,address,size,unused):
            pc=address-base
            if pc in stops:
                reached.append(stops[pc])
                if pc==code['v2_checked_irq_selected']['PC']:selection.append(get('v2_event_vector_index',2))
                machine.emu_stop()
        u.hook_add(UC_HOOK_CODE,observe,begin=base,end=data-1)
        entry='v2_checked_port_eoi'if name.startswith('EOI')or clear else'v2_checked_port_in'if al is not None else'v2_checked_step'
        site=code[entry];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph'])
        u.emu_start(base+site['PC'],0xfffff,count=2000,timeout=1000000)
        actual=list(struct.unpack('<8I',bytes(u.mem_read(data+symbols['v2_regs'],32))))
        want=regs.copy()
        if al is not None:want[0]=(want[0]&~255)|al
        row=dict(name=name,PASS=False,reached=reached,selection=selection,
                 ISR=get('v2_irq_inservice'),pending=get('v2_clock_pending'),phase=get('v2_keyboard_phase'),registers=actual)
        rows.append(row);(a.out/'result.json').write_text(json.dumps(dict(complete=False,cases=rows,scope=__doc__),indent=2)+'\n')
        assert reached and selection==([]if vector is None else[vector]),row
        assert actual==want and row['ISR']==want_isr and row['pending']==pending and row['phase']==phase,row
        assert get('v2_eflags',4)==(0x247 if enabled else 0x47)
        assert get('v2_keyboard_word',2)==0x1e61 and get('v2_keyboard_irqs',4)==0
        if 'v2_keyboard_output_full'in symbols:
            consumed=clear or port==0x60 and name!='response-before-key'
            assert get('v2_keyboard_output_full')==(0 if consumed else 1)
            assert get('v2_keyboard_read')==(1 if consumed else 0)
            if name=='response-before-key':assert get('v2_kbc_full')==0
            if clear:assert get('v2_portB')==0xc0 and get('v2_keyboard_data')==0x1e
        row['PASS']=True;print('PASS ABI before guest entry/retirement',name,flush=True)
    if 'v2_keyboard_output_full'in symbols:
        # Seed a partially consumed packet and pending/in-service interrupt.
        # Keyboard reset must clear its own packet,not acknowledge the PIC.
        for n,v,w in (('v2_keyboard_output_full',1,1),('v2_keyboard_read',1,1),
                      ('v2_keyboard_frontier',3,2),('v2_keyboard_rejected',0x8061,2),
                      ('v2_keyboard_irqs',7,4),('v2_interrupt_shadow',1,1),
                      ('v2_irq_inservice',2,1),('v2_clock_pending',1,1)):
            put(n,v,w)
        before=bytes(u.mem_read(data+m['arch'],142));done=[]
        site=code['v2_keyboard_event_reset'];u.reg_write(UC_X86_REG_SP,sp)
        u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph'])
        hook=u.hook_add(UC_HOOK_CODE,init_stop,begin=base,end=data-1)
        try:u.emu_start(base+site['PC'],data,count=2000)
        finally:u.hook_del(hook)
        assert len(done)==1 and bytes(u.mem_read(data+m['arch'],142))==before
        assert all(get(n,w)==0 for n,w in (('v2_keyboard_phase',1),('v2_keyboard_data',1),
                   ('v2_keyboard_output_full',1),('v2_keyboard_read',1),('v2_keyboard_word',2),
                   ('v2_keyboard_frontier',2),('v2_keyboard_rejected',2),('v2_keyboard_irqs',4)))
        assert get('v2_irq_inservice')==2 and get('v2_clock_pending')==1 and get('v2_interrupt_shadow')==1
        rows.append(dict(name='packet-reset-no-PIC-ack',PASS=True))
        print('PASS ABI packet reset retains pending/PIC/shadow/architecture',flush=True)
    (a.out/'result.json').write_text(json.dumps(dict(complete=True,EXE=hashlib.sha256(blob).hexdigest(),cases=rows,seconds=time.monotonic()-START,scope=__doc__),indent=2)+'\n')


if __name__=='__main__':main()
