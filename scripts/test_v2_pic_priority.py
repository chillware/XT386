"""Literal native PIC-helper ABI controls,not guest/86Box timing evidence.

Independent Intel8259 priority/EOI/poll/ICW expectations. Public native input
latches represent quiet or explicitly asserted lines;no guest success is
injected. Cold instruction-level fullCPU/RAM proof is the separate program suite.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,re
from pathlib import Path
from common import ROOT
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--cache-proof',action='store_true')
    a=p.parse_args();a.out.mkdir(exist_ok=False);exe=a.exe.read_bytes();m=layout(exe[32:]);symbols=code_symbols(a.map.read_text(),m);rows=[]
    data_symbols={q[2]:int(q[1],16)for line in a.map.read_text().splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9A-Fa-f]+',q[1])}
    d=dict(complete=False,EXE=hashlib.sha256(exe).hexdigest(),cases=rows,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    base=0x10100;data=base+m['data_file_offset']
    def fixture():
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,exe[32:])
        for r,v in((UC_X86_REG_CS,base>>4),(UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,data>>4),(UC_X86_REG_EFLAGS,2)):u.reg_write(r,v)
        def address(n):return data+data_symbols[n]
        def put(n,v,w=1,off=0):u.mem_write(address(n)+off,v.to_bytes(w,'little'))
        def get(n,w=1,off=0):return int.from_bytes(u.mem_read(address(n)+off,w),'little')
        def call(n,ax=0):
            assert time.monotonic()-START<120
            u.reg_write(UC_X86_REG_SP,m['stack_top']-2);u.mem_write(data+m['stack_top']-2,b'\xf0\xff');u.reg_write(UC_X86_REG_AX,ax)
            u.emu_start(base+symbols[n]['PC'],base+0xfff0,count=30000,timeout=1000000)
            assert u.reg_read(UC_X86_REG_IP)==0xfff0,(n,'native helper guard')
            return u.reg_read(UC_X86_REG_AX),bool(u.reg_read(UC_X86_REG_EFLAGS)&1)
        call('v2_cold_link_init');call('v2_pic_reset')
        put('v2_cr0',0x10,4);put('v2_eflags',2,4);put('v2_clock_countdown',256,2)
        return u,put,get,call
    def state(put,*,mask=0,isr=0,timer=0,key=0,extra=0,slave=0,slave_mask=0,slave_isr=0,lowest=7,special=0,pace=0):
        for n,v in(('v2_pic_mask',mask),('v2_irq_inservice',isr),('v2_clock_pending',timer),('v2_keyboard_phase',key),('v2_pic_extra_irr',extra),('v2_pic_slave_irr',slave),('v2_pic_slave_isr',slave_isr)):put(n,v)
        put('v2_pic_mask',slave_mask,off=1);put('v2_pic_state',lowest,off=5);put('v2_pic_state',special,off=6);put('v2_clock_pace',pace,2)
    selections=[('timer',dict(timer=1,key=1),0x20,0),('timer-masked',dict(timer=1,key=1,mask=1),0x24,1),
      ('both-masked',dict(timer=1,key=1,mask=3),None,None),('ISR0-blocks',dict(timer=1,key=1,isr=1),None,None),
      ('higher-timer-nests-key',dict(timer=1,isr=2),0x20,0),('paced-timer-key',dict(timer=1,key=1,pace=50),0x24,1),
      ('rotated-key',dict(timer=1,key=1,lowest=0),0x24,1),('rotated-key-nests-timer',dict(key=1,isr=1,lowest=0),0x24,1),
      ('normal-masked-ISR-blocks',dict(key=1,isr=1,mask=1),None,None),('special-masked-ISR-unblocks',dict(key=1,isr=1,mask=1,special=1),0x24,1),
      ('lower-IR7-blocked',dict(extra=0x80,isr=8),None,None),('rotated-IR7',dict(extra=0x80,isr=8,lowest=3),0x3c,7),
      ('slave-cascade-IR3',dict(slave=8),0x1cc,11),('slave-mask',dict(slave=8,slave_mask=8),None,None),
      ('master-cascade-mask',dict(slave=8,mask=4),None,None),('cascade-in-service',dict(slave=8,isr=4),None,None)]
    try:
        for name,cfg,vector,irq in selections:
            u,put,get,call=fixture();state(put,**cfg);arch=bytes(u.mem_read(data+m['arch'],142));before={n:get(n)for n in('v2_irq_inservice','v2_clock_pending','v2_keyboard_phase','v2_pic_extra_irr','v2_pic_slave_irr','v2_pic_slave_isr')}
            value,carry=call('v2_pic_select');row=dict(name=name,PASS=False,expected_vector=vector,actual=None if carry else value,selected=get('v2_pic_selected_irq'));rows.append(row);save()
            assert carry==(vector is None)and(vector is None or value==vector and row['selected']==irq),row
            assert bytes(u.mem_read(data+m['arch'],142))==arch and all(get(n)==v for n,v in before.items()),'Selection is not acknowledgement'
            row['PASS']=True;save()
        # Reuse the SAME controller instance across source/mask/ISR/priority
        # changes. Fresh fixtures alone cannot catch a stale resolved-state
        # cache. Repeated selection is read-only,including when guest IF
        # changes:the CPU gate,not the PIC priority encoder,owns IF admission.
        u,put,get,call=fixture()
        for name,cfg,vector,irq in selections+list(reversed(selections)):
            state(put,**cfg)
            put('v2_pic_state',0,off=10)
            for flags in (2,0x202,0x202,2):
                put('v2_eflags',flags,4)
                arch=bytes(u.mem_read(data+m['arch'],142))
                pending={n:get(n)for n in('v2_irq_inservice','v2_clock_pending','v2_keyboard_phase','v2_pic_extra_irr','v2_pic_slave_irr','v2_pic_slave_isr')}
                value,carry=call('v2_pic_select')
                assert carry==(vector is None)and(vector is None or value==vector and get('v2_pic_selected_irq')==irq),(name,flags,value,carry)
                assert bytes(u.mem_read(data+m['arch'],142))==arch and all(get(n)==v for n,v in pending.items())
                assert get('v2_irq_acceptances',4)==get('v2_keyboard_irqs',4)==0
            rows.append(dict(name='sequential-'+name,PASS=True));save()
        if a.cache_proof:
            assert 'v2_pic_resolve_cold'in symbols,'Resolved-state cache missing'
            for bank in(0,1):
                u,put,get,call=fixture();fills=[]
                where=base+symbols['v2_pic_resolve_cold']['PC']
                u.hook_add(UC_HOOK_CODE,lambda machine,pc,size,unused:fills.append(pc),begin=where,end=where)
                # raw,mask,ISR,IF,phase,lowest,special -> line or None.
                # Every changed tuple requires exactly one cold resolution;
                # repeated calls must hit,without acknowledging any source.
                vectors=[(9,0,0,0,0,7,0,0),(9,0,0,1,0,7,0,0),
                         (9,1,0,1,0,7,0,3),(9,1,8,1,0,7,0,None),
                         (2,1,1,1,0,7,0,None),(2,1,1,1,0,7,1,1),
                         (2,1,1,1,2,7,1,None),(2,1,1,1,0,7,1,1),
                         (3,0,0,1,0,0,0,1),(3,0,0,1,0,7,0,0)]
                for index,(raw,mask,isr,iff,phase,lowest,special,line)in enumerate(vectors):
                    put('v2_pic_mask',mask,off=bank);put('v2_pic_slave_isr'if bank else'v2_irq_inservice',isr)
                    for off,value in((4,phase),(5,lowest),(6,special)):put('v2_pic_state',value,off=bank*16+off)
                    put('v2_eflags',2|iff*0x200,4)
                    arch=bytes(u.mem_read(data+m['arch'],142))
                    for repeat in range(3):
                        u.reg_write(UC_X86_REG_BX,bank)
                        value,carry=call('v2_pic_resolve',raw)
                        assert carry==(line is None)and(line is None or value&255==line),(bank,index,value,carry,line)
                        assert len(fills)==index+1,(bank,index,repeat,len(fills),'cold on input change only')
                        assert bytes(u.mem_read(data+m['arch'],142))==arch
                        assert get('v2_pic_slave_isr'if bank else'v2_irq_inservice')==isr
                call('v2_pic_reset')
                u.reg_write(UC_X86_REG_BX,bank);value,carry=call('v2_pic_resolve',0)
                assert carry and len(fills)==len(vectors)+1,'Reset invalidates the cached encoder'
                put('v2_io_output_value',0x40)  # documented OCW2 no operation
                call('v2_pic_write',0xa0 if bank else 0x20)
                assert get('v2_pic_resolved',off=bank*16+8)==0,'PIC programming expires the cache even for an unchanged result'
                u.reg_write(UC_X86_REG_BX,bank);value,carry=call('v2_pic_resolve',0)
                assert carry and len(fills)==len(vectors)+2
                rows.append(dict(name='exact-cache-key-and-reset-bank'+str(bank),PASS=True,cold_calls=len(fills)));save()
        for bank in(0,1):
            for cmd,initial,mask,special,want,lowest in ((0x20,9,0,0,8,7),(0x60,9,0,0,8,7),(0x63,9,0,0,1,7),(0xa0,9,0,0,8,0),(0xe3,9,0,0,1,3),(0x20,9,1,1,1,7),(0x61,8,0,0,8,7),(0xc5,9,0,0,9,5)):
                u,put,get,call=fixture();state(put)
                source='v2_pic_slave_isr'if bank else'v2_irq_inservice';put(source,initial);put('v2_pic_mask',mask,off=bank);put('v2_pic_state',special,off=16*bank+6);put('v2_io_output_value',cmd)
                value,carry=call('v2_pic_write',0xa0 if bank else 0x20)
                row=dict(name=f'EOI-{bank}-{cmd:x}-{mask}-{special}',PASS=False,ISR=get(source),lowest=get('v2_pic_state',off=16*bank+5));rows.append(row);save()
                assert not carry and row['ISR']==want and row['lowest']==lowest,row
                row['PASS']=True;save()
        for bank in(0,1):
            for auto,rotate in((0,0),(1,0),(1,1)):
                u,put,get,call=fixture();state(put,extra=8 if not bank else 0,slave=8 if bank else 0)
                put('v2_pic_state',1+auto*2,off=16*bank+2);put('v2_pic_state',rotate,off=16*bank+7)
                put('v2_io_output_value',0xc);call('v2_pic_write',0xa0 if bank else 0x20)
                # Poll freezes selection. A later higher input must not replaceIR3.
                if bank:put('v2_pic_slave_irr',9)
                else:put('v2_clock_pending',1)
                value,carry=call('v2_pic_read',0xa1 if bank else 0x21) # next RD,even A0=1
                source='v2_pic_slave_isr'if bank else'v2_irq_inservice'
                row=dict(name=f'poll-{bank}-auto{auto}-rotate{rotate}',PASS=False,value=value&255,ISR=get(source),lowest=get('v2_pic_state',off=16*bank+5));rows.append(row);save()
                assert not carry and value&255==0x83 and row['ISR']==(0 if auto else 8)and row['lowest']==(3 if auto and rotate else 7),row
                assert get('v2_pic_slave_irr')==1 if bank else get('v2_clock_pending')==1
                assert get('v2_irq_acceptances',4)==0 and get('v2_keyboard_irqs',4)==0,'Poll is not CPU IRQ entry'
                row['PASS']=True;save()
        u,put,get,call=fixture();state(put,timer=1,key=1,isr=9,extra=0x80,slave=4,slave_isr=2);put('v2_clock_due',10,4);put('v2_io_output_value',0x11);call('v2_pic_write',0x20)
        row=dict(name='ICW1-master-clear-not-other-PIC-or-device-data',PASS=False);rows.append(row);save()
        assert get('v2_clock_pending')==get('v2_irq_inservice')==get('v2_pic_extra_irr')==0
        assert get('v2_keyboard_phase')==1 and get('v2_clock_due',4)==10 and get('v2_pic_slave_irr')==4 and get('v2_pic_slave_isr')==2
        assert get('v2_pic_state',off=4)==2 and get('v2_pic_state',off=10)==1
        row['PASS']=True;save();d['complete']=True;print('PASS',len(rows),'literal PIC priority/EOI/poll/init native-helper controls',flush=True)
    except BaseException as error:d['error']=repr(error);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
