"""INS8250 helper reset/priority literals,not CPU IRQ4 or serial timing proof.

IBM XT Apr1983 printed1-222/226/234/239: reset excludes RBR/THR/divisors;
RLS > RDA > THRE > modem; each source has its own acknowledgement.
Native helper execution must leave guest architecture, guest RAM, pending
IRQ/shadow and the PIC edge latch untouched. No guest or device injection
is used as Windows success evidence.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re,struct
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from v2_cold_abi import ColdLinkABI
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INTR,UC_HOOK_INSN
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--receive',action='store_true',help='Require decoded complete-character data/error/overrun literals;not wire timing')
    p.add_argument('--timing',action='store_true',help='Require source-derived frame-duration arithmetic;not a connected clock or wire test')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    blob=a.exe.read_bytes();m=layout(blob[32:]);text=a.map.read_text();code=code_symbols(text,m)
    symbols={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    base=0x10100;data=base+m['data_file_offset'];sp=m['stack_top']-2
    u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
    abi=ColdLinkABI(blob,text,True)
    for r,v in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,data>>4),(UC_X86_REG_SP,sp)):
        u.reg_write(r,v)
    def put(n,v,w=1):u.mem_write(data+symbols[n],int(v).to_bytes(w,'little'))
    def get(n,w=1):return int.from_bytes(u.mem_read(data+symbols[n],w),'little')
    rows=[];result=dict(complete=False,scope=__doc__,cases=rows,EXE_SHA256=hashlib.sha256(blob).hexdigest())
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    def call(n,ax=0,pic=(0x10,0x12)):
        assert time.monotonic()-START<30
        site=code[n];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph'])
        u.reg_write(UC_X86_REG_AX,ax);u.reg_write(UC_X86_REG_EFLAGS,2);done=[]
        before=bytes(u.mem_read(data+m['arch'],142));guest=bytes(u.mem_read(0,65536))
        def stop(machine,pc,size,unused):
            assert m['stack_bottom']<=machine.reg_read(UC_X86_REG_SP)<=sp
            if machine.reg_read(UC_X86_REG_SP)==sp and machine.mem_read(pc,1)[0]==0xc3:
                done.append(pc);machine.emu_stop()
        hook=u.hook_add(UC_HOOK_CODE,stop,begin=base,end=data-1)
        try:u.emu_start(base+site['PC'],data,count=20000,timeout=1000000)
        finally:u.hook_del(hook)
        assert len(done)==1,(n,'No actual helper return')
        assert u.reg_read(UC_X86_REG_DS)==data>>4 and u.reg_read(UC_X86_REG_SS)==data>>4
        assert bytes(u.mem_read(data+m['arch'],142))==before and bytes(u.mem_read(0,65536))==guest
        assert get('v2_pic_extra_irr')==pic[0] and get('v2_irq_inservice')==pic[1]
        assert get('v2_clock_pending')==1 and get('v2_interrupt_shadow')==1
        return u.reg_read(UC_X86_REG_AX)&255
    try:
        put('v2_uart_binding',1);put('v2_pic_extra_irr',0x10);put('v2_irq_inservice',0x12)
        put('v2_clock_pending',1);put('v2_interrupt_shadow',1)
        # Deliberately nonzero excluded latches and control bits. This is an
        # independent literal,not expected output harvested from the candidate.
        for n,v,w in (('rbr',0x55,1),('thr',0xaa,1),('divisor',0x1234,2),
                      ('ier',15,1),('lcr',0xff,1),('mcr',31,1),('lsr',0xff,1),
                      ('msr',0xff,1),('iir',6,1),('irq_high',1,1)):
            put('v2_uart_'+n,v,w)
        call('v2_uart_reset')
        want=dict(ier=0,lcr=0,mcr=0,lsr=0x60,msr=0,iir=1,thre_pending=1,irq_high=0,rbr=0x55,thr=0xaa,divisor=0x1234,binding=1)
        assert {n:get('v2_uart_'+n,2 if n=='divisor'else 1)for n in want}==want
        rows.append(dict(name='MR-exclusions-not-PIC-ack',PASS=True));save()
        # Simultaneous four-source interrupt. Each read clears only its source,
        # while an already-latched IRQ4 request survives the UART output fall.
        for n,v in (('ier',15),('mcr',8),('lsr',0x7f),('msr',15),('thre_pending',1),('irq_high',0)):
            put('v2_uart_'+n,v)
        call('v2_uart_irq_update');assert get('v2_uart_iir')==6
        for name,port,want,iir,lsr,msr in (
            ('RLS-priority',0x3fa,6,6,0x7f,15),
            ('LSR-read-only-errors',0x3fd,0x7f,4,0x61,15),
            ('RDA-priority',0x3fa,4,4,0x61,15),
            ('RBR-ack-only-DR',0x3f8,0x55,2,0x60,15),
            ('THRE-ack-only-THRE',0x3fa,2,0,0x60,15),
            ('modem-priority',0x3fa,0,0,0x60,15),
            ('MSR-ack-only-deltas',0x3fe,15,1,0x60,0),
            ('none-after-acks',0x3fa,1,1,0x60,0)):
            value=call('v2_uart_in',port)
            row=dict(name=name,PASS=False,expected=want,actual=value);rows.append(row);save()
            assert value==want and get('v2_uart_iir')==iir and get('v2_uart_lsr')==lsr and get('v2_uart_msr')==msr,row
            row['PASS']=True;save()
        assert get('v2_uart_irq_high')==0
        if a.receive:
            assert 'v2_uart_receive_complete'in code,'Complete-character receiver is not implemented'
            # IBM1-231/232: the new character destroys unread old RBR on
            # overrun;error status acknowledges on LSR read,not arrival.
            for name,lcr,oldlsr,value,want,lsr,iir in (
                ('data5',0,0x60,0xff,0x1f,0x61,4),
                ('data6',1,0x60,0xff,0x3f,0x61,4),
                ('data7',2,0x60,0xff,0x7f,0x61,4),
                ('data8',3,0x60,0xff,0xff,0x61,4),
                ('overrun-keeps-new',3,0x61,0xaa,0xaa,0x63,6),
                ('parity',3,0x60,0x0455,0x55,0x65,6),
                ('framing',3,0x60,0x0855,0x55,0x69,6),
                ('break',3,0x60,0x1000,0,0x71,6),
                ('error-sticky-until-LSR',3,0x65,0xaa,0xaa,0x67,6),
                ('reserved-indications-ignored',3,0x60,0xe055,0x55,0x61,4)):
                for n,v in (('lcr',lcr),('rbr',0x55),('lsr',oldlsr),('ier',5),('mcr',8),('irq_high',0)):
                    put('v2_uart_'+n,v)
                call('v2_uart_receive_complete',value)
                row=dict(name='receive-'+name,PASS=False,expected_RBR=want,actual_RBR=get('v2_uart_rbr'),expected_LSR=lsr,actual_LSR=get('v2_uart_lsr'));rows.append(row);save()
                assert get('v2_uart_rbr')==want and get('v2_uart_lsr')==lsr and get('v2_uart_iir')==iir and get('v2_uart_irq_high')==1,row
                row['PASS']=True;save()
        if a.timing:
            assert 'v2_uart_character_period'in code,'Frame-duration arithmetic is not implemented'
            # Rational independent oracle: original UART1.8432MHz/divisor/16;
            # selected PIT1193182Hz backend. Round complete frames up once.
            # Half-bit units include start,data,parity and1/1.5/2 stop bits.
            for divisor in (1,12,96,65535):
                for lcr,halfbits in ((0,14),(4,15),(2,18),(3,20),(7,22),(0x1b,22),(0x1f,24)):
                    put('v2_uart_lcr',lcr);put('v2_uart_divisor',divisor,2)
                    call('v2_uart_character_period')
                    got=u.reg_read(UC_X86_REG_AX)|(u.reg_read(UC_X86_REG_DX)<<16)
                    want=(divisor*halfbits*1193182+230399)//230400
                    row=dict(name=f'period-{divisor}-{lcr:02x}',PASS=False,expected=want,actual=got);rows.append(row);save()
                    assert not(u.reg_read(UC_X86_REG_EFLAGS)&1)and got==want,row
                    row['PASS']=True;save()
            put('v2_uart_divisor',0,2);call('v2_uart_character_period')
            assert u.reg_read(UC_X86_REG_EFLAGS)&1
            rows.append(dict(name='period-zero-divisor-closed',PASS=True));save()
        if 'v2_uart_tx_active'in symbols:
            # MR stops the shifter but excludes the three architectural data
            # latches. It must not reset the shared clock or acknowledge PIC.
            for n,v,w in (('v2_uart_tx_active',1,1),('v2_uart_tx_left',9944,4),
                          ('v2_uart_rbr',0x55,1),('v2_uart_thr',0xaa,1),
                          ('v2_uart_divisor',96,2),('v2_pit_active',1,1)):
                put(n,v,w)
            call('v2_uart_reset')
            assert get('v2_uart_tx_active')==get('v2_uart_tx_left',4)==0
            assert get('v2_uart_rbr')==0x55 and get('v2_uart_thr')==0xaa and get('v2_uart_divisor',2)==96 and get('v2_pit_active')==1
            rows.append(dict(name='MR-stops-shifter-retains-data-clock-PIC',PASS=True));save()
        if a.timing and 'v2_uart_sync'in code:
            call('v2_cold_link_init')
            io=[]
            def bad_clock(machine,number,unused):
                assert number==0x1a and machine.reg_read(UC_X86_REG_AH)==0
                machine.reg_write(UC_X86_REG_CX,0xffff);machine.reg_write(UC_X86_REG_DX,0)
            def latch(machine,port,width,value,unused):
                assert(port,width,value)==(0x43,1,0);io.append(('latch',port))
            def counter(machine,port,width,unused):
                assert(port,width)==(0x40,1);io.append(('read',port));return 0
            hooks=[u.hook_add(UC_HOOK_INTR,bad_clock),
                   u.hook_add(UC_HOOK_INSN,latch,None,1,0,UC_X86_INS_OUT),
                   u.hook_add(UC_HOOK_INSN,counter,None,1,0,UC_X86_INS_IN)]
            try:
                for name,entry,port,active in (
                    ('read-source-error','v2_uart_in',0x3fd,1),
                    ('IO-read-keeps-source-error','v2_io_read_effect',0x3fd,1),
                    ('THR-unavailable-source','v2_uart_out',0x3f8,0)):
                    for n,v,w in (('v2_uart_ier',5,1),('v2_uart_lcr',3,1),('v2_uart_mcr',0x1b,1),
                                  ('v2_uart_lsr',0x20 if active else 0x60,1),('v2_uart_rbr',0x55,1),
                                  ('v2_uart_thr',0x41,1),('v2_uart_divisor',96,2),('v2_uart_tx_active',active,1),
                                  ('v2_uart_tx_left',9944 if active else 0,4),('v2_pit_active',active,1),
                                  ('v2_io_output_value',0x42,1),('v2_stop',0,2),('v2_native_error',0,2)):
                        put(n,v,w)
                    watched=('ier','lcr','mcr','lsr','msr','iir','irq_high','rbr','thr','divisor','tx_active','tx_left')
                    widths={n:2 if n=='divisor'else 4 if n=='tx_left'else 1 for n in watched}
                    before={n:get('v2_uart_'+n,widths[n])for n in watched}
                    count=len(io);call(entry,port)
                    assert u.reg_read(UC_X86_REG_EFLAGS)&1
                    assert get('v2_stop',2)==4 and get('v2_native_error',2)==0xfe07
                    assert {n:get('v2_uart_'+n,widths[n])for n in watched}==before
                    assert io[count:]==[('latch',0x43),('read',0x40),('read',0x40)]
                    rows.append(dict(name=name,PASS=True,stop=4,native_error=0xfe07));save()
            finally:
                for hook in hooks:u.hook_del(hook)
        if 'v2_uart_irq_committed'in code:
            call('v2_cold_link_init')
            u.hook_add(UC_HOOK_CODE,lambda machine,pc,size,unused:abi.observe(machine,pc-base,size,m),begin=base,end=data-1)
            for auto in (False,True):
                # IRQ7 and keyboard ISR plus a pending tick must survive the
                # IRQ4 CPU acknowledgement. Auto-EOI belongs to the PIC.
                put('v2_pic_selected_irq',4);put('v2_pic_extra_irr',0x90);put('v2_irq_inservice',2)
                u.mem_write(data+symbols['v2_pic_state']+2,bytes([3 if auto else 1]))
                device=bytes(u.mem_read(data+symbols['v2_uart_ier'],13))
                call('v2_uart_irq_committed_cs_out'if auto else'v2_uart_irq_committed',pic=(0x80,2 if auto else 0x12))
                assert bytes(u.mem_read(data+symbols['v2_uart_ier'],13))==device
                rows.append(dict(name='IRQ4-commit-retains-other-sources'+('-autoEOI'if auto else''),PASS=True));save()
            result['cold_link_ABI']=abi.report()
            assert result['cold_link_ABI']['targets']['v2_uart_irq_committed']==1
        result['complete']=True
    except BaseException as e:result['error']=repr(e);raise
    finally:result['seconds']=time.monotonic()-START;save()
    print('PASS',len(rows),'original8250 reset/source-ack/CPU-commit ABI literals;PIC/pending/shadow retained',flush=True)


if __name__=='__main__':main()
