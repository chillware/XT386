"""Literal OCW1 mask controls; post-BIOS two-input PIC, not a full8259.

Intel8259A231468-003 pp16-17:mask1 inhibits that channel,not IRR/ISR.
Cold public CPU/full8MiB RAM controls precede ABI-only selection tests.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re,struct,subprocess
from pathlib import Path
from common import ROOT
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from test_v2_core import literal
from build_v2 import layout
from v2_harness import run
from v2_v86_execution_cases import make,BASE as VM_BASE
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in('exe','map','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    blob=a.exe.read_bytes();rom=a.rom.read_bytes();rows=[]
    pins={str(x):hashlib.sha256(x.read_bytes()).hexdigest()for x in(a.exe,a.map,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/v2_v86_execution_cases.py',*sorted((ROOT/'src/v2').glob('*')))if x.is_file()}
    def save(done=False):
        (a.out/'result.json').write_text(json.dumps(dict(complete=done,scope=__doc__,EXE=hashlib.sha256(blob).hexdigest(),cases=rows,source_pins=pins,source_bookends=all(hashlib.sha256(Path(k).read_bytes()).hexdigest()==v for k,v in pins.items()),seconds=time.monotonic()-START),indent=2)+'\n')
    base=[0xdead1234,0x11223344,0x55667788,0x1234aabb,0x99887c00,0x66778899,0x44332211,0x88776655]
    prefix=b''.join(bytes([0x66,0xb8+i])+struct.pack('<I',v)for i,v in enumerate(base))+bytes.fromhex('6847009dfa')
    # Instructions/retirements are literal counts,not candidate-derived.
    cases=[]
    code=prefix+bytes.fromhex('ba2100eca30090b0a5eeb45aeca30290b000eeecf4')
    regs=base.copy();regs[0]=0xdead5a00;regs[2]=0x55660021
    cases.append(('roundtrip-read-no-ack',code,regs,23,{0x9000:bytes.fromhex('0012a55a')},1,len(code)))
    values=(0,1,2,3,0x80,0xa5,0xff)
    code=prefix+bytes.fromhex('ba2100bf0090')+b''.join(bytes([0xb0,v,0xee,0xec,0xaa])for v in values)+b'\xf4'
    regs=base.copy();regs[0]=0xdead12ff;regs[2]=0x55660021;regs[7]=0x88779007
    cases.append(('all-mask-bits-readback',code,regs,42,{0x9000:bytes(values)},1,len(code)))
    for mask,name in((1,'masked-timer-retains-request'),(2,'masked-keyboard-retains-request')):
        code=prefix+bytes([0xb0,mask,0xe6,0x21])+bytes.fromhex('b92c01fb90e2fdfaf4')
        regs=base.copy();regs[0]=0xdead1200+mask;regs[1]=0x11220000
        cases.append((name,code,regs,617,{},1,len(code)))
    for name,opcode in(('slave-mask-read',0xec),('word-IN-explicit-frontier',0xed),('word-OUT-explicit-frontier',0xef)):
        port=0xa1 if opcode==0xec else 0x21
        code=prefix+b'\xba'+struct.pack('<H',port)+bytes([opcode,0xf4]);regs=base.copy();regs[2]=0x55660000+port
        if port==0xa1:
            regs[0]=0xdead12ff
            cases.append((name,code,regs,14,{},1,len(code)))
        else:cases.append((name,code,regs,12,{},2,len(prefix)+3))
    for name,code,regs,count,changes,stop,ip in cases:
        assert time.monotonic()-START<90
        sector=code.ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,rom,9));expected_ram=bytearray(cold)
        expected_ram[0x7bfe:0x7c00]=b'\x47\0'
        for at,value in changes.items():expected_ram[at:at+len(value)]=value
        masked=name.startswith('masked-');timer=name=='masked-timer-retains-request';key=name=='masked-keyboard-retains-request'
        want=literal(regs,flags=0x47,ip=0x7c00+ip,retired=count)
        calls=[0]
        # MZstartup and coldclock-reset read the initial time before sampling.
        def clock():calls[0]+=1;return int(timer and calls[0]>=3)
        g=run(blob,sector+bytes(737280-512),initial_RAM=cold,host_clock=clock,keyboard_words=(0x1e61,)if key else(),seconds=10,native_guard=4000000)
        row=dict(name=name,PASS=False,expected=want,actual=g['state'],stop=g['stop'],pending=g['pending'],ISR=g['ISR'],shadow=g['shadow'],clock_calls=calls[0],report=g['report']);rows.append(row);save()
        assert g['state']==want,(name,g['state'],want)
        assert g['effective_RAM']==expected_ram and g['scratch']==bytes(8388608)and g['screen']==expected_ram[0xb8000:0xbc000]
        assert g['stop']==stop and g['pending']==int(timer)and g['ISR']==0 and g['shadow']==0
        if masked:
            assert g['PIC']['mask']==(1 if timer else 2)and g['keyboard_event']['phase']==int(key)
            assert g['keyboard_event']['IRQs']==0 and 'FOLDED=00000000\r\n'in g['report']
        assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
        row['PASS']=True;save();print('PASS cold fullCPU/RAM',name,flush=True)
    symbols={}
    for line in a.map.read_text().splitlines():
        q=line.split()
        if len(q)==3 and re.fullmatch('[0-9a-fA-F]+',q[1]):symbols[q[2]]=int(q[1],16)
    m=layout(blob[32:])
    from v2_code_map import code_symbols
    code=code_symbols(a.map.read_text(),m)
    def initialize():
        u.mem_write(data+m['bss_start'],bytes(m['stack_top']-m['bss_start']))
        for label in ('v2_cold_link_init','v2_pic_reset'):
            u.reg_write(UC_X86_REG_SP,m['stack_top']-2)
            u.mem_write(data+m['stack_top']-2,b'\xf0\xff')
            u.emu_start(base_addr+code[label]['PC'],base_addr+0xfff0,count=4000,timeout=1000000)
            assert u.reg_read(UC_X86_REG_IP)==0xfff0
        u.reg_write(UC_X86_REG_SP,m['stack_top']-2)
    # mask,ISR,IRR,keyphase,expected vector; fixed normal fully-nested priority.
    selections=[(0,0,1,1,32),(1,0,1,1,36),(2,0,1,1,32),(3,0,1,1,None),
                (255,0,1,1,None),(0,2,1,2,32),(1,2,1,2,None),(2,2,1,2,32),
                (0,1,1,1,None),(1,1,1,1,None),(0x80,0,0,1,36)]
    for mask,isr,pending,phase,vector in selections:
        assert time.monotonic()-START<90
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);base_addr=0x10100;data=base_addr+m['data_file_offset'];u.mem_write(base_addr,blob[32:])
        for reg,v in((UC_X86_REG_CS,base_addr>>4),(UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,data>>4),(UC_X86_REG_SP,m['stack_top']-2),(UC_X86_REG_EFLAGS,2)):u.reg_write(reg,v)
        initialize()
        def put(n,v,w=1):u.mem_write(data+symbols[n],v.to_bytes(w,'little'))
        def get(n,w=1):return int.from_bytes(u.mem_read(data+symbols[n],w),'little')
        u.mem_write(data+symbols['v2_regs'],struct.pack('<8I',*base));put('v2_cr0',0x10,4);put('v2_eflags',0x247,4)
        put('v2_pic_mask',mask);put('v2_irq_inservice',isr);put('v2_clock_pending',pending);put('v2_keyboard_phase',phase);put('v2_clock_countdown',256,2);put('v2_work_pending',1)
        reached=[];selected=[];stops={code[n]['PC']:n for n in('v2_checked_irq_selected','v2_checked_step.start')}
        def observe(machine,address,size,unused):
            pc=address-base_addr
            if pc in stops:
                reached.append(stops[pc])
                if pc==code['v2_checked_irq_selected']['PC']:selected.append(get('v2_event_vector_index',2))
                machine.emu_stop()
        u.hook_add(UC_HOOK_CODE,observe,begin=base_addr,end=data-1)
        entry=code['v2_checked_step']
        u.reg_write(UC_X86_REG_CS,(base_addr>>4)+entry['paragraph'])
        u.emu_start(base_addr+entry['PC'],0xfffff,count=2000,timeout=1000000)
        row=dict(name=f'selection-{mask}-{isr}-{pending}-{phase}',PASS=False,expected_vector=vector,selected=selected,mask=get('v2_pic_mask'),ISR=get('v2_irq_inservice'),IRR=get('v2_clock_pending'),keyphase=get('v2_keyboard_phase'));rows.append(row);save()
        assert reached and selected==([]if vector is None else[vector]),row
        assert (row['mask'],row['ISR'],row['IRR'],row['keyphase'])==(mask,isr,pending,phase),row
        assert bytes(u.mem_read(data+symbols['v2_regs'],32))==struct.pack('<8I',*base)and get('v2_eflags',4)==0x247
        row['PASS']=True;save();print('PASS ABI selection/noack',row['name'],flush=True)
    cold=owned_removable_firmware(initial(bytes(510)+b'\x55\xaa',rom,9))
    for mask in(0,1,2,3):
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);base_addr=0x10100;data=base_addr+m['data_file_offset'];u.mem_write(base_addr,blob[32:])
        for reg,v in((UC_X86_REG_CS,base_addr>>4),(UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_SP,m['stack_top']-2),(UC_X86_REG_EFLAGS,2)):u.reg_write(reg,v)
        initialize()
        def put(n,v,w=1):u.mem_write(data+symbols[n],v.to_bytes(w,'little'))
        def get(n,w=1):return int.from_bytes(u.mem_read(data+symbols[n],w),'little')
        u.mem_write(data+m['stack_top']-2,b'\xf0\xff')
        frame=bytearray(cold[:4096]);frame[0x46c:0x471]=bytes(5)
        u.mem_write(0x60000,bytes(frame));u.mem_write(0x70000,bytes(cold[0xff000:0x100000]))
        u.mem_write(data+symbols['v2_physical_frames'],b'\x00\x60');u.mem_write(data+symbols['v2_physical_frames']+510,b'\x00\x70')
        put('v2_first_frame',0x6000,2);put('v2_frame_count',2,2);put('v2_cr0',0x10,4);put('v2_eflags',0x202,4)
        put('v2_pic_mask',mask);put('v2_clock_due',10,4);put('v2_clock_pending',1)
        u.emu_start(base_addr+symbols['v2_clock_maintain'],base_addr+0xfff0,count=2000,timeout=1000000)
        folded=0 if mask&1 else 9;frame[0x46c:0x470]=struct.pack('<I',folded)
        row=dict(name=f'fold-mask-{mask}',PASS=False,folded=get('v2_clock_folded',4),due=get('v2_clock_due',4),pending=get('v2_clock_pending'));rows.append(row);save()
        assert u.reg_read(UC_X86_REG_IP)==0xfff0 and bytes(u.mem_read(0x60000,4096))==frame
        assert (row['folded'],row['due'],row['pending'])==(folded,10 if mask&1 else 1,1),row
        put('v2_pic_mask',0xa5);put('v2_pic_read_isr',1);put('v2_irq_inservice',3)
        u.reg_write(UC_X86_REG_SP,m['stack_top']-2);u.mem_write(data+m['stack_top']-2,b'\xf0\xff')
        u.emu_start(base_addr+symbols['v2_io_reset'],base_addr+0xfff0,count=2000,timeout=1000000)
        assert u.reg_read(UC_X86_REG_IP)==0xfff0 and get('v2_pic_mask')==0 and get('v2_pic_read_isr')==0
        assert get('v2_irq_inservice')==3 and get('v2_clock_pending')==1 # IOreset alone is not EOI/core reset.
        row['PASS']=True;save();print('PASS ABI fold gate/reset/noack',mask,flush=True)
    def assemble(source,target):
        assert time.monotonic()-START<90
        with target.with_suffix('.stdout').open('xb')as out,target.with_suffix('.stderr').open('xb')as err:
            c=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(target),str(source)],stdout=out,stderr=err,cwd=ROOT)
            row=dict(name=source.stem,scope='publicguestassembly',PID=c.pid);rows.append(row);save()
            row.update(numeric_wait=c.wait(timeout=15),forced=False,EOF=True,stdout_bytes=target.with_suffix('.stdout').stat().st_size,stderr_bytes=target.with_suffix('.stderr').stat().st_size);save();assert row['numeric_wait']==0
    for pg in(False,True):
        for flags in(0x20002,0x23002):
            for deny in(False,True):
                regs=VM_BASE.copy()
                if not deny:regs[0]=0xaabbcca5
                item=make(f'PIC-{pg}-{flags:x}-{deny}',[]if deny else['mov al,0a5h','out 21h,al','in al,21h'],regs,flags,literal,assemble,a.out,pg=pg,vm_flags=flags,tss=True,port=0x21,bitmap=2 if deny else 0,touches=((16,False),)if pg else(),terminal='out 21h,al'if deny else'db 0fh,0bh',retired_body=0 if deny else 3,ip=0x500 if deny else None,stop=5,diag=(13,0,0)if deny else(6,0,0))
                name,raw,want,changes,extra,meta=item;sector=bytes.fromhex(raw).ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,rom,9));expected_ram=bytearray(cold)
                for at,value in changes.items():expected_ram[at:at+len(value)]=value
                g=run(blob,sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=16000000)
                row=dict(name=name,PASS=False,expected=want,actual=g['state'],PIC=g['PIC'],report=g['report']);rows.append(row);save()
                assert g['state']==want and g['effective_RAM']==expected_ram and g['screen']==expected_ram[0xb8000:0xbc000],name
                assert g['stop']==meta['stop']and g['PIC']==dict(mask=0 if deny else 0xa5,read_ISR=0)
                assert g['paging']['walks']==0 if not pg else g['paging']['walks']>0
                assert g['pending']==0 and g['ISR']==0 and g['shadow']==0 and g['system']==dict(TR=meta['TR'],LDTR=[0]*6)
                assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
                row['PASS']=True;save();print('PASS cold V86 bitmap/PG/fullCPU/RAM',name,flush=True)
    save(True)


if __name__=='__main__':main()
