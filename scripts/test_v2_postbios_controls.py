"""Cold literal post-BIOS latch/default-divider domain,not fullPIT/PPI.

No guest/utility patch.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,struct,subprocess,re
from pathlib import Path
from common import ROOT
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from test_v2_core import literal
from v2_v86_execution_cases import make,BASE as VM_BASE
from v2_harness import run
from build_v2 import layout
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in('exe','map','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--reset-and-v86-only',action='store_true',help='Continue affected ABI/VM controls without replaying already-passed real cases')
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False);blob=a.exe.read_bytes();rom=a.rom.read_bytes();rows=[]
    pins={str(x):hashlib.sha256(x.read_bytes()).hexdigest()for x in(a.exe,a.map,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/v2_v86_execution_cases.py',*sorted((ROOT/'src/v2').glob('*')))if x.is_file()}
    def save(done=False):(a.out/'result.json').write_text(json.dumps(dict(complete=done,scope=__doc__,EXE=hashlib.sha256(blob).hexdigest(),cases=rows,source_pins=pins,source_bookends=all(hashlib.sha256(Path(k).read_bytes()).hexdigest()==v for k,v in pins.items()),seconds=time.monotonic()-START),indent=2)+'\n')
    base=[0xdead1234,0x11223344,0x55667788,0x1234aabb,0x99887c00,0x66778899,0x44332211,0x88776655]
    prefix=b''.join(bytes([0x66,0xb8+i])+struct.pack('<I',v)for i,v in enumerate(base))+bytes.fromhex('6847009dfa')
    cases=[]
    def add(name,tail,regs,count,changes=None,stop=1,ip=None,control=None):
        code=prefix+tail;cases.append((name,code,regs,count,changes or{},stop,len(code)if ip is None else len(prefix)+ip,control or dict(portB=0x40,PIT0_low=0,PIT0_phase=0,PIT0_reload=0)))
    r=base.copy();r[0]=0xdead1200
    add('latch-readwrite-default-pair',bytes.fromhex('e461a30090b074e661e461a30290b040e661e461a30490b000e640e640f4'),r,25,{0x9000:bytes.fromhex('401274124012')})
    values=range(0x40,0x80,4);r=base.copy();r[0]=0xdead127c;r[7]=0x88779010
    add('sixteen-output-values',bytes.fromhex('bf0090')+b''.join(bytes([0xb0,v,0xe6,0x61,0xe4,0x61,0xaa])for v in values)+b'\xf4',r,77,{0x9000:bytes(values)},control=dict(portB=0x7c,PIT0_low=0,PIT0_phase=0,PIT0_reload=0))
    for value in(0,0x41,0x42,0x43,0x80,0xc0):
        r=base.copy();r[0]=0xdead1200+value
        if value in (0x41,0x42,0x43,0xc0):
            add(f'speaker-control-{value:x}',bytes.fromhex('b074e661')+bytes([0xb0,value,0xe6,0x61,0xf4]),r,16,control=dict(portB=value,PIT0_low=0,PIT0_phase=0,PIT0_reload=0))
            continue
        add(f'connected-change-closed-{value:x}',bytes.fromhex('b074e661')+bytes([0xb0,value,0xe6,0x61,0xf4]),r,14,stop=2,ip=6,control=dict(portB=0x74,PIT0_low=0,PIT0_phase=0,PIT0_reload=0))
    for low,high in((1,0),(0,1),(0x34,0x12)):
        r=base.copy();r[0]=0xdead1200+high
        if high:
            add(f'nondefault-reload-{low:x}-{high:x}',bytes([0xb0,low,0xe6,0x40,0xb0,high,0xe6,0x40,0xf4]),r,16,control=dict(portB=0x40,PIT0_low=low,PIT0_phase=0,PIT0_reload=0))
            continue
        add(f'nondefault-reload-closed-{low:x}-{high:x}',bytes([0xb0,low,0xe6,0x40,0xb0,high,0xe6,0x40,0xf4]),r,14,stop=2,ip=6,control=dict(portB=0x40,PIT0_low=low,PIT0_phase=1,PIT0_reload=0))
    r=base.copy();r[0]=0xdead1234
    add('first-byte-is-retained',bytes.fromhex('b034e640f4'),r,14,control=dict(portB=0x40,PIT0_low=0x34,PIT0_phase=1,PIT0_reload=0))
    for port,op in((0x61,0xed),(0x61,0xef),(0x40,0xed),(0x40,0xef)):
        r=base.copy();r[2]=0x55660000+port
        add(f'word-closed-{port:x}-{op:x}',b'\xba'+struct.pack('<H',port)+bytes([op,0xf4]),r,12,stop=2,ip=3)
    add('mode-two-control',bytes.fromhex('e643f4'),base.copy(),13)
    for port in(0x41,0x42,0x62,0x63):
        add(f'other-register-closed-{port:x}',bytes([0xe6,port,0xf4]),base.copy(),11,stop=2,ip=0)
    r=base.copy();r[0]=0xdead1240;r[1]=0x11220000
    add('pending-timer-survives-default-restore',bytes.fromhex('b001e621b92c01fb90e2fdfab000e640e640b040e661f4'),r,622)
    for name,code,regs,count,changes,stop,ip,control in cases:
        if a.reset_and_v86_only:continue
        assert time.monotonic()-START<90
        sector=code.ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,rom,9));want_ram=bytearray(cold);want_ram[0x7bfe:0x7c00]=b'\x47\0'
        for at,v in changes.items():want_ram[at:at+len(v)]=v
        want=literal(regs,flags=0x47,ip=0x7c00+ip,retired=count);timed=name.startswith('pending-');calls=[0]
        def clock():calls[0]+=1;return int(timed and calls[0]>=3)
        g=run(blob,sector+bytes(737280-512),initial_RAM=cold,host_clock=clock,seconds=10,native_guard=4000000,
              **({} if timed else dict(host_pit_clock=lambda *_:0)))
        row=dict(name=name,PASS=False,expected=want,actual=g['state'],control=g.get('postBIOS_control'),expected_control=control,report=g['report']);rows.append(row);save()
        assert g['state']==want,(name,g['state'],want)
        assert g['effective_RAM']==want_ram and g['scratch']==bytes(8388608)and g['screen']==want_ram[0xb8000:0xbc000]
        if name.startswith('nondefault-reload-') and stop==1:
            # A running counter adopts the new divisor on its next period.
            assert g['PIT8253']['reload_pending']==1
            low,high=code[len(prefix)+1],code[len(prefix)+5]
            assert g['PIT8253']['next_reload']==low+256*high
        assert g['postBIOS_control']==control and g['PIC']==dict(mask=int(timed),read_ISR=0)
        assert g['stop']==stop and g['pending']==int(timed)and g['ISR']==0 and g['shadow']==0
        assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
        row['PASS']=True;save();print('PASS cold fullCPU/RAM',name,flush=True)
    symbols={}
    for line in a.map.read_text().splitlines():
        q=line.split()
        if len(q)==3 and re.fullmatch('[0-9a-fA-F]+',q[1]):symbols[q[2]]=int(q[1],16)
    m=layout(blob[32:]);u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);b=0x10100;d=b+m['data_file_offset'];u.mem_write(b,blob[32:])
    for reg,v in((UC_X86_REG_CS,b>>4),(UC_X86_REG_DS,d>>4),(UC_X86_REG_SS,d>>4),(UC_X86_REG_SP,m['stack_top']-2),(UC_X86_REG_EFLAGS,2)):u.reg_write(reg,v)
    for label,value in(('v2_portB',0x74),('v2_pit0_low',0x34),('v2_pit0_phase',1),('v2_clock_pending',1),('v2_irq_inservice',3)):u.mem_write(d+symbols[label],bytes([value]))
    from v2_code_map import code_symbols
    code=code_symbols(a.map.read_text(),m)
    def native_helper(label):
        entry=code[label];cs=(b>>4)+entry['paragraph']
        u.reg_write(UC_X86_REG_CS,cs);u.reg_write(UC_X86_REG_SP,m['stack_top']-2)
        u.mem_write(d+m['stack_top']-2,b'\xf0\xff')
        u.emu_start(b+entry['PC'],cs*16+0xfff0,count=4000,timeout=1000000)
        actual=dict(label=label,CS=u.reg_read(UC_X86_REG_CS),IP=u.reg_read(UC_X86_REG_IP),SP=u.reg_read(UC_X86_REG_SP))
        rows.append(dict(scope='native helper setup',actual=actual));save()
        assert actual==dict(label=label,CS=cs,IP=0xfff0,SP=m['stack_top'])
    # A split MZ starts with zero relocation words. Execute its actual init;
    # calling a far bridge before that is an invalid fixture,not a CPU test.
    if 'cold_file_offset'in m:native_helper('v2_cold_link_init')
    native_helper('v2_io_reset')
    row=dict(name='selected-reset-without-EOI',PASS=False);rows.append(row);save()
    for label,value in(('v2_portB',0x40),('v2_pit0_low',0),('v2_pit0_phase',0),('v2_clock_pending',1),('v2_irq_inservice',3)):assert u.mem_read(d+symbols[label],1)[0]==value
    row['PASS']=True;save();print('PASS ABI selectedreset/noEOI',flush=True)
    def assemble(source,target):
        with target.with_suffix('.stdout').open('xb')as out,target.with_suffix('.stderr').open('xb')as err:
            c=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(target),str(source)],stdout=out,stderr=err,cwd=ROOT);row=dict(scope='publicguestassembly',PID=c.pid);rows.append(row);save();row.update(numeric_wait=c.wait(timeout=15),forced=False,EOF=True);save();assert row['numeric_wait']==0
    for port in(0x40,0x61):
        for pg in(False,True):
            for deny in(False,True):
                regs=VM_BASE.copy();v=0 if port==0x40 else 0x74
                if not deny:regs[0]=0xaabbcc00+v
                body=[]if deny else[f'mov al,{v}',f'out {port},al']+([f'out {port},al']if port==0x40 else[f'in al,{port}'])
                name,raw,want,changes,extra,meta=make(f'PB-{port:x}-{pg}-{deny}',body,regs,0x20002,literal,assemble,a.out,pg=pg,vm_flags=0x20002,tss=True,port=port,bitmap=(1<<(port&7))if deny else 0,touches=((16,False),)if pg else(),terminal=f'out {port},al'if deny else'db 0fh,0bh',retired_body=0 if deny else 3,ip=0x500 if deny else None,stop=5,diag=(13,0,0)if deny else(6,0,0))
                sector=bytes.fromhex(raw).ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,rom,9));want_ram=bytearray(cold)
                for at,val in changes.items():want_ram[at:at+len(val)]=val
                g=run(blob,sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=16000000);row=dict(name=name,PASS=False,expected=want,actual=g['state'],report=g['report']);rows.append(row);save()
                assert g['state']==want and g['effective_RAM']==want_ram and g['screen']==want_ram[0xb8000:0xbc000]
                assert g['postBIOS_control']==dict(portB=0x74 if port==0x61 and not deny else 0x40,PIT0_low=0,PIT0_phase=0,PIT0_reload=0)
                assert g['stop']==meta['stop']and g['pending']==0 and g['ISR']==0 and g['shadow']==0
                assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
                row['PASS']=True;save();print('PASS cold V86bitmap/PG/fullCPU/RAM',name,flush=True)
    save(True)


if __name__=='__main__':main()
