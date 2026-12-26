"""Literal passive-clock reconciliation controls; no VM or guest execution.

The outer mode3 phase remains ambiguous by half a period. These controls prove
the declared interval/debt policy, not exact hardware phase or the native cause.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,struct,subprocess
from pathlib import Path
from common import ROOT
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_INTR,UC_HOOK_INSN
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    assert not a.out.exists();a.out.mkdir()
    names=('v2_pit_source_reset v2_pit_source_stamp v2_pit_source_tick '
           'v2_pit_source_phase v2_pit_source_mod v2_pit_source_half '
           'v2_pit_source_valid v2_pit_source_reason v2_pit_source_deferred '
           'v2_pit_source_defer_run v2_pit_source_host_flags v2_stop v2_native_error pending ISR '
           'v2_pit_sync v2_pit_bus_reset v2_pit_phase v2_pit_output '
           'v2_clock_due v2_clock_covered').split()
    includes=[ROOT/'src/v2'/n for n in ('pit_counter.inc','pit_bus.inc','pit_speaker.inc')]+[a.source.resolve()]
    pins={str(f):hashlib.sha256(f.read_bytes()).hexdigest()for f in [Path(__file__),*includes]}
    asm='cpu 8086\nbits 16\norg 100h\nV2_EVENT_FRONTIER equ 4\nV2_FRONTIER equ 2\n'
    asm+=''.join('%include "'+f.as_posix()+'"\n'for f in includes)
    asm+='''section .text
v2_clock_native:xor ax,ax
int 1ah
ret
v2_queue_irq:mov byte[pending],1
ret
section .data
db "PITDEFER"
dw '''+','.join(names)+'''
section .bss
v2_clock_previous resd 1
v2_clock_due resd 1
v2_clock_covered resb 1
v2_clock_pending equ pending
v2_native_error resw 1
v2_stop resw 1
pending resb 1
ISR resb 1
v2_io_output_value resb 1
v2_portB resb 1
'''
    src=a.out/'literal.asm';binary=a.out/'literal.bin';src.write_text(asm)
    result=dict(complete=False,cases=[],source_pins=pins,scope=__doc__,seconds_bound=60)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    save()
    try:
        c=subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(binary)],capture_output=True,timeout=10)
        result['assembly']=dict(wait=c.returncode,stdout_bytes=len(c.stdout),stderr=c.stderr.decode(errors='replace'));save();assert c.returncode==0
        raw=binary.read_bytes();sym=dict(zip(names,struct.unpack_from('<'+str(len(names))+'H',raw,raw.index(b'PITDEFER')+8)))
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(0x100,raw)
        selected=[None];reads=[];io=[]
        def put(n,v,w=1):u.mem_write(sym[n],v.to_bytes(w,'little'))
        def get(n,w=1):return int.from_bytes(u.mem_read(sym[n],w),'little')
        def intr(machine,number,_):
            assert number==0x1a and machine.reg_read(UC_X86_REG_AX)==0
            tick=selected[0][0];machine.reg_write(UC_X86_REG_CX,tick>>16);machine.reg_write(UC_X86_REG_DX,tick&65535);machine.reg_write(UC_X86_REG_BP,0xdead)
        def out(machine,port,width,value,_):
            assert(port,width,value)==(0x43,1,0);io.append(('latch',));counter=selected[0][1];reads[:]=[counter&255,counter>>8]
        def inp(machine,port,width,_):
            assert(port,width)==(0x40,1)and reads;io.append(('read',));return reads.pop(0)
        u.hook_add(UC_HOOK_INTR,intr);u.hook_add(UC_HOOK_INSN,out,None,1,0,UC_X86_INS_OUT);u.hook_add(UC_HOOK_INSN,inp,None,1,0,UC_X86_INS_IN)
        def call(name):
            assert time.monotonic()-START<60
            for reg,value in ((UC_X86_REG_CS,0),(UC_X86_REG_DS,0),(UC_X86_REG_SS,0),(UC_X86_REG_SP,0xffee),(UC_X86_REG_BP,0xabcd),(UC_X86_REG_EFLAGS,0x602)):u.reg_write(reg,value)
            u.mem_write(0xffee,b'\xf0\xff');u.emu_start(sym[name],0xfff0,count=4000)
            assert u.reg_read(UC_X86_REG_IP)==0xfff0 and u.reg_read(UC_X86_REG_BP)==0xabcd
            assert u.reg_read(UC_X86_REG_EFLAGS)&0x200
            return u.reg_read(UC_X86_REG_AX)|(u.reg_read(UC_X86_REG_DX)<<16),bool(u.reg_read(UC_X86_REG_EFLAGS)&1)
        stamp_fields=(('v2_pit_source_tick',4),('v2_pit_source_phase',2),('v2_pit_source_mod',2),('v2_pit_source_half',1),('v2_pit_source_valid',1))
        def stamp():return tuple(get(n,w)for n,w in stamp_fields)
        def reset():
            call('v2_pit_source_reset');call('v2_pit_bus_reset');put('pending',1);put('ISR',0xa5);put('v2_clock_due',7,4);put('v2_clock_covered',1)
            put('v2_stop',0,2);put('v2_native_error',0,2)
        def sample(tick,counter,delta,phase,reason=0,closed=False,held=False,method='v2_pit_source_stamp'):
            selected[0]=(tick,counter);before=stamp();state=tuple(get(n,w)for n,w in(('pending',1),('ISR',1),('v2_clock_due',4),('v2_clock_covered',1)))
            elapsed,carry=call(method);row=dict(tick=tick,counter=counter,delta=elapsed,reason=get('v2_pit_source_reason'),carry=carry,held=held,PASS=False);result['cases'].append(row);save()
            assert carry==closed and get('v2_pit_source_reason')==reason,row
            assert get('v2_pit_source_host_flags',2)&0x600==0x600,'Actual outer IF/DF diagnostic remains retained'
            if method=='v2_pit_source_stamp':assert elapsed==delta or closed,row
            assert get('v2_pit_source_phase',2)==phase,row
            if held or closed:assert stamp()==before,'No fabricated timestamp or discarded debt'
            if method=='v2_pit_source_stamp' or held:assert tuple(get(n,w)for n,w in(('pending',1),('ISR',1),('v2_clock_due',4),('v2_clock_covered',1)))==state
            assert get('v2_stop',2)==(4 if closed else 0)and get('v2_native_error',2)==(0xfe07 if closed else 0)
            row['PASS']=True;save()
            return elapsed
        # Literal full-period progress:32760 ->32778 ->65528 -> ambiguous
        # 65546. Retaining65528 makes the next accepted65556 delta28,not10.
        reset();sample(100,16,0,32760);sample(100,65516,18,32778);sample(100,16,32750,65528)
        sample(100,65516,0,65528,reason=4,held=True);assert get('v2_pit_source_deferred',4)==1
        sample(100,65506,0,65528,reason=4,held=True);sample(101,65496,28,20)
        assert get('v2_pit_source_defer_run',2)==0 and get('v2_pit_source_deferred',4)==2
        # Same reconciliation over the BIOS midnight boundary.
        reset();sample(0x1800af,16,0,32760);sample(0x1800af,65516,18,32778);sample(0x1800af,16,32750,65528)
        sample(0x1800af,65516,0,65528,reason=4,held=True);sample(0,65496,28,20)
        # Establish half1,then a coarse advance with an earlier modulo phase.
        reset();sample(100,16,0,32760);sample(100,65516,18,32778)
        sample(101,65526,32763,5)
        # Run through the actual counter and edge-credit caller too. The
        # deferred interval crosses a rising edge; it must be paid once at
        # reconciliation,not discarded or credited during the held sample.
        reset()
        for tick,counter,phase,want_phase,want_output,want_due,reason in (
                (100,0,0,0,1,7,0),
                (100,16,32760,32760,1,7,0),
                (100,65516,32778,10,0,7,0),
                (100,16,65528,32760,0,7,0),
                (100,65516,65528,32760,0,7,4),
                (101,65496,20,20,1,8,0),
                (101,65496,20,20,1,8,0)):
            sample(tick,counter,0,phase,reason=reason,held=bool(reason),method='v2_pit_sync')
            assert(get('v2_pit_phase',2),get('v2_pit_output'),get('v2_clock_due',4))==(want_phase,want_output,want_due)
            assert get('pending')==1 and get('ISR')==0xa5 and get('v2_clock_covered')==1
        # Strict source failures retain the old boundary. No source acceptance
        # is invented for odd counts,invalid day or a >65535-tick gap.
        for tick,counter,reason in ((100,65535,1),(0x1800b0,0,2),(100+65536,0,3)):
            reset();sample(100,0,0,0);sample(tick,counter,0,0,reason=reason,closed=True)
        # Repeated ambiguity remains bounded in sample counts,not wall time.
        reset();sample(100,16,0,32760);sample(100,65516,18,32778);sample(100,16,32750,65528)
        for i in range(256):sample(100,65516,0,65528,reason=6 if i==255 else 4,closed=i==255,held=True)
        assert get('v2_pit_source_deferred',4)==256 and get('v2_pit_source_defer_run',2)==256
        assert len(io)==len(result['cases'])*3 and not reads
        result['complete']=True;print('PASS',len(result['cases']),'literal source samples;held debt/midnight/pending/strict failures/bounded unavailable source')
    finally:
        result.update(seconds=time.monotonic()-START,source_bookends=all(hashlib.sha256(Path(k).read_bytes()).hexdigest()==v for k,v in pins.items()));save()


if __name__=='__main__':main()
