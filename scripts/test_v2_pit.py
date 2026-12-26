"""Literal public timing-workload and outer stamp controls, not timing proof."""
import time
START=time.monotonic()
import argparse,hashlib,json,struct,subprocess
from pathlib import Path
from common import ROOT
from benchmark_v2_pit import FORMS,UNROLL,source,expected_retired,stamp,elapsed
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_bios_post import initial
from v2_harness import run
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_INTR,UC_HOOK_INSN
from unicorn.x86_const import *
H=lambda b:hashlib.sha256(b).hexdigest()


def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--expected-exe',default='226ac0240adf473f6c38710fdb5e4d2986ec55abf173317ef9712b6c5383eaf4',help='Explicit target pin')
    a=p.parse_args()
    assert not a.out.exists();a.out.mkdir();rows=[]
    exe=a.exe.read_bytes();rom=a.rom.read_bytes();assert len(a.expected_exe)==64 and H(exe)==a.expected_exe
    pins={str(f):H(f.read_bytes())for f in [a.exe,a.rom,Path(__file__),ROOT/'scripts/benchmark_v2_pit.py',ROOT/'src/guest/host_pit_stamp.asm']}
    result=dict(complete=False,question=__doc__,source_pins=pins,cases=rows,seconds_bound=120)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    def build(asm,out):
        c=subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(out),str(asm)],capture_output=True,timeout=10)
        assert c.returncode==0,c.stderr
    save()
    try:
        for i,form in enumerate(FORMS):
            name,op,count=form;n=2;reps=n*UNROLL
            asm=a.out/f'F{i:02d}.asm';target=a.out/f'F{i:02d}.sector';asm.write_text(source(form,n));build(asm,target)
            sector=target.read_bytes();end=sector.index(b'\xf4\xc3');image=sector+bytes(368640-512)
            cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold)
            ax=0x2000;data=0x5678;stack=None
            if name=='MOV-r16-imm':ax=0x1234
            elif name in ('MOV-r16-r16','MOV-r16-m16'):ax=0x1234
            elif name in ('ADD-r16-r16','INC-r16'):ax=(ax+reps)&65535
            elif name=='ADD-r16-m16':ax=(ax+reps*0x1234)&65535
            elif name in ('SUB-r16-r16','DEC-r16'):ax=(ax-reps)&65535
            elif name=='AND-r16-r16':ax&=0x1234
            elif name=='OR-r16-r16':ax|=0x1234
            elif name=='XOR-r16-r16':ax^=reps&1
            elif name=='SHL-r16-1':ax=(ax<<reps)&65535
            elif name in ('MOV-r8-imm','MOV-r8-m8'):ax=0x2034
            if name=='MOV-m16-r16':data=0x2000
            elif name=='ADD-m16-r16':data=(data+0x2000*reps)&65535
            elif name=='MOV-m16-imm':data=0x1234
            elif name=='INC-m16':data=(data+reps)&65535
            elif name=='MOV-m8-r8':data=0x5600
            if name in ('PUSH-POP-r16','PUSH-POP-sreg'):stack=0x2000
            elif name=='CALL-RET-near':stack=0x7c00+end-6
            ram[0x20100:0x20102]=struct.pack('<H',0x1234);ram[0x20200:0x20202]=struct.pack('<H',data)
            if stack is not None:ram[0x6ffe:0x7000]=struct.pack('<H',stack)
            expected=literal([ax,0,1,0x1234,0x7000,0,0x100,0x200],0x46,0x7c00+end+1,expected_retired(form,n))
            expected['segments']=[0x2000,0,0,0x2000,0,0];expected['bases']=[0x20000,0,0,0x20000,0,0]
            g=run(exe,image,initial_RAM=cold,host_clock=lambda:0,seconds=min(10,120-(time.monotonic()-START)),native_guard=4000000)
            row=dict(name=name,expected=expected,actual=g['state'],CPU_equal=g['state']==expected,RAM_equal=g['effective_RAM']==ram,backing_zero=g['scratch']==bytes(8388608),screen_equal=g['screen']==cold[0xb8000:0xbc000]);rows.append(row);save()
            assert row['CPU_equal']and row['RAM_equal']and row['backing_zero']and row['screen_equal'],row
            assert g['native_completed']and g['exit_code']==0 and g['pending']==g['ISR']==g['shadow']==0
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        target=a.out/'PITSTAMP.COM';build(ROOT/'src/guest/host_pit_stamp.asm',target)
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,0x20000);u.mem_write(0x100,target.read_bytes());u.mem_write(0x46c,struct.pack('<I',0x123456));u.reg_write(UC_X86_REG_SP,0xfffe);u.reg_write(UC_X86_REG_EFLAGS,0x202)
        reads=iter((0x34,0x12));io=[];output=[];exits=[]
        def inp(u,port,width,_):io.append(('in',port,width));assert port==0x40 and width==1;return next(reads)
        def out(u,port,width,value,_):io.append(('out',port,width,value));assert(port,width,value)==(0x43,1,0)
        def intr(u,number,_):
            assert number==0x21
            ax=u.reg_read(UC_X86_REG_AX)
            if ax>>8==0x40:
                assert u.reg_read(UC_X86_REG_BX)==1 and u.reg_read(UC_X86_REG_CX)==12
                output.append(bytes(u.mem_read(u.reg_read(UC_X86_REG_DS)*16+u.reg_read(UC_X86_REG_DX),12)));u.reg_write(UC_X86_REG_AX,12);u.reg_write(UC_X86_REG_EFLAGS,u.reg_read(UC_X86_REG_EFLAGS)&~1)
            else:assert ax==0x4c00;exits.append(0);u.emu_stop()
        u.hook_add(UC_HOOK_INSN,inp,None,1,0,UC_X86_INS_IN);u.hook_add(UC_HOOK_INSN,out,None,1,0,UC_X86_INS_OUT);u.hook_add(UC_HOOK_INTR,intr);u.emu_start(0x100,0x100+len(target.read_bytes()),count=200)
        assert output==[b'PIT0'+struct.pack('<IHH',0x123456,0x1234,0x202)]and exits==[0]and len(io)==3
        s0=b'PIT0'+struct.pack('<IHH',0x1800af,0x8000,0x202);s1=b'PIT0'+struct.pack('<IHH',1,0x4000,0x202)
        assert elapsed(s0,s1)['PIT_counts_estimate']==2*65536+0x2000
        assert stamp(output[0])['PIT0_latched_count']==0x1234
        result.update(complete=True,outer_stamp_literal_PASS=True,mode3_interval_midnight_PASS=True,PITSTAMP_SHA256=H(target.read_bytes()))
    finally:
        result.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()));save()
    print('PASS',len(rows),'cold literal CPU/fullRAM/cleanup forms;outerPIT stamp and rollover math')

if __name__=='__main__':main()
