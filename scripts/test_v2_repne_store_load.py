"""Literal F2 STOS/LODS count-only execution, not a silicon witness.

Original PRM17-139..141 operation and numbered prose check ZF only for
CMPS/SCAS. The opcode table omits F2 STOS/LODS, as it omits admitted F2 MOVS.
This source qualification does not change comparison-string ZF precedence.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,os,re,struct,subprocess
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_bios_post import initial
from test_v2_core import literal,repeat_cases
from test_v2_floppy_media import owned_removable_firmware
from v2_v86_execution_cases import BASE
from v2_v86_interrupt_cases import make


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only')
    a=p.parse_args();a.out.mkdir(exist_ok=False)
    H=lambda b:hashlib.sha256(b).hexdigest()
    pins={str(q):H(q.read_bytes())for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_core.py',ROOT/'scripts/v2_v86_interrupt_cases.py',ROOT/'src/v2/repeat.inc')}
    record=dict(PID=os.getpid(),complete=False,scope=__doc__,pins=pins,cases=[],outer_seconds=180)
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    def build(src,dest):
        with dest.with_suffix('.stdout').open('xb')as out,dest.with_suffix('.stderr').open('xb')as err:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(dest),str(src)],cwd=ROOT,stdout=out,stderr=err)
            row=dict(PID=child.pid);record.setdefault('builds',[]).append(row);save()
            row.update(numeric_wait=child.wait(timeout=10),forced=False);save();assert row['numeric_wait']==0
    def check(name,sector,cold,wanted,expected,stop=1):
        if a.only and name!=a.only:return
        assert time.monotonic()-START<170
        row=dict(name=name,PASS=False,expected=expected,expected_RAM_SHA256=H(wanted));record['cases'].append(row);save()
        g=run(a.exe.read_bytes(),sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=32000000)
        row.update(actual=g['state'],stop=g['stop'],exit_code=g['exit_code'],pending=g['pending'],ISR=g['ISR'],shadow=g['shadow']);save()
        for n in ('effective_RAM','scratch'):(a.out/(name+'-'+n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
        assert g['state']==expected,(name,g['state'],expected)
        assert g['effective_RAM']==wanted,(name,'full RAM',[(hex(i),x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],wanted))if x!=y][:16])
        assert g['scratch']==bytes(8388608)and g['screen']==wanted[0xb8000:0xbc000]
        assert g['native_completed']and g['stop']==stop and g['exit_code']==(0 if stop==1 else 2)
        assert not g['handles']and not g['allocations']and not g['scratch_exists']
        assert g['INT24_restored']and g['INT09_restored']and g['outer_DTA_restored']
        row['PASS']=True;save();print('PASS',name,flush=True)
    save()
    try:
        real=[]
        for name,hexcode,e,changes in repeat_cases():
            if not name.startswith(('REP-STOSW','REP-LODSD','REP-DF1-STOSB','REP-matrix-STOS','REP-matrix-LODS')):continue
            code,n=re.subn(b'\xf3(?=(?:\x66|\x67|\x26|\x2e|\x36|\x3e|\x64|\x65)*[\xaa-\xad])',b'\xf2',bytes.fromhex(hexcode),count=1);assert n==1,name
            real.append((name,code,e,changes))
        # Entry ZF=1 and CF=1 must not shorten either primitive. Neighbours,
        # high halves and deliberately unused index registers are literal.
        for family,op in (('STOS',0xaa),('LODS',0xac)):
            for width in (1,2,4):
                for address32 in (False,True):
                    for df in (0,1):
                        flags=0x43|(df<<10);base=0x2000;at=base+(2*width if df else 0)
                        def store(at,value,w):return ('c606'if w==1 else 'c706'if w==2 else '66c706')+at.to_bytes(2,'little').hex()+(value&((1<<(8*w))-1)).to_bytes(w,'little').hex()
                        ins=['fa',store(base-1,0x5a,1),store(base+3*width,0x5a,1)]
                        ins += [store(base+i*width,0x88776655,width)for i in range(3)]
                        ins += ['66b844332211','66b903000000'if address32 else'66b90300feca','66beffffffff','66bfffffffff']
                        index=7 if family=='STOS'else 6
                        ins+=['66'+bytes([0xb8+index]).hex()+(at if address32 else 0x77880000|at).to_bytes(4,'little').hex(), '68'+flags.to_bytes(2,'little').hex(),'9d',('67'if address32 else'')+'f2'+('66'if width==4 else'')+bytes([op+(width!=1)]).hex(),'f4']
                        code=bytes.fromhex(''.join(ins));mask=(1<<(width*8))-1;seed=(0x88776655&mask).to_bytes(width,'little')*3
                        changes={base:seed,base-1:b'Z',base+3*width:b'Z',0x7bfe:flags.to_bytes(2,'little')}
                        regs=[0x11223344,0 if address32 else 0xcafe0000,0,0,0x7c00,0,0xffffffff,0xffffffff]
                        regs[index]=((at+(-3 if df else 3)*width)&0xffffffff)if address32 else 0x77880000|((at+(-3 if df else 3)*width)&65535)
                        if family=='STOS':changes[base]=(regs[0]&mask).to_bytes(width,'little')*3
                        else:regs[0]=(regs[0]&(~mask&0xffffffff))|(0x88776655&mask)
                        real.append((f'ZF1-{family}-w{width}-a{32 if address32 else 16}-DF{df}',code,literal(regs,ip=0x7c00+len(code),flags=flags,retired=len(ins)),changes))
        for family,opcode in (('STOS',0xaa),('LODS',0xac)):
            for wide in (False,True):
                code=bytes.fromhex('fa66b9'+('00000000'if wide else'0000feca')+'66beffffffff66bfffffffffb8ffff8ed88ec0'+('67'if wide else'')+'f2'+bytes([opcode]).hex()+'f4')
                e=literal([65535,0 if wide else 0xcafe0000,0,0,0x7c00,0,0xffffffff,0xffffffff],ip=0x7c00+len(code),retired=9)
                for seg in (0,3):e['segments'][seg]=65535;e['bases'][seg]=0xffff0
                real.append((f'zero-{family}-a{32 if wide else 16}',code,e,{}))
        for alias in (False,True):
            ins=['fa']+(['b80001','8ec0']if alias else[])+['b89090']
            # Patch the immediate to point at the instruction's own F2 byte.
            before=bytes.fromhex(''.join(ins));at=0x7c00+len(before)+6
            ins+=['bf'+(at-(0x1000 if alias else 0)).to_bytes(2,'little').hex(),'b90200','f2aa','f4']
            code=bytes.fromhex(''.join(ins));regs=[0x9090,0,0,0,0x7c00,0,0,at+2-(0x1000 if alias else 0)]
            e=literal(regs,ip=0x7c00+len(code),retired=len(ins))
            if alias:e['segments'][0]=0x100;e['bases'][0]=0x1000
            real.append(('code-physical-alias'if alias else'code-self-write',code,e,{at:b'\x90\x90'}))
        for name,code,e,changes in real:
            sector=code.ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));wanted=bytearray(cold)
            for at,value in changes.items():wanted[at:at+len(value)]=value
            check(name,sector,cold,wanted,e)
        # This admission must not turn an unadmitted string-I/O prefix into
        # a device access or fabricate an architectural exception.
        sector=bytes.fromhex('faf26cf4').ljust(510,b'\0')+b'\x55\xaa'
        cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9))
        check('F2-INS-still-closed',sector,cold,bytearray(cold),literal(ip=0x7c01,retired=1),stop=2)
        for pg in (False,True):
            for family,op in (('STOS',0xaa),('LODS',0xac)):
                for width in (1,2,4):
                    for df in (0,1):
                        name=f'VM-PG{int(pg)}-{family}-w{width}-DF{df}'
                        if a.only and name!=a.only:continue
                        flags=0x23043|(df<<10);regs=BASE.copy();regs[1]=(regs[1]&0xffff0000)|3
                        regs[6]=(regs[6]&0xffff0000)|0x1100;regs[7]=(regs[7]&0xffff0000)|0x2100
                        index=7 if family=='STOS'else 6
                        regs[index]+=2*width if df else 0
                        insn='f2'+('66'if width==4 else'')+bytes([op+(width!=1)]).hex()+'cd21'
                        entries={0xa004:0x1007,0xa008:0x2007}if pg else{}
                        source=bytes(range(1,13))
                        prep=[f'mov dword [{0x1100+i}],{int.from_bytes(source[i:i+4],"little")}'for i in (0,4,8)]
                        _,hexcode,e,changes,_,meta=make(name,build,a.out,literal,flags=flags,initial_regs=regs,regs=regs,selectors=[0]*6,insn=insn,pg=pg,entries=entries,prep_extra=prep)
                        sector=bytes.fromhex(hexcode)+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9))
                        wanted=bytearray(cold);wanted[0x1100:0x110c]=source
                        final=regs.copy();final[1]&=0xffff0000;final[4]=0x6fdc
                        final[index]=(regs[index]&0xffff0000)|((regs[index]+(-3 if df else 3)*width)&65535)
                        if family=='STOS':wanted[0x2100:0x2100+3*width]=(regs[0]&((1<<(8*width))-1)).to_bytes(width,'little')*3
                        else:final[0]=(regs[0]&(~((1<<(8*width))-1)&0xffffffff))|int.from_bytes(source[(0 if df else 2*width):(0 if df else 2*width)+width],'little')
                        e['registers']=final;e['retired']+=1
                        frame_at=0x30fdc if pg else 0x6fdc
                        for at in range(frame_at,frame_at+36):changes.pop(at,None)
                        changes[frame_at]=struct.pack('<9I',0x500+len(bytes.fromhex(insn)),0,flags,regs[4],0,0,0,0,0)
                        if pg:
                            for at in entries:changes[at]=struct.pack('<I',entries[at]|(0x60 if family=='STOS'and at==0xa008 else 0x20 if family=='LODS'and at==0xa004 else 0))
                        for at,value in changes.items():wanted[at:at+len(value)]=value
                        check(name,sector,cold,wanted,e)
        record['complete']=True
    except BaseException as error:record['error']=repr(error);raise
    finally:record.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==v for q,v in pins.items()));save()


if __name__=='__main__':main()
