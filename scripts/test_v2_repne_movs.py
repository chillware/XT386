"""Literal F2 MOVS expansion of the earlier monitor subset,not silicon proof.

Original386 REP17-139..141 operation/prose checks ZF only for CMPS/SCAS;
MOVS is a listed primitive. The opcode table lists F3 MOVS only:admission of
F2 uses the general operation/numbered rule,with that omission qualified.
V1's F2 MOVS stop is an intentional old subset,not a delivered architecturalUD.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,re,struct,subprocess
from pathlib import Path
from v2_harness import run
from test_v2_core import literal,owned_firmware,repeat_cases
from test_bios_post import initial
from common import ROOT
from v2_v86_execution_cases import BASE,make
from test_v2_floppy_media import owned_removable_firmware

def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    cases=[]
    for name,hexcode,e,changes in repeat_cases():
        if not name.startswith(('REP-MOVS','REP-matrix-MOVS','REP-address32-MOVSW','REP-zero-count','REP-address16-index-wrap','REP-code-self-write','REP-FS-restored','REP-fifteen-byte-prefix','REP-then-ordinary-LODS')):continue
        code,n=re.subn(b'\xf3+(?=(?:\x66|\x67|\x26|\x2e|\x36|\x3e|\x64|\x65)*[\xa4\xa5])',lambda m:b'\xf2'*len(m[0]),bytes.fromhex(hexcode),count=1);assert n==1,name
        cases.append((name,code,e,changes))
    code=bytes.fromhex('fa66b80102030466a30010be0210bf0220b90300fdf2a4f4')
    cases.append(('DF1',code,literal([0x04030201,0,0,0,0x7c00,0,0xfff,0x1fff],flags=0x402,ip=0x7c00+len(code),retired=9),{0x1000:bytes.fromhex('01020304'),0x2000:bytes.fromhex('010203')}))
    code=bytes.fromhex('fac70600104433be0010bf0020b902006842009df2a4f4')
    cases.append(('entry-ZF1',code,literal([0,0,0,0,0x7c00,0,0x1002,0x2002],flags=0x42,ip=0x7c00+len(code),retired=9),{0x1000:b'\x44\x33',0x2000:b'\x44\x33',0x7bfe:b'\x42\0'}))
    r=dict(complete=False,scope=__doc__,binary_SHA256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),cases=[],original_bound=120)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    def build(source,target):
        assert time.monotonic()-START<120
        with target.with_suffix('.stdout').open('xb')as stdout,target.with_suffix('.stderr').open('xb')as stderr:
            p=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(target),str(source)],cwd=ROOT,stdout=stdout,stderr=stderr)
            receipt=dict(PID=p.pid);r.setdefault('builds',[]).append(receipt);save()
            receipt.update(numeric_wait=p.wait(timeout=10),forced=False,EOF=True);save();assert receipt['numeric_wait']==0
    save()
    try:
        for name,code,expected,changes in cases:
            assert time.monotonic()-START<120
            sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512);cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));ram=bytearray(cold)
            for at,raw in changes.items():ram[at:at+len(raw)]=raw
            g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=15,native_guard=32000000)
            row=dict(name=name,PASS=False,expected=expected,actual=g['state'],stop=g['stop']);r['cases'].append(row)
            for n in('effective_RAM','scratch'):(a.out/(name+'-'+n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
            save();assert g['state']==expected,(name,g['state'],expected)
            assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
            assert g['native_completed']and g['exit_code']==0 and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save();print('PASS cold F2 MOVS',name,flush=True)
        for pg in(False,True):
            regs=BASE.copy();regs[0]=0x11223344;regs[1]=0x11220000;regs[6]=0xabcd1004;regs[7]=0x88772004
            body=['mov eax,11223344h','mov [1000h],eax','mov si,1000h','mov di,2000h','mov cx,4','repne movsb']
            name,hexcode,expected,changes,extra,m=make('F2-MOVS-'+str(pg),body,regs,0x23002,literal,build,a.out,pg=pg,touches=((1,True),(2,True)))
            changes[0x31000 if pg else 0x1000]=bytes.fromhex('44332211');changes[0x32000 if pg else 0x2000]=bytes.fromhex('44332211')
            sector=bytes.fromhex(hexcode).ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512);cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));ram=bytearray(cold)
            for at,raw in changes.items():ram[at:at+len(raw)]=raw
            g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=30,native_guard=64000000)
            row=dict(name=name,PASS=False,expected=expected,actual=g['state'],stop=g['stop']);r['cases'].append(row);save()
            for n in('effective_RAM','scratch'):(a.out/(name+'-'+n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
            assert g['state']==expected,(name,g['state'],expected)
            assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
            assert g['native_completed']and g['exit_code']==2 and g['stop']==5 and g['protected_diagnostic']==dict(vector=6,error=0,reason=0) and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save();print('PASS cold F2 MOVS',name,flush=True)
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
