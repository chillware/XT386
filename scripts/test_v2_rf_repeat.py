"""Cold public RF repeated-string literal CPU/full-RAM tests; no guest patch."""
import time
START=time.monotonic()
import argparse
import gzip
import hashlib
import json
import os
import struct
import subprocess
from pathlib import Path
from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from v2_v86_execution_cases import BASE
from v2_v86_interrupt_cases import make


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True);p.add_argument('--only')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    H=lambda b:hashlib.sha256(b).hexdigest()
    pins={str(q):H(q.read_bytes())for q in (a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/v2_v86_interrupt_cases.py',*sorted((ROOT/'src/v2').glob('*.inc')))}
    record=dict(PID=os.getpid(),complete=False,source_pins=pins,cases=[],outer_seconds=180,guest_seconds=10)
    (a.out/'executing-test.py').write_bytes(Path(__file__).read_bytes())
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    def build(src,dest):
        argv=[str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(dest),str(src)]
        with dest.with_suffix('.stdout').open('xb')as out,dest.with_suffix('.stderr').open('xb')as err:
            child=subprocess.Popen(argv,cwd=ROOT,stdout=out,stderr=err)
            r=dict(PID=child.pid,argv=argv);record.setdefault('builds',[]).append(r);save()
            r.update(numeric_wait=child.wait(timeout=10),forced=False);save();assert r['numeric_wait']==0
    save()
    try:
        configs=[(f'{"PG"if pg else"physical"}-RF{rf}-w{width}-DF{df}',pg,rf,width,df,3,'movs')for pg in(False,True)for rf in(0,1)for width in(1,2,4)for df in(0,1)]
        configs += [('zero',True,1,2,0,0,'movs'),('compare',True,1,1,0,3,'cmps'),('overlap',True,1,1,0,3,'overlap'),('noncontiguous',True,1,2,0,3,'noncontiguous'),('partial-limit',False,1,2,0,2,'limit')]
        for name,pg,rf,width,df,count,kind in configs:
            if a.only and name!=a.only:continue
            assert time.monotonic()-START<165
            source=bytes(range(1,13))+bytes(4);dest=bytes([1,9,3])+bytes(13)
            si=0x1100+(count-1)*width if df and count else 0x1100
            if kind=='limit':si=0xfffd
            di=0x2100+(count-1)*width if df and count else(0x1101 if kind=='overlap'else 0x2100)
            flags=0x23002|(rf<<16)|(df<<10)
            prefix='66'if width==4 else'';opcode='a6'if kind=='cmps'else('a4'if width==1 else'a5')
            insn='f3'+prefix+opcode+'cd21'
            if kind=='limit':insn='f3a5'
            regs=BASE.copy();regs[1]=(regs[1]&0xffff0000)|count;regs[6]=(regs[6]&0xffff0000)|si;regs[7]=(regs[7]&0xffff0000)|di
            entries={0xa004:0x1007,0xa008:0x2007}if pg else{}
            if kind=='noncontiguous':entries[0xa008]=0x32007
            prep=[f'mov dword [{at+i}],{int.from_bytes(data[i:i+4],"little")}'for at,data in((0x1100,source),(0x2100,dest))for i in(0,4,8,12)if any(data[i:i+4])]
            if kind=='limit':prep+=['mov word [0fffdh],2211h']
            item=make('RF-'+name,build,a.out,literal,flags=flags,initial_regs=regs,regs=regs,selectors=[0]*6,insn=insn,pg=pg,entries=entries,prep_extra=prep,vector=13 if kind=='limit'else 0x21)
            _,code,expected,changes,_,meta=item;sector=bytes.fromhex(code)+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9))
            srcphys=0x1100;dstphys=0x2100
            cold[srcphys:srcphys+16]=source;cold[dstphys:dstphys+16]=dest
            if kind=='limit':cold[0xfffd:0xffff]=bytes.fromhex('1122')
            wanted=bytearray(cold)
            done=2 if kind=='cmps'else(1 if kind=='limit'else count)
            for n in range(done):
                off=(-n if df else n)*width
                if kind!='cmps':
                    sp=si+off;dp=di+off
                    if kind=='noncontiguous':dp+=0x30000
                    wanted[dp:dp+width]=wanted[sp:sp+width]
            finalflags=(flags&~0x10000)if kind!='cmps'else 0x23097
            expected['EFLAGS']=finalflags&~0x34300;expected['retired']+=1
            expected['registers']=regs.copy();expected['registers'][4]=0x6fdc
            expected['registers'][1]=(regs[1]&0xffff0000)|(count-done)
            expected['registers'][6]=(regs[6]&0xffff0000)|((si+(-1 if df else 1)*width*done)&65535)
            expected['registers'][7]=(regs[7]&0xffff0000)|((di+(-1 if df else 1)*width*done)&65535)
            frame_at=0x30fdc if pg else 0x6fdc
            for at in range(frame_at,frame_at+36):changes.pop(at,None)
            changes[frame_at]=struct.pack('<9I',0x500+len(bytes.fromhex(insn)),0,finalflags,regs[4],0,0,0,0,0)
            if kind=='limit':
                expected['registers'][4]=0x6fd8;expected['retired']-=2
                changes.pop(frame_at);changes[0x6fd8]=struct.pack('<10I',0,0x500,0,flags,regs[4],0,0,0,0,0)
            if pg:
                changes[0xa004]=struct.pack('<I',entries[0xa004]|(0x20 if done else 0)|(0x40 if done and kind=='overlap'else 0))
                changes[0xa008]=struct.pack('<I',entries[0xa008]|(0x20 if done and kind!='overlap'else 0)|(0x40 if done and kind not in('overlap','cmps')else 0))
            for at,value in changes.items():wanted[at:at+len(value)]=value
            (a.out/(name+'-expected_RAM.gz')).write_bytes(gzip.compress(wanted,mtime=0))
            r=dict(name=name,complete=False,expected=expected,expected_RAM_SHA256=H(wanted));record['cases'].append(r);save()
            g=run(a.exe.read_bytes(),sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=32000000)
            r['actual']={k:g[k]for k in('state','stop','exit_code','native_completed','native_error','GP_delivery','pending','ISR','shadow')}
            for k in('effective_RAM','scratch','screen'):
                if g[k]is not None:(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            save();assert g['state']==expected,(name,g['state'],expected)
            assert g['effective_RAM']==wanted,(name,'full RAM',[(hex(i),x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],wanted))if x!=y][:24])
            assert g['scratch']==bytes(8388608),(name,'full backing')
            assert g['screen']==cold[0xb8000:0xbc000]
            assert g['native_completed']and g['stop']==1 and g['exit_code']==0 and g['GP_delivery']['count']==(1 if kind=='limit'else 0)
            if kind=='limit':assert g['GP_delivery']['primary_vector']==13 and g['GP_delivery']['primary_error']==0
            assert not g['handles']and not g['allocations']and not g['scratch_exists']
            assert g['INT24_restored']and g['INT09_restored']and g['outer_DTA_restored']
            r['complete']=True;save();print('PASS',name,flush=True)
        record['complete']=True
    except BaseException as e:record['error']=repr(e);raise
    finally:record.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==v for q,v in pins.items()));save()


if __name__=='__main__':main()
