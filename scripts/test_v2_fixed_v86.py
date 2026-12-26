"""Cold fixed-disk integration of literal guest monitor/reflection/page oracles."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,subprocess
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware as owned_firmware
from test_bios_post import initial
from v2_v86_disk_cases import cases,DATA

def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    rows=[];result=dict(complete=False,scope=__doc__,cases=rows,original_bound=120)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    def build(source,target):
        assert time.monotonic()-START<120
        with target.with_suffix('.stdout').open('xb')as stdout,target.with_suffix('.stderr').open('xb')as stderr:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(target),str(source)],stdout=stdout,stderr=stderr,cwd=ROOT)
            receipt=dict(PID=child.pid);result.setdefault('builds',[]).append(receipt);save()
            receipt.update(numeric_wait=child.wait(timeout=10),forced=False,EOF=True);save();assert receipt['numeric_wait']==0
    save()
    try:
        for name,hexcode,expected,changes,extra,m in cases(build,a.out,literal,fixed_drive=True):
            if name not in('VM-int-disk-identity','VM-int-disk-noncontiguous','VM-int-disk-shadow','VM-int-disk-readonly'):continue
            if name.endswith('readonly'):
                expected['cr2']=0x800  # First protected byte of the disk buffer.
            code=bytes.fromhex(hexcode).ljust(510,b'\0')+b'\x55\xaa';image=bytearray(code+bytes(737280-512))
            for at,raw in extra.items():image[at:at+len(raw)]=raw
            image=bytes(image);cold=owned_firmware(initial(code,a.rom.read_bytes(),9));cold[0x475]=1;ram=bytearray(cold)
            for at,raw in changes.items():ram[at:at+len(raw)]=raw
            disk=bytes(512)+DATA+bytes(1048576-1024);cfg=b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n'
            g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=30,native_guard=64000000,extra_files={'XT386.CFG':cfg,'FIXED.IMG':disk},writable_files=('FIXED.IMG',))
            row=dict(name=name,PASS=False,expected=expected,actual={k:g[k]for k in('state','stop','native_error','pending','ISR','shadow','protected_diagnostic','system','paging','file_io')});rows.append(row);save()
            for n in('effective_RAM','scratch'):(a.out/(name+'-'+n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
            assert g['state']==expected,(name,g['state'],expected)
            assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000],name
            # A write to a present read-only user page sets P, W and U.
            # Other cases end on the explicit UD2 after the transfer.
            vector,error=(14,7) if name.endswith('readonly') else (6,0)
            assert g['protected_diagnostic']==dict(vector=vector,error=error,reason=0)
            assert g['stop']==5 and g['native_error']==0 and g['native_completed']and g['exit_code']==2
            assert g['extra_files']=={'XT386.CFG':cfg,'FIXED.IMG':disk}
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            assert g['pending']==g['ISR']==g['shadow']==0
            if name.endswith('readonly'):assert g['file_io']['FIXED.IMG']['read']==0
            row['PASS']=True;save();print('PASS cold fixed V86',name,flush=True)
        assert len(rows)==4;result['complete']=True
    except BaseException as e:result['error']=repr(e);raise
    finally:result['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
