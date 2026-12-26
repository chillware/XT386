"""Cold literal product-family regression and direct-lane unsigned32 aliases.

Equations are independent Python integer products. No timing/CPU emulation in
Python; native8086 interpreter executes all instructions, full8MiB compared.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,fnmatch,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal,multiply_cases
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from v2_code_map import code_symbols
from build_v2 import layout
from unicorn import UC_HOOK_CODE


def cases():
    rows=list(multiply_cases())
    for source in range(8):
        for left,right in ((0,0xffffffff),(1,0xffffffff),(0xffffffff,0xffffffff),(0x80000000,2),(0x12345678,0x11223344)):
            regs=[left,0x11223344,0x55667788,0x99aabbcc,0x17000,0x12345678,0xabcdef01,0x88776655]
            regs[source]=right;old=regs.copy();product=old[0]*old[source]
            chunks=[bytes.fromhex('fa68d7089d')]+[bytes([0x66,0xb8+n])+struct.pack('<I',v)for n,v in enumerate(regs)]
            chunks +=[bytes([0x66,0xf7,0xe0+source]),bytes.fromhex('f4')]
            code=b''.join(chunks);regs[0]=product&0xffffffff;regs[2]=product>>32
            flags=0x8d7&~0x801 | (0x801 if product>>32 else 0)
            rows.append((f'direct-MUL32-source-{source}-{left:x}-{right:x}',code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=13),{0x7bfe:bytes.fromhex('d708')}))
    return rows


def contexts(out):
    from v2_v86_execution_cases import make,BASE
    rows=[]
    def build(src,dst):
        subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    for pg in (False,True):
        for iopl in (0,3):
            for source in (0,2,3,4):
                regs=BASE.copy();regs[0]=3;product=regs[0]*regs[source]
                regs[0]=product&0xffffffff;regs[2]=product>>32
                start=0x20002|(iopl<<12);flags=start|(0x801 if product>>32 else 0)
                name=f'context-VM-PG{int(pg)}-IOPL{iopl}-source{source}'
                row=make(name,['mov eax,3','mul '+('eax','ecx','edx','ebx','esp','ebp','esi','edi')[source]],regs,flags,literal,build,out,pg=pg,vm_flags=start,terminal='db 0fh,0ach')
                rows.append(row[:4])
    return rows


def main():
    p=argparse.ArgumentParser()
    for k in ('exe','rom','out'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--expect-direct',action='store_true',help='Require actual new completed direct MUL site for the40all-register questions')
    p.add_argument('--only',help='Explicit named/glob-selected scope,not the entire family')
    p.add_argument('--contexts',action='store_true',help='Sixteen literal paged/nonpaged VM/IOPL/source-alias cases,not the real-only family')
    a=p.parse_args();a.out.mkdir(exist_ok=False);rows=[];d=dict(complete=False,EXE=hashlib.sha256(a.exe.read_bytes()).hexdigest(),scope=__doc__,cases=rows)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    try:
        for name,hexcode,want,changes in (contexts(a.out) if a.contexts else cases()):
            if a.only and not fnmatch.fnmatchcase(name,a.only):continue
            assert time.monotonic()-START<180
            sector=bytes.fromhex(hexcode).ljust(510,b'\0')+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),18));ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            hits=[0];installed=[False]
            def observe(u,pc,size,m):
                if installed[0]or not a.expect_direct:return
                installed[0]=True
                names=code_symbols(a.exe.with_name('native.map').read_text(),m)
                at=0x10100+names['v2_tight_dword_multiply.flags']['PC']
                def completed(*args):hits[0]+=1
                u.hook_add(UC_HOOK_CODE,completed,None,at,at)
            g=run(a.exe.read_bytes(),sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=16000000,observer=observe if a.expect_direct else None,observer_points=('step',))
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,report=g['report']);rows.append(row);save()
            assert g['state']==want and row['RAM_equal'],row
            if a.expect_direct:
                row['actual_direct_MUL_completions']=hits[0];save()
                if name.startswith('direct-MUL32-')or a.contexts:assert hits[0]==1
            assert g['scratch']==bytes(8388608) and g['native_completed']and g['exit_code']==(2 if a.contexts else 0) and g['stop']==(2 if a.contexts else 1) and not g['handles']and not g['allocations']and not g['scratch_exists']and g['pending']==g['ISR']==g['shadow']==0 and g['input_unchanged']and g['INT09_restored']and g['INT24_restored']
            row['PASS']=True;save()
        d['complete']=True;print('PASS',len(rows),'cold product-family CPU/fullRAM literals',flush=True)
    except BaseException as error:d['error']=repr(error);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
