"""Cold literal MOV-DR invalid-operand and V86 privilege frames.

These are guest-owned handlers and complete CPU/RAM equations. They do not
claim breakpoint scheduling, ICE386, or correctness of a modern debug model.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from test_v2_ud import make as ud_case
from v2_v86_interrupt_cases import make as vm_case
from v2_v86_execution_cases import BASE
from v2_harness import run


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    rows=[];d=dict(complete=False,EXE=hashlib.sha256(a.exe.read_bytes()).hexdigest(),cases=rows)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    def build(src,dst):subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    cases=[]
    # Memory operands and DR4/5 are invalid original386 operands, not reads of
    # a memory source and not later-CPU DR aliases. The handler checks first IP.
    for op in ('0f2100','0f2300','0f21e0','0f23e0','660f21e8','670f23e8'):
        for pm in (False,True):
            name,raw,e,changes=ud_case(a.out,bytes.fromhex(op),mode='protected'if pm else'real')
            cases.append((name,raw,e,changes,6))
    for op in ('0f21f0','0f23f0','660f21c0','670f23d8'):
        for pg,flags in ((False,0x23002),(True,0x33002)):
            name,code,e,changes,extra,m=vm_case('MOVDR-'+op+('-PG-RF1'if pg else''),build,a.out,literal,
                vector=13,insn=op,gate=0x8e,pg=pg,flags=flags)
            e['retired']-=1;e['registers'][4]-=4
            frame=[0,0x500,0,flags|0x10000,BASE[4],0x2000,0x1111,0x3000,0x4000,0x5000]
            for i,v in enumerate(struct.pack('<10I',*frame)):
                at=0x7000-40+i
                if pg:at=(0x30000 if at>>12==6 else at&~4095)|(at&4095)
                changes[at]=bytes([v])
            cases.append((name,bytes.fromhex(code)+b'\x55\xaa',e,changes,13))
    try:
        for name,raw,want,changes,vector in cases:
            assert time.monotonic()-START<180
            cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18));ram=bytearray(cold)
            for at,v in changes.items():ram[at:at+len(v)]=v
            g=run(a.exe.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=10000000)
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,report=g['report'],delivery=g['GP_delivery']);rows.append(row);save()
            assert g['state']==want and row['RAM_equal'],(name,want,g['state'],row['RAM_equal'])
            assert g['debug_registers']=={str(n):0 for n in(0,1,2,3,6,7)},'Rejected MOV must not publish debug state'
            if vector==13 or name.startswith('protected'):
                assert g['GP_delivery']['primary_vector']==vector and not g['GP_delivery']['primary_error']
            assert g['native_completed']and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
        d['complete']=True;print('PASS',len(rows),'literal MOV DR fault frames',flush=True)
    except BaseException as error:d['error']=repr(error);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
