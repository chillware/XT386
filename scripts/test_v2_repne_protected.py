"""Literal protected-user F2 STOS/LODS, including restartable partial #PF.

Uses the retained public CPL3/TSS/IDT fixture and its complete CPU/RAM oracle.
No original Windows code, guest patch, or implementation-derived endpoint.
"""
import time
START=time.monotonic()
import argparse,json,sys
from pathlib import Path
from v2_harness import run  # Load the existing local dependency path first.
import test_v2_protected_user as fixture


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.out.mkdir(exist_ok=False)
    cases={
        'F2-STOSB16':dict(code='bf0001b90300f2aacd30',steps=4,flags=0x246,live=0x46,registers={1:0x11220000,7:0x88770103},writes=((0x4100,'dddddd'),),data_AD=True),
        'F2-LODSW16':dict(code='be0001b90300f2adcd30',steps=4,flags=0x246,live=0x46,registers={0:0xaabb3333,1:0x11220000,6:0xabcd0106},seeds=((0x4100,0x1111),(0x4102,0x2222),(0x4104,0x3333)),final_entries={0xd010:0x34027}),
        'F2-STOSB32':dict(code='bf00010000b903000000f2aacd30',steps=4,flags=0x246,live=0x46,registers={1:0,7:0x103},writes=((0x4100,'dddddd'),),data_AD=True),
        'F2-LODSD32':dict(code='be00010000b903000000f2adcd30',steps=4,flags=0x246,live=0x46,registers={0:0x55556666,1:0,6:0x10c},seeds=((0x4100,0x2222),(0x4102,0x1111),(0x4104,0x4444),(0x4106,0x3333),(0x4108,0x6666),(0x410a,0x5555)),final_entries={0xd010:0x34027}),
        'F2-STOSW-partial-PF':dict(code='bffe0fb90200f2ab',steps=2,flags=0x246,live=0x46,fault=14,error=6,cr2=0x5000,fault_ip=0x106,data_limit=0x1fff,page_entries={0xd014:0xdead0198},final_entries={0xd010:0x34067},registers={1:0x11220001,7:0x88771000},writes=((0x4ffe,'ddcc'),)),
        'F2-LODSW-partial-PF':dict(code='befe0fb90200f2ad',steps=2,flags=0x246,live=0x46,fault=14,error=4,cr2=0x5000,fault_ip=0x106,data_limit=0x1fff,page_entries={0xd014:0xdead0198},final_entries={0xd010:0x34027},registers={0:0xaabbbbaa,1:0x11220001,6:0xabcd1000},seeds=((0x4ffe,0xbbaa),)),
    }
    fixture.CASES.update(cases)
    for n in ('F2-STOSB32','F2-LODSD32'):fixture.CODE32[n]={}
    record=dict(complete=False,cases=[],outer_seconds=120)
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    save()
    try:
        for name in cases:
            for pg in ((True,)if 'partial'in name else(False,True)):
                assert time.monotonic()-START<110
                out=a.out/(name+('-PG'if pg else'-physical'))
                sys.argv=[fixture.__file__,'--exe',str(a.exe),'--rom',str(a.rom),'--out',str(out),'--case',name]
                if pg:sys.argv.append('--paging')
                if name.endswith('32'):sys.argv.append('--user-code32')
                row=dict(name=name,paging=pg,PASS=False);record['cases'].append(row);save()
                fixture.main();row['PASS']=True;save()
        record['complete']=True
    except BaseException as error:record['error']=repr(error);raise
    finally:record['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
