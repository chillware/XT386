"""Cold literal MZ controls for the retained original-386 no-coprocessor policy.

PEREQ0 means no fabricated transfer/result. #NM uses an actual guest handler
and IRET, not a callback. Source conflict MP0/TS1 ESC and unsupported domains
remain explicit frontiers. Full RAM/FLAGS/high halves and cleanup are checked.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import literal,expect_real_fault
from test_v2_floppy_media import owned_removable_firmware as owned_firmware
from test_bios_post import initial

SHA=lambda b:hashlib.sha256(b).hexdigest()


def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--only',nargs='+');a=p.parse_args()
    due=START+120;a.out.mkdir(parents=True,exist_ok=False);exe=a.exe.read_bytes();rom=a.rom.read_bytes()
    files=[a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_core.py',*sorted((ROOT/'src/v2').glob('*'))]
    pins={str(f.resolve()):SHA(f.read_bytes())for f in files if f.is_file()};rows=[]
    def save(complete=False):(a.out/'result.json').write_text(json.dumps(dict(complete=complete,EXE=SHA(exe),cases=rows,source_pins=pins,source_bookends=all(SHA(Path(k).read_bytes())==v for k,v in pins.items()),seconds=time.monotonic()-START,qualification=__doc__),indent=2)+'\n')
    cases=[('FNINIT','dbe3',None,False,False),('FNSTCW-existing','d93e0020',None,False,True),('FNSTSW-existing','dd3e0020',None,False,True),('FNSTSW-AX','dfe0',None,False,False),('WAIT','9b',None,False,False)]
    cases += [(f'ESC-{op:02X}',f'{op:02x}c0',None,False,False)for op in range(0xd8,0xe0)]
    for name,code in [('EA16-none','d93f'),('EA16-d8','d97f12'),('EA16-d16','d9bf3412'),('EA32-SIB-nobase','67d93c25efbeadde'),('EA32-SIB-d8','67d97c2412'),('EA32-SIB-d32','67d9bc24efbeadde'),('EA32-direct','67d93defbeadde'),('operand32','66d93e0020'),('segment-prefix','26d93e0020'),('no-transfer-beyond-limit','d93effff')]:cases.append((name,code,None,False,False))
    for cr in (0x10,0x12,0x14,0x16,0x18,0x1a,0x1c,0x1e):cases.append((f'WAIT-CR{cr:02X}','9b',cr,(cr&0xa)==0xa,False))
    cases += [('EM','dbe3',0x14,True,False),('TS-MP','dde0',0x1a,True,False),('EM-first66','66dbe3',0x14,True,False),('EM-first67','67d93e0020',0x14,True,False),('EM-withTS','dbe3',0x1c,True,False),('NM-pending-retained','dbe3',0x14,True,False)]
    cases += [('TS-source-disagreement','dbe3',0x18,False,False),('LOCK-frontier','f0dbe3',None,False,False),('REP-frontier','f3dbe3',None,False,False),('TF-frontier','dbe3',None,False,False),('fetch-ModRM-limit','d9',None,False,False)]
    if a.only:
        cases=[c for c in cases if c[0]in a.only];assert len(cases)==len(a.only)
    for name,encoded,cr,nm,store in cases:
        assert time.monotonic()<due
        instruction=bytes.fromhex(encoded);ins=[b'\xfa',bytes.fromhex('66b8efbeadde')];regs=[0xdeadbeef,0,0,0,0x7c00,0,0,0]
        if name=='NM-pending-retained':ins += [bytes.fromhex('b98000'),b'\x90',bytes.fromhex('e2fd')]
        retired=len(ins)+(254 if name=='NM-pending-retained'else 0)
        if cr is not None:ins += [b'\x66\xb9'+struct.pack('<I',cr),bytes.fromhex('0f22c1')];regs[1]=cr;retired+=2
        if nm:ins += [bytes.fromhex('c7061c00007d'),bytes.fromhex('c7061e000000')];retired+=2
        if store:ins.append(bytes.fromhex('c70600203412'));retired+=1
        if name=='TF-frontier':ins += [bytes.fromhex('680201'),b'\x9d'];retired+=2
        if name=='fetch-ModRM-limit':ins += [bytes.fromhex('c606ffffd9'),bytes.fromhex('eaffff0000')];retired+=2
        prefix=b''.join(ins);fault_ip=0x7c00+len(prefix);code=prefix+instruction+b'\xf4'
        sector=bytearray(code.ljust(510,b'\0')+b'\x55\xaa');sector[0x100:0x109]=bytes.fromhex('5589e5834602')+bytes([len(instruction)])+bytes.fromhex('5dcf')
        image=bytes(sector)+bytes(737280-512);(a.out/(name+'.img')).write_bytes(image)
        cold=owned_firmware(initial(sector,rom,9));frontier=name in ('TS-source-disagreement','LOCK-frontier','REP-frontier','TF-frontier','fetch-ModRM-limit')
        if store:cold[0x2000:0x2002]=bytes.fromhex('3412')
        if name=='TF-frontier':cold[0x7bfe:0x7c00]=bytes.fromhex('0201')
        if name=='fetch-ModRM-limit':cold[0xffff]=0xd9
        if nm:
            cold[0x1c:0x20]=bytes.fromhex('007d0000');cold[0x7bf8:0x7c00]=struct.pack('<4H',0,fault_ip+len(instruction),0,2);retired+=5
        if not frontier:retired+=1 if nm else 2
        expected=literal(regs,flags=0x102 if name=='TF-frontier'else 2,ip=0xffff if name=='fetch-ModRM-limit'else fault_ip if frontier else 0x7c00+len(code),retired=retired)
        expected['cr0']=0x10 if cr is None else cr
        ticks=[0]
        def clock():
            value=1 if name=='NM-pending-retained'and ticks[0]>=2 else 0;ticks[0]+=1;return value
        if name=='TF-frontier':
            # The trace trap saves the next IP after ESC retires.
            expected['EIP']+=len(instruction)
            expected['retired']+=1
        if name in ('LOCK-frontier','TF-frontier','fetch-ModRM-limit'):expect_real_fault(expected,cold)
        g=run(exe,image,initial_RAM=owned_firmware(initial(sector,rom,9)),host_clock=clock,seconds=max(.1,min(15,due-time.monotonic())),native_guard=32000000)
        row=dict(name=name,PASS=False,expected=expected,expected_RAM_SHA256=SHA(cold),actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
        try:
            assert g['state']==expected,(name,g['state'],expected)
            assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
            assert g['stop']==(2 if frontier else 1)and g['exit_code']==(2 if frontier else 0)
            assert g['pending']==int(name=='NM-pending-retained')and g['ISR']==g['shadow']==0
            assert not g['allocations']and not g['handles']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        except BaseException:
            for k in('effective_RAM','scratch','screen'):(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            raise
        row['PASS']=True;save();print('PASS cold original no-FPU contract',name,flush=True)
    save(True)


if __name__=='__main__':main()
