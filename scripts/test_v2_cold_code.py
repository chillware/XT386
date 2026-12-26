"""Cold MZ relocation:literal wholeCPU/RAM/precise stop and native bridge ABI."""
import time
START=time.monotonic()
import argparse,json,hashlib,subprocess
from pathlib import Path
from common import ROOT
from v2_harness import run
from v2_cold_abi import ColdLinkABI
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
H=lambda b:hashlib.sha256(b).hexdigest()


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();assert not a.out.exists();a.out.mkdir();exe=a.exe.read_bytes();rom=a.rom.read_bytes();maps=a.exe.with_name('native.map').read_text();rows=[]
    pins={str(f):H(f.read_bytes())for f in [a.exe,a.rom,a.exe.with_name('native.map'),Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/v2_cold_abi.py',ROOT/'src/v2/cold_links.inc']}
    result=dict(complete=False,source_pins=pins,cases=rows,bound_seconds=60,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    save()
    source='''cpu 386
bits 16
org 7c00h
cli
xor ax,ax
mov ds,ax
mov word [7ffdh],0b866h
mov word [7fffh],5678h
mov word [8001h],1234h
mov word [8003h],8366h
mov word [8005h],01c0h
mov byte [8007h],0f4h
jmp near 7ffdh
times 510-($-$$) db 0
dw 0aa55h
'''
    asm=a.out/'cross-page.asm';target=a.out/'cross-page.sector';asm.write_text(source)
    c=subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(target),str(asm)],capture_output=True,timeout=10);assert c.returncode==0,c.stderr
    cross=target.read_bytes();cases=[('ordinary',bytes.fromhex('faf4').ljust(510,b'\0')+b'\x55\xaa',literal(),{},1),('cross-page-SMC',cross,literal([0x12345679,0,0,0,0x7c00,0,0,0],ip=0x8008,retired=13),{0x7ffd:bytes.fromhex('66b8785634126683c001f4')},1)]
    tail=bytes.fromhex('c784250010000078563412')
    for count,prefix in((4,bytes.fromhex('66666767')),(5,bytes.fromhex('6666666767'))):
        code=b'\xfa'+prefix+tail+b'\xf4';complete=count==4
        cases.append((f'length-{len(prefix+tail)}',code.ljust(510,b'\0')+b'\x55\xaa',literal(ip=0x7c00+len(code)if complete else 0x7c01,retired=3 if complete else 1),{0x1000:bytes.fromhex('78563412')}if complete else{},1 if complete else 2))
    try:
        for name,sector,expected,changes,stop in cases:
            cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold)
            for at,data in changes.items():ram[at:at+len(data)]=data
            abi=ColdLinkABI(exe,maps,True)
            g=run(exe,sector+bytes(368640-512),initial_RAM=cold,host_clock=lambda:0,observer=abi.observe,seconds=min(15,60-(time.monotonic()-START)),native_guard=10000000)
            row=dict(name=name,expected=expected,actual=g['state'],CPU_equal=g['state']==expected,RAM_equal=g['effective_RAM']==ram,ABI=abi.report());rows.append(row);save()
            assert row['CPU_equal']and row['RAM_equal']and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
            assert g['stop']==stop and g['exit_code']==(0 if stop==1 else 2)and g['native_completed']
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            assert g['pending']==g['ISR']==g['shadow']==0
        result['complete']=True
    finally:result.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()));save()
    print('PASS',len(rows),'cold fullCPU/RAM/cleanup and actual RETF register-FLAGS-stack cases')

if __name__=='__main__':main()
