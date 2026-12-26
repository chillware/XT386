"""Independent retained-v1 integer decimal equations on cold real/V86 MZ.

Whole flags are compared;undefined bits preserve the declared old policy.
No native decimal instruction,guest patch,reference-state capture or data mask.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess
from pathlib import Path
from common import ROOT
from v2_decimal_model import equation
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_v86_execution_cases import make,BASE
from v2_harness import run


def radix_result(op, eax, flags, base):
    low, high = eax & 255, (eax >> 8) & 255
    if op == 0xd4:
        quotient, remainder = divmod(low, base)
        ax = (quotient << 8) | remainder
    else:
        ax = (high*base+low) & 255
    low = ax & 255
    status = (low & 128) | (64 if not low else 0) | (4 if low.bit_count()%2 == 0 else 0)
    return (eax & 0xffff0000) | ax, (flags & ~0xc4) | status


def real_cases():
    values=[]
    for op in(0xd4,0xd5):
        for a in range(256):values.append((op,((a*73+19)&255)*256+a,0xcd7,''))
        for h in(0,1,0x12,0xfe,0xff):
            for a in(0,1,9,10,0x7f,0x80,0xfa,0xff):values.append((op,h*256+a,0xc46,''))
    for op in(0x37,0x3f):
        for h in(0,0x12,0xff):
            for a in(0,5,9,10,15,16,0x7f,0x99,0x9a,0xfa,0xff):
                for f in(0xc46,0xc47,0xc56,0xc57):values.append((op,h*256+a,f,''))
    for op in(0x27,0x2f,0x37,0x3f,0xd4,0xd5):
        for prefix in('66','67','2e66','6667'):values.append((op,0xfafa,0x7cd7,prefix))
    for i,(op,ax,f,prefix)in enumerate(values):
        regs=BASE.copy();regs[0]=0xaabb0000|ax
        body=bytes.fromhex(prefix)+bytes([op])+(b'\x0a'if op in(0xd4,0xd5)else b'')
        ins=[b'\xfa']+[bytes((0x66,0xb8+n))+struct.pack('<I',v)for n,v in enumerate(regs)]+[b'\x68'+struct.pack('<H',f),b'\x9d',body,b'\xf4'];raw=b''.join(ins)
        regs[0],flags=equation(op,regs[0],f)
        yield(f'math-{i}-{op:02x}-{ax:04x}-{f:04x}-{prefix}',raw,literal(regs,flags,0x7c00+len(raw),len(ins)),{0x6ffe:struct.pack('<H',f)},1)
    for op in(0xd4,0xd5):
        for radix in(0,1,9,11,16,255):
            regs=BASE.copy();f=0xcd7
            ins=[b'\xfa']+[bytes((0x66,0xb8+n))+struct.pack('<I',v)for n,v in enumerate(regs)]+[b'\x68'+struct.pack('<H',f),b'\x9d',bytes((op,radix)),b'\xf4'];raw=b''.join(ins)
            if op == 0xd4 and not radix:
                vector=bytes.fromhex('c7060000f07c c70602000000')
                fault=0x7c00+len(vector)+len(raw)-3
                raw=(vector+raw).ljust(0xf0,b'\0')+b'\xf4'
                regs[4]-=6
                yield('AAM-zero',raw,literal(regs,f,0x7cf1,len(ins)+1),
                      {0:struct.pack('<I',0x7cf0),0x6ffa:struct.pack('<3H',fault,0,f)},1)
                continue
            regs[0],flags=radix_result(op,regs[0],f,radix)
            yield(f'noncanonical-{op:02x}-{radix:02x}',raw,literal(regs,flags,0x7c00+len(raw),len(ins)),{0x6ffe:struct.pack('<H',f)},1)


def smc_cases():
    for op in(0xd4,0xd5):
        for to in(9,10):
            regs=BASE.copy();regs[0]=0xaabbfffa;f=0xcd7
            ins=[b'\xfa']+[bytes((0x66,0xb8+n))+struct.pack('<I',v)for n,v in enumerate(regs)]+[b'\x68'+struct.pack('<H',f),b'\x9d']
            prefix=b''.join(ins);ip=0x7c00+len(prefix)+5;at=ip+1
            raw=prefix+b'\xc6\x06'+struct.pack('<H',at)+bytes((to,op,10 if to==9 else 9,0xf4))
            regs[0],flags=radix_result(op,regs[0],f,to)
            want=literal(regs,flags,ip+3,len(ins)+3)
            yield(f'SMC-{op:x}-to{to}',raw,want,{0x6ffe:struct.pack('<H',f),at:bytes((to,))},1)


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--radix-only',action='store_true')
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--packed',action='store_true');p.add_argument('--smc',action='store_true');p.add_argument('--first-only',action='store_true');p.add_argument('--v86',action='store_true');a=p.parse_args();a.out.mkdir(exist_ok=False)
    pins={str(q):hashlib.sha256(q.read_bytes()).hexdigest()for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_decimal_model.py',ROOT/'scripts/v2_harness.py')};d=dict(complete=False,cases=[],source_pins=pins,scope=__doc__,bound_seconds=300)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    def build(src,dst):subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    from build_v2 import layout
    external=layout(a.exe.read_bytes()[32:]).get("external_rom")
    cases=[]
    if a.v86:
        for op in(0x27,0x2f,0x37,0x3f,0xd4,0xd5):
            for ax,f in((0xfafa,0x238d7),(0x1200,0x238d7),(BASE[0]&65535,0x33002),(BASE[0]&65535,0x27002)):
                before=BASE.copy();before[0]=(BASE[0]&~65535)|ax;regs=before.copy();regs[0],flags=equation(op,regs[0],f);flags&=~0x10000
                math='db '+','.join(str(x)for x in(bytes((op,10))if op in(0xd4,0xd5)else bytes((op,))))
                ops=[]if before[0]==BASE[0]else[f'mov eax,{before[0]}'];ops.append(math)
                item=make(f'decimal-family-{op:x}-{ax:x}-{f:x}',ops,regs,flags,literal,build,a.out,pg=True,vm_flags=f,terminal='db 0fh,0ach',stop=2)
                cases.append((item[0],bytes.fromhex(item[1]),item[2],item[3],2))
    elif a.packed:
        from v2_decimal_adjust_cases import cases as packed
        cases=[(q[0],bytes.fromhex(q[1]),q[2],q[3],1)for q in packed(literal)]
        dep=ROOT/'scripts/v2_decimal_adjust_cases.py';pins[str(dep)]=hashlib.sha256(dep.read_bytes()).hexdigest()
    else:cases=list(smc_cases()if a.smc else real_cases())
    if a.radix_only:cases=[q for q in cases if q[0].startswith(('noncanonical-','AAM-zero'))]
    if a.first_only:cases=cases[:1]
    try:
        for name,raw,want,changes,stop in cases:
            assert time.monotonic()-START<290
            sector=raw if len(raw)==512 else raw.ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),18));ram=bytearray(cold)
            if external and (name=='AAM-zero' or a.v86):ram[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')  # release POST vector 68h
            for at,v in changes.items():ram[at:at+len(v)]=v
            g=run(a.exe.read_bytes(),sector+bytes(1474560-512),initial_RAM=cold,extra_files={r'C:\TOOLS\GLABIOS.ROM':a.rom.read_bytes()} if external else {},host_clock=lambda:0,seconds=10,native_guard=16000000)
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,stop=g['stop']);d['cases'].append(row);save()
            assert g['state']==want,(name,want,g['state'])
            assert row['RAM_equal'],(name,[(hex(i),ram[i],g['effective_RAM'][i])for i in range(len(ram))if ram[i]!=g['effective_RAM'][i]][:24])
            assert g['scratch']==bytes(8388608)and g['pending']==g['ISR']==g['shadow']==0
            assert g['native_completed']and g['exit_code']==(0 if stop==1 else 2)and g['stop']==stop and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
            row['PASS']=True
        d['complete']=True;print('PASS',len(d['cases']),'cold decimal family fullCPU/full8MiB/undefined-policy/cleanup literals')
    except BaseException as e:d['error']=repr(e);raise
    finally:d.update(seconds=time.monotonic()-START,source_bookends=all(hashlib.sha256(Path(k).read_bytes()).hexdigest()==v for k,v in pins.items()));save()


if __name__=='__main__':main()
