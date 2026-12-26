"""Cold original public shift equations plus read-only lane admission.

Retains count0/width/31/32/255,CF,undefined-bit policy,CL alias,readonly,
cross-page and code-refill questions. No speed claim or injected guest state.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,struct,subprocess
from pathlib import Path
from build_v2 import layout
from common import ROOT
from test_v2_core import shift_cases,literal
from test_v2_core import v2_shift_equation as equation
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from v2_code_map import code_symbols
from unicorn import UC_HOOK_CODE


def mode_cases(a,raw,rom,sy,result,rows,save):
    from v2_v86_execution_cases import make,BASE
    builds=result.setdefault('builds',[])
    def build(source,target):
        with target.with_suffix('.stdout').open('xb')as out,target.with_suffix('.stderr').open('xb')as err:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(source),'-o',str(target)],stdout=out,stderr=err)
            receipt=dict(PID=child.pid,source=str(source),output=str(target));builds.append(receipt);save()
            receipt.update(numeric_wait=child.wait(timeout=10),forced=False,EOF=True);save();assert receipt['numeric_wait']==0
    for pg in(False,True):
        for protected in(False,True):
            for memory in(False,True):
                assert time.monotonic()-START<180
                regs=BASE.copy();flags=0x803 if protected else 0x23803
                if protected:regs[4]=0x4ff0
                if memory:
                    body=['mov word [1000h],8005h','shr word [1000h],1','mov bx,[1000h]'];regs[3]=0x99aa4002;ip=0x50e
                else:
                    body=['mov al,85h','mov cl,1','rcl al,cl'];regs[0]=0xaabbcc0a if protected else 0xaabbcc0b;regs[1]=0x11223301;ip=0x506
                name=f'shift-{pg}-{protected}-{memory}'
                case=make(name,body,regs,flags,literal,build,a.out,pg=pg,vm_flags=0x23003,protected=protected,touches=((1,True),)if memory else(),terminal='db 0fh,0ach,0c0h,0,0f4h',retired_body=3,ip=ip)
                sector=bytes.fromhex(case[1])+b'\x55\xaa';image=sector+bytes(1474560-512);cold=owned_removable_firmware(initial(sector,rom,18));ram=bytearray(cold)
                changes=dict(case[3])
                if memory:changes[0x31000 if pg else 0x1000]=b'\x02\x40'
                for at,value in changes.items():ram[at:at+len(value)]=value
                hits=[]
                def observe(u,pc,size,md):
                    for label in('v2_tight_shift_finish','v2_tight_shift_flags.store_memory'):
                        if label in sy:
                            at=0x10100+sy[label]['PC'];u.hook_add(UC_HOOK_CODE,lambda v,p,s,x:hits.append(p),begin=at,end=at)
                g=run(raw,image,initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=16000000,observer=observe,observer_points=('start',))
                row=dict(name=name,PASS=False,expected=case[2],actual=g['state'],fast_completions=len(hits),RAM_equal=g['effective_RAM']==ram);rows.append(row);save()
                assert g['state']==case[2]and row['RAM_equal'],row
                assert g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
                assert g['native_completed']and g['exit_code']==2 and g['stop']==2 and g['pending']==g['ISR']==g['shadow']==0
                assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
                assert hits,(name,'Shift did not execute in the admitted lane');row['PASS']=True;save()


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--require-fast',action='store_true');p.add_argument('--require-memory-fast',action='store_true');p.add_argument('--only');p.add_argument('--modes',action='store_true');a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    raw=a.exe.read_bytes();rom=a.rom.read_bytes();m=layout(raw[32:]);sy=code_symbols(a.exe.with_name('native.map').read_text(),m)
    rows=[];H=lambda b:hashlib.sha256(b).hexdigest()
    result=dict(complete=False,EXE_SHA256=H(raw),ROM_SHA256=H(rom),scope=__doc__,cases=rows)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    try:
        if a.modes:
            mode_cases(a,raw,rom,sy,result,rows,save);result['complete']=True;print('PASS',len(rows),'cold literal protected/V86 shift mode cases');return
        cases=list(shift_cases())
        for width in(1,2):
            value=0x85 if width==1 else 0x8005;mask=(1<<(width*8))-1;old=(0xa5367800 if width==1 else 0xa5360000)|value
            for ext,op in enumerate(('rol','ror','rcl','rcr','shl','shr',None,'sar')):
                if op is None:continue
                for flags in(0x8d6,0xd7,0xd6):
                    for count in(0,1,width*8,width*8+1,31):
                        ins=['fa','66b8'+struct.pack('<I',old).hex(),'66b9'+struct.pack('<I',0xcafe0000|count).hex(),'68'+struct.pack('<H',flags).hex(),'9d',bytes([0xc0+int(width==2),0xc0|ext<<3,count]).hex(),'f4']
                        code=bytes.fromhex(''.join(ins));v,f,_=equation(op,value,0,width,count,flags)
                        cases.append((f'shift-{op}{width*8}-seed{flags:x}-{count}',code.hex(),literal([(old&~mask)|v,0xcafe0000|count,0,0,0x7c00,0,0,0],flags=f,ip=0x7c00+len(code),retired=len(ins)),{0x7bfe:struct.pack('<H',flags)}))
        for width in(1,2):
            for reg in range(8):
                regs=[0x12348585,0x56788585,0x9abc8585,0xdef08585,0x7c00,0,0,0]
                index=reg if width==2 or reg<4 else reg-4;shift=8 if width==1 and reg>=4 else 0;mask=(1<<(width*8))-1
                old=(regs[index]>>shift)&mask;v,flags,_=equation('sar',old,0,width,1,0x8d7)
                ins=['fa']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',n).hex()for i,n in enumerate(regs[:4])]+['68d708','9d',bytes([0xd0+int(width==2),0xf8+reg]).hex(),'f4']
                regs[index]=(regs[index]&~(mask<<shift))|(v<<shift);code=bytes.fromhex(''.join(ins))
                cases.append((f'shift-gpr{width*8}-sar-one-{reg}',code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),retired=len(ins)),{0x7bfe:b'\xd7\x08'}))
        for width in(1,2):
            value=0x85 if width==1 else 0x8005
            for ext,op in enumerate(('rol','ror','rcl','rcr','shl','shr',None,'sar')):
                if op is None:continue
                for count in(0,1,7,8,9,16,17,31,32,255):
                    for form in(('imm','CL','one')if count==1 else('imm','CL')):
                        ins=['fa','66b9'+struct.pack('<I',0xcafe0000|count).hex(),('c6060010'if width==1 else'c7060010')+value.to_bytes(width,'little').hex(),'68d708','9d']
                        opcode={'imm':0xc0,'CL':0xd2,'one':0xd0}[form]+int(width==2)
                        ins+=[bytes([opcode,6|ext<<3]).hex()+'0010'+(bytes([count]).hex()if form=='imm'else''),'660f'+('b6'if width==1 else'b7')+'1e0010','f4']
                        code=bytes.fromhex(''.join(ins));v,flags,_=equation(op,value,0,width,count,0x8d7)
                        cases.append((f'shift-warm-memory-{op}{width*8}-{form}-{count}',code.hex(),literal([0,0xcafe0000|count,0,v,0x7c00,0,0,0],flags=flags,ip=0x7c00+len(code),retired=len(ins)),{0x1000:v.to_bytes(width,'little'),0x7bfe:b'\xd7\x08'}))
        cases.append(('shift-SMC-next-byte','fac6060a7c7ad0260a7cf4',literal(flags=0x882,ip=0x7c0b,retired=4),{}))
        if a.only:
            cases=[row for row in cases if row[0]==a.only];assert cases,a.only
            result['selected_case']=a.only
        for name,hexcode,want,changes in cases:
            assert time.monotonic()-START<180,'Original public-shift batch deadline'
            code=bytes.fromhex(hexcode);sector=code+bytes(510-len(code))+b'\x55\xaa';image=sector+bytes(1474560-512)
            cold=owned_removable_firmware(initial(sector,rom,18));ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            hits=[]
            def observe(u,pc,size,md):
                for at in{0x10100+sy[label]['PC']for label in('v2_tight_shift_finish','v2_tight_shift_zero','v2_tight_shift_flags.store_memory')if label in sy}:
                    u.hook_add(UC_HOOK_CODE,lambda v,p,s,x:hits.append(p),begin=at,end=at)
            g=run(raw,image,initial_RAM=cold,host_clock=lambda:0,seconds=5,native_guard=16000000,observer=observe,observer_points=('start',))
            row=dict(name=name,PASS=False,fast_completions=len(hits));rows.append(row);save()
            assert g['state']==want,(name,g['state'],want)
            assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000],name
            assert g['native_completed']and g['exit_code']==0 and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']
            assert g['INT09_restored']and g['INT24_restored']and g['input_unchanged']and g['pending']==g['ISR']==g['shadow']==0
            eligible=name.startswith('shift-')and not any(x in name for x in('memory','refill','EA32','readonly','mixed','32-','SMC'))
            if a.require_fast and eligible:assert hits,(name,'Eligible shift stayed checked')
            if a.require_memory_fast and name.startswith('shift-warm-memory'):assert hits,(name,'Warm memory shift stayed checked')
            row['PASS']=True
        result['complete']=True;print('PASS',len(rows),'cold literal shift cases;fast completions',sum(r['fast_completions']for r in rows))
    except BaseException as e:result['error']=repr(e);raise
    finally:result['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
