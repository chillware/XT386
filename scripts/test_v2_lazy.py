"""Native lazy-page/provider controls; no guest platform/CPU or real DOS proof."""
import time
START=time.monotonic()
import argparse,hashlib,json,struct,subprocess
from pathlib import Path
from common import ROOT
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_INTR
from unicorn.x86_const import *

BASE,FRAME=0x10000,0x30000
SHA=lambda b:hashlib.sha256(b).hexdigest()


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=False)
    inputs=[ROOT/'src/v2/provider.inc',ROOT/'src/v2/lazy.inc',ROOT/'src/v2/memory.inc',Path(__file__)]
    pins={str(p):SHA(p.read_bytes())for p in inputs}
    for p in inputs:(a.out/p.name).write_bytes(p.read_bytes())
    source='''cpu 8086
bits 16
org 100h
returned: hlt
%include "src/v2/provider.inc"
%include "src/v2/lazy.inc"
%include "src/v2/memory.inc"
section .bss
v2_direct_frame resw 1
v2_direct_safe_end resw 1
v2_buffer_safe_end resw 1
v2_fetch_window resb 15
section .text
v2_initial_page:
inc word [init_calls]
cmp ax,7
jne .done
mov word [es:0c00h],0aa55h
.done: clc
ret
section .data
init_calls dw 0
abi db 'V2LZ0001'
dw v2_read_page,v2_write_page,v2_lazy_discard,v2_backing_valid
dw v2_backing_handle,init_calls
'''
    asm,binary=a.out/'helper.asm',a.out/'helper.COM';asm.write_text(source)
    argv=[str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(binary),str(asm)]
    with (a.out/'build.stdout').open('xb')as out,(a.out/'build.stderr').open('xb')as err:
        child=subprocess.Popen(argv,cwd=ROOT,stdout=out,stderr=err);build=dict(PID=child.pid,argv=argv)
        (a.out/'build.json').write_text(json.dumps(build));build['numeric_wait']=child.wait(timeout=30)
        (a.out/'build.json').write_text(json.dumps(build))
    assert build['numeric_wait']==0
    blob=binary.read_bytes();abi=dict(zip(('read','write','discard','valid','handle','init'),struct.unpack_from('<6H',blob,blob.index(b'V2LZ0001')+8)))
    results=[]
    def save():(a.out/'result.json').write_text(json.dumps(dict(complete=False,cases=results),indent=2))
    def passed(name):
        results.append(dict(case=name,PASS=True));save();print('PASS',name,flush=True)
    def fresh():
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(BASE+256,blob)
        for reg,value in ((UC_X86_REG_CS,BASE>>4),(UC_X86_REG_DS,BASE>>4),(UC_X86_REG_SS,BASE>>4),(UC_X86_REG_ES,FRAME>>4),(UC_X86_REG_BP,0x789a)):
            u.reg_write(reg,value)
        u.mem_write(BASE+abi['handle'],struct.pack('<H',0x5678));u.mem_write(FRAME,b'\xa5'*4096)
        backing=bytearray(b'\xa7'*8388608);events=[];reply=dict(count=4096,error=False)
        def dos(machine,number,unused):
            assert number==0x21
            ax=machine.reg_read(UC_X86_REG_AX);ah=ax>>8;cx=machine.reg_read(UC_X86_REG_CX);dx=machine.reg_read(UC_X86_REG_DX);ds=machine.reg_read(UC_X86_REG_DS)
            events.append(dict(AX=ax,CX=cx,DX=dx,DS=ds));(a.out/'DOS-events.json').write_text(json.dumps(events))
            assert machine.reg_read(UC_X86_REG_BX)==0x5678
            error=False
            if ax==0x4200:
                assert ds==BASE>>4;reply['offset']=cx*65536+dx
                assert reply['offset'] in (0x123000,0x7ff000)
                machine.reg_write(UC_X86_REG_AX,dx);machine.reg_write(UC_X86_REG_DX,cx)
            else:
                assert ah in (0x3f,0x40) and ds==FRAME>>4 and dx==0 and cx==4096
                at=reply['offset'];n=reply['count']
                if ah==0x40:backing[at:at+n]=machine.mem_read(FRAME,n)
                elif n:machine.mem_write(FRAME,bytes(backing[at:at+n]))
                error=reply['error'];machine.reg_write(UC_X86_REG_AX,5 if error else n)
            flags=machine.reg_read(UC_X86_REG_EFLAGS);machine.reg_write(UC_X86_REG_EFLAGS,flags|1 if error else flags&~1)
        u.hook_add(UC_HOOK_INTR,dos)
        return u,backing,events,reply
    def call(u,name,page=0):
        assert time.monotonic()-START<120
        u.reg_write(UC_X86_REG_AX,page);u.reg_write(UC_X86_REG_ES,FRAME>>4)
        u.reg_write(UC_X86_REG_SP,0xeffe);u.reg_write(UC_X86_REG_EFLAGS,0x202)
        u.mem_write(BASE+0xeffe,b'\x00\x01')
        u.emu_start(BASE+abi[name],BASE+256,count=20000)
        assert (u.reg_read(UC_X86_REG_DS),u.reg_read(UC_X86_REG_SS),u.reg_read(UC_X86_REG_BP),u.reg_read(UC_X86_REG_SP))==(BASE>>4,BASE>>4,0x789a,0xf000)
        return u.reg_read(UC_X86_REG_EFLAGS)&1
    def valid(u):return bytes(u.mem_read(BASE+abi['valid'],256))

    for name,page in (('lazy zero ignores stale backing',0x123),('cold platform initializer',7)):
        u,backing,events,reply=fresh();assert call(u,'read',page)==0
        expected=bytearray(4096)
        if page==7:expected[0xc00:0xc02]=b'\x55\xaa'
        assert bytes(u.mem_read(FRAME,4096))==expected and not events and backing==b'\xa7'*8388608
        assert valid(u)==bytes(256) and int.from_bytes(u.mem_read(BASE+abi['init'],2),'little')==1
        passed(name)
    for page,byte,mask in ((0x123,36,8),(0x7ff,255,128)):
        u,backing,events,reply=fresh();payload=bytes((i*17+31)&255 for i in range(4096));u.mem_write(FRAME,payload)
        assert call(u,'write',page)==0
        expected=bytearray(b'\xa7'*8388608);expected[page*4096:(page+1)*4096]=payload
        bits=bytearray(256);bits[byte]=mask
        assert backing==expected and valid(u)==bits
        u.mem_write(FRAME,b'\xa5'*4096);assert call(u,'read',page)==0
        assert bytes(u.mem_read(FRAME,4096))==payload and len(events)==4
        assert int.from_bytes(u.mem_read(BASE+abi['init'],2),'little')==0
        passed('complete spill/readback publishes exact validity '+hex(page))
    for error in (False,True):
        u,backing,events,reply=fresh();reply.update(count=17,error=error);u.mem_write(FRAME,b'\xb4'*4096)
        assert call(u,'write',0x123)==1 and u.reg_read(UC_X86_REG_AX)==(5 if error else 0xff01)
        expected=bytearray(b'\xa7'*8388608);expected[0x123000:0x123011]=b'\xb4'*17
        assert backing==expected and valid(u)==bytes(256) and bytes(u.mem_read(FRAME,4096))==b'\xb4'*4096
        passed('partial '+('error'if error else'short')+' spill retains actual bytes without new validity')
    u,backing,events,reply=fresh();u.mem_write(FRAME,b'\x23'*4096);assert call(u,'write',0x123)==0
    reply.update(count=17,error=True);u.mem_write(FRAME,b'\xb4'*4096)
    assert call(u,'write',0x123)==1
    bits=bytearray(256);bits[36]=8
    assert valid(u)==bits and backing[0x123000:0x124000]==b'\xb4'*17+b'\x23'*(4096-17)
    passed('failed rewrite preserves prior validity and physical partial bytes')
    saved=bytes(backing);u.mem_write(BASE+abi['valid'],b'\xff'*256);call(u,'discard')
    assert valid(u)==bytes(256) and backing==saved
    events.clear();reply.update(count=4096,error=False);assert call(u,'read',0x123)==0
    assert not events and bytes(u.mem_read(FRAME,4096))==bytes(4096)
    passed('new-machine lazy reset changes no backing bytes')
    for name in ('read','write'):
        u,backing,events,reply=fresh();assert call(u,name,2048)==1 and u.reg_read(UC_X86_REG_AX)==0xfe01
        assert not events and valid(u)==bytes(256) and backing==b'\xa7'*8388608
        passed(name+' bound rejects before native I/O')
    final=dict(complete=True,cases=results,source_pins=pins,source_bookends=all(SHA(Path(k).read_bytes())==v for k,v in pins.items()),helper_SHA256=SHA(blob),helper_bytes=len(blob),seconds=time.monotonic()-START,qualification=__doc__)
    (a.out/'result.json').write_text(json.dumps(final,indent=2)+'\n');assert final['source_bookends']
    print(json.dumps({k:v for k,v in final.items()if k not in ('cases','source_pins')}))


if __name__=='__main__':main()
