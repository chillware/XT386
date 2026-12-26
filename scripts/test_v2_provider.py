"""Actual native transport/INT24 helper code with modeled DOS replies.

Separate CS and DS/SS, full relevant frame/backing bytes. No guest CPU, actual
DOS-kernel failure injection, native VM or v2 paging/interrupt certification.
"""
import time
START = time.monotonic()
import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path
from common import ROOT
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR
from unicorn.x86_const import *

CODE, DATA = 0x10100, 0x20100
SHA = lambda b: hashlib.sha256(b).hexdigest()
NAMES = ('read write critical handle io_segment low high operation calls critical_ax return_ip '
         'create finish owned opened filename reserve').split()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    a = parser.parse_args(); a.out.mkdir(parents=True, exist_ok=False)
    inputs = [ROOT/'src/v2/provider.inc', ROOT/'src/boot3_critical.inc', Path(__file__)]
    pins = {str(p):SHA(p.read_bytes()) for p in inputs}
    for p in inputs:(a.out/p.name).write_bytes(p.read_bytes())
    source = '''cpu 8086
bits 16
section .text start=0 vstart=0 align=1
section .data start=10000h vstart=0 align=1
section .bss vfollows=.data valign=2
%define MZ_LAYOUT_ENABLED 1
%define MZ_DATA_PARAS 1000h
%include "src/v2/provider.inc"
%include "src/boot3_critical.inc"
section .text
returned: hlt
section .data
abi db 'V2PV0001'
dw v2_backing_read_page,v2_backing_write_page,boot_critical_handler,v2_backing_handle
dw v2_io_segment,v2_seek_low,v2_seek_high,v2_io_operation
dw boot_critical_calls,boot_critical_ax,returned
dw v2_backing_create,v2_backing_finish,v2_backing_owned,v2_backing_open
dw v2_backing_name,v2_reserve_zero
'''
    asm, binary = a.out/'helper.asm', a.out/'helper.bin'
    asm.write_text(source)
    argv = [str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(binary),str(asm)]
    with (a.out/'build.stdout').open('xb') as out, (a.out/'build.stderr').open('xb') as err:
        p = subprocess.Popen(argv,cwd=ROOT,stdout=out,stderr=err)
        build = dict(PID=p.pid,argv=argv)
        (a.out/'build.json').write_text(json.dumps(build))
        build['numeric_wait'] = p.wait(timeout=30)
        (a.out/'build.json').write_text(json.dumps(build))
    assert build['numeric_wait']==0
    blob = binary.read_bytes(); at=blob.index(b'V2PV0001')
    assert at>=65536 and blob.count(b'V2PV0001')==1
    abi = dict(zip(NAMES,struct.unpack_from('<17H',blob,at+8)))
    results=[]

    def fresh():
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576)
        u.mem_write(CODE,blob[:65536]);u.mem_write(DATA,blob[65536:])
        for reg,v in ((UC_X86_REG_CS,CODE>>4),(UC_X86_REG_DS,DATA>>4),
                      (UC_X86_REG_SS,DATA>>4),(UC_X86_REG_ES,0x3000),
                      (UC_X86_REG_BP,0x789a),(UC_X86_REG_SP,0xeffe),
                      (UC_X86_REG_EFLAGS,0x602)):
            u.reg_write(reg,v)
        u.mem_write(DATA+0xeffe,struct.pack('<H',abi['return_ip']))
        u.mem_write(DATA+abi['handle'],struct.pack('<H',0x5678))
        return u

    def save():
        (a.out/'result.json').write_text(json.dumps(dict(complete=False,cases=results),indent=2))

    cases=[('read zero',False,0,None,4096),('read high',False,0x123,None,4096),
           ('read last',False,0x7ff,None,4096),('write high',True,0x123,None,4096),
           ('seek error',False,0x123,'seek',0),('seek low mismatch',False,0x123,'low',0),
           ('seek high mismatch',False,0x123,'high',0),
           ('late read error',False,0x123,'transfer',17),
           ('late write error',True,0x123,'transfer',17),
           ('short read',False,0x123,None,17),('short write',True,0x123,None,17),
           ('zero read',False,0x123,None,0),('zero write',True,0x123,None,0)]
    for name,write,page,failure,count in cases:
        u=fresh();u.reg_write(UC_X86_REG_AX,page)
        initial=bytes((i*13+7)&255 for i in range(4096))
        payload=bytes((i*29+19)&255 for i in range(4096))
        u.mem_write(0x30000,initial);backing=bytearray(payload);events=[]
        def dos(machine,number,unused):
            assert number==0x21
            ax=machine.reg_read(UC_X86_REG_AX);ah=ax>>8
            row=dict(AX=ax,BX=machine.reg_read(UC_X86_REG_BX),CX=machine.reg_read(UC_X86_REG_CX),DX=machine.reg_read(UC_X86_REG_DX),DS=machine.reg_read(UC_X86_REG_DS))
            events.append(row);(a.out/'DOS-events.json').write_text(json.dumps(dict(case=name,events=events)))
            assert row['BX']==0x5678
            error=False
            if ax==0x4200:
                assert (row['CX']<<16|row['DX'])==page*4096 and row['DS']==DATA>>4
                error=failure=='seek'
                machine.reg_write(UC_X86_REG_AX,5 if error else (page*4096+(1 if failure=='low' else 0))&65535)
                machine.reg_write(UC_X86_REG_DX,(page*4096>>16)+(1 if failure=='high' else 0))
            else:
                assert ah==(0x40 if write else 0x3f) and row['DS']==0x3000 and row['DX']==0 and row['CX']==4096
                if write:backing[:count]=machine.mem_read(0x30000,count)
                elif count:machine.mem_write(0x30000,payload[:count])
                error=failure=='transfer'
                machine.reg_write(UC_X86_REG_AX,5 if error else count)
            flags=machine.reg_read(UC_X86_REG_EFLAGS)
            machine.reg_write(UC_X86_REG_EFLAGS,flags|1 if error else flags&~1)
        hook=u.hook_add(UC_HOOK_INTR,dos)
        u.emu_start(CODE+abi['write'if write else'read'],CODE+abi['return_ip'],count=2000)
        expected_error=5 if failure in ('seek','transfer') else 0xff02 if failure in ('low','high') else 0xff01 if count!=4096 else None
        actual=dict(AX=u.reg_read(UC_X86_REG_AX),CF=u.reg_read(UC_X86_REG_EFLAGS)&1,DS=u.reg_read(UC_X86_REG_DS),SS=u.reg_read(UC_X86_REG_SS),SP=u.reg_read(UC_X86_REG_SP),BP=u.reg_read(UC_X86_REG_BP),DF=bool(u.reg_read(UC_X86_REG_EFLAGS)&0x400))
        results.append(dict(case=name,PASS=False,actual=actual,events=events));save()
        assert actual==dict(AX=4096 if expected_error is None else expected_error,CF=int(expected_error is not None),DS=DATA>>4,SS=DATA>>4,SP=0xf000,BP=0x789a,DF=False),(name,actual)
        touched=0 if failure in ('seek','low','high') else count
        assert bytes(u.mem_read(0x30000,4096))==(initial if write else payload[:touched]+initial[touched:])
        assert bytes(backing)==(initial[:touched]+payload[touched:] if write else payload)
        assert len(events)==(1 if failure in ('seek','low','high') else 2)
        u.hook_del(hook);results[-1]['PASS']=True;save();print('PASS',name,flush=True)
        assert time.monotonic()-START<120

    for name,failure,finish in (('exclusive create',None,False),('collision','collision',False),
            ('reserve seek error','seek',False),('reserve short write','short',False),
            ('reserve length mismatch','length',False),('reserve write error','write',False),
            ('close and delete',None,True),('failed close','close',True),
            ('failed delete','delete',True),('foreign file untouched','foreign',True),
            ('live owner rejected','owned',False)):
        u=fresh();events=[]
        u.mem_write(DATA+abi['handle'],struct.pack('<H',0x5678 if finish or failure=='owned' else 0xffff))
        u.mem_write(DATA+abi['owned'],bytes([int((finish and failure!='foreign')or failure=='owned')]))
        u.mem_write(DATA+abi['opened'],bytes([int(finish and failure!='foreign')]))
        def lifecycle(machine,number,unused):
            assert number==0x21
            ax=machine.reg_read(UC_X86_REG_AX);ah=ax>>8
            row=dict(AX=ax,BX=machine.reg_read(UC_X86_REG_BX),CX=machine.reg_read(UC_X86_REG_CX),DX=machine.reg_read(UC_X86_REG_DX),DS=machine.reg_read(UC_X86_REG_DS))
            events.append(row);(a.out/'lifecycle-events.json').write_text(json.dumps(dict(case=name,events=events)))
            assert row['DS']==DATA>>4
            error=False;returned=0
            if ax==0x5b00:
                assert row['CX']==0 and row['DX']==abi['filename']
                retry=failure=='collision' and len(events)==2
                assert machine.mem_read(DATA+row['DX'],10)==(b'XT387.$$$\0' if retry else b'XT386.$$$\0')
                error=failure=='collision' and not retry;returned=80 if error else 0x5678
            elif ax==0x4200:
                assert row['BX']==0x5678 and (row['CX'],row['DX'])==(0x7f,0xffff)
                error=failure=='seek';returned=5 if error else 0xffff
                machine.reg_write(UC_X86_REG_DX,0x7f)
            elif ah==0x40:
                assert row['BX']==0x5678 and row['CX']==1 and row['DX']==abi['reserve']
                assert machine.mem_read(DATA+row['DX'],1)==b'\0'
                error=failure=='write';returned=5 if error else 0 if failure=='short' else 1
            elif ax==0x4202:
                assert row['BX']==0x5678 and row['CX']==row['DX']==0
                returned=int(failure=='length');machine.reg_write(UC_X86_REG_DX,0x80)
            elif ah==0x3e:
                assert row['BX']==0x5678
                error=failure=='close';returned=6 if error else 0
            elif ah==0x41:
                assert row['DX']==abi['filename']
                error=failure=='delete';returned=5 if error else 0
            else:raise AssertionError(row)
            machine.reg_write(UC_X86_REG_AX,returned)
            flags=machine.reg_read(UC_X86_REG_EFLAGS)
            machine.reg_write(UC_X86_REG_EFLAGS,flags|1 if error else flags&~1)
        hook=u.hook_add(UC_HOOK_INTR,lifecycle)
        u.emu_start(CODE+abi['finish'if finish else'create'],CODE+abi['return_ip'],count=2000)
        wanted_error={'seek':5,'short':0xff01,'length':0xff02,'write':5,'close':6,'delete':5,'owned':0xfe02}.get(failure)
        actual=dict(CF=u.reg_read(UC_X86_REG_EFLAGS)&1,AX=u.reg_read(UC_X86_REG_AX),owned=u.mem_read(DATA+abi['owned'],1)[0],opened=u.mem_read(DATA+abi['opened'],1)[0],handle=int.from_bytes(u.mem_read(DATA+abi['handle'],2),'little'),calls=[e['AX']if e['AX']>>8 in (0x42,0x5b)else e['AX']>>8 for e in events])
        results.append(dict(case=name,PASS=False,actual=actual));save()
        assert actual['CF']==int(wanted_error is not None)
        if wanted_error is not None:assert actual['AX']==wanted_error,(name,actual)
        if not finish:
            owned=True
            assert (actual['owned'],actual['opened'],actual['handle'])==(int(owned),int(owned and failure!='owned'),0x5678 if owned else 0xffff),(name,actual)
            expected={'collision':[0x5b00,0x5b00,0x4200,0x40,0x4202],'seek':[0x5b00,0x4200],'short':[0x5b00,0x4200,0x40],'write':[0x5b00,0x4200,0x40],'owned':[]}.get(failure,[0x5b00,0x4200,0x40,0x4202])
        else:
            assert (actual['owned'],actual['opened'],actual['handle'])==((1,1,0x5678)if failure=='close'else(1,0,0xffff)if failure=='delete'else(0,0,0x5678)if failure=='foreign'else(0,0,0xffff)),(name,actual)
            expected=[]if failure=='foreign'else[0x3e]if failure=='close'else[0x3e,0x41]
        assert actual['calls']==expected,(name,actual,expected)
        assert (u.reg_read(UC_X86_REG_DS),u.reg_read(UC_X86_REG_SS),u.reg_read(UC_X86_REG_SP),u.reg_read(UC_X86_REG_BP))==(DATA>>4,DATA>>4,0xf000,0x789a)
        u.hook_del(hook);results[-1]['PASS']=True;save();print('PASS',name,flush=True)

    # The real native INT24 entry has a separate code/data domain and a far DS.
    u=fresh();u.reg_write(UC_X86_REG_DS,0x9000);u.reg_write(UC_X86_REG_AX,0xbeef)
    u.reg_write(UC_X86_REG_SP,0xeffa);u.reg_write(UC_X86_REG_EFLAGS,0x647)
    u.mem_write(DATA+0xeffa,struct.pack('<3H',abi['return_ip'],CODE>>4,0x647))
    u.emu_start(CODE+abi['critical'],CODE+abi['return_ip'],count=100)
    actual=dict(AX=u.reg_read(UC_X86_REG_AX),DS=u.reg_read(UC_X86_REG_DS),ES=u.reg_read(UC_X86_REG_ES),SS=u.reg_read(UC_X86_REG_SS),SP=u.reg_read(UC_X86_REG_SP),FLAGS=u.reg_read(UC_X86_REG_EFLAGS),calls=int.from_bytes(u.mem_read(DATA+abi['calls'],2),'little'),original_AX=int.from_bytes(u.mem_read(DATA+abi['critical_ax'],2),'little'))
    results.append(dict(case='native INT24 separate CS/DS and far interrupted DS',PASS=False,actual=actual));save()
    assert actual==dict(AX=0xbe03,DS=0x9000,ES=0x3000,SS=DATA>>4,SP=0xf000,FLAGS=0x647,calls=1,original_AX=0xbeef),actual
    results[-1]['PASS']=True
    final=dict(complete=True,cases=results,source_pins=pins,source_bookends=all(SHA(Path(k).read_bytes())==v for k,v in pins.items()),helper_SHA256=SHA(blob),helper_bytes=len(blob),seconds=time.monotonic()-START,qualification=__doc__)
    (a.out/'result.json').write_text(json.dumps(final,indent=2)+'\n');assert final['source_bookends']
    print('PASS native INT24 separate domains/far DS/real IRET',flush=True)
    print(json.dumps({k:v for k,v in final.items()if k not in ('cases','source_pins')}))


if __name__=='__main__':main()
