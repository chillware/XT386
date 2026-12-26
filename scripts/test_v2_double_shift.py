"""Cold public SHLD/SHRD and unchanged group-2 checks on the standalone MZ."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import time

from test_bios_post import initial
from test_v2_core import expect_real_fault,literal, shift_cases
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run

def double_shift_cases():
    from test_shift import equation
    rows=[]

    def add(name, instructions, regs, flags, memory=None):
        code=bytes.fromhex(''.join(instructions+['f4']))
        changes={0x7bfe:b'\xd7\x08'}
        if memory is not None:
            changes[0xfff]=memory
        rows.append((name,code.hex(),literal(regs,flags=flags,ip=0x7c00+len(code),
                                             retired=len(instructions)+1),changes))

    flags=0x8d7
    old=0xcafe8005
    source=0x89ab316e
    for width in (2,4):
        prefix='66' if width==4 else ''
        mask=(1<<(width*8))-1
        for op,opcode in (('shld',0xa4),('shrd',0xac)):
            for count in (0,1,7,16,17,31,32,33,255):
                value,out_flags,_=equation(op,old&mask,source&mask,width,count,flags)
                for immediate in (True,False):
                    encoding=bytes((0x0f,opcode+int(not immediate),0xd0)).hex()
                    setup=['fa','66b80580feca',f'66b9{count:02x}00dbca','66ba6e31ab89','68d708','9d']
                    code=prefix+encoding+(f'{count:02x}' if immediate else '')
                    regs=[(old&~mask)|value,0xcadb0000|count,source,0,0x7c00,0,0,0]
                    add(f'double-{op}{width*8}-{"imm" if immediate else "CL"}-{count}',setup+[code],regs,out_flags)
            for count in (0,1,16,31):
                value,out_flags,_=equation(op,old&mask,source&mask,width,count,flags)
                setup=['fa','66b80580feca',prefix+'a3ff0f','66ba6e31ab89','68d708','9d']
                code=prefix+bytes((0x0f,opcode,0x16)).hex()+f'ff0f{count:02x}'
                add(f'double-{op}{width*8}-memory-crossing-{count}',setup+[code],
                    [old,0,source,0,0x7c00,0,0,0],out_flags,value.to_bytes(width,'little'))
            setup=['fa','66b9018034a5','68d708','9d']
            alias=0xa5348001
            value,out_flags,_=equation(op,alias&mask,alias&mask,width,1,flags)
            add(f'double-{op}{width*8}-old-CL-and-source-alias',
                setup+[prefix+bytes((0x0f,opcode+1,0xc9)).hex()],
                [0,(alias&~mask)|value,0,0,0x7c00,0,0,0],out_flags)

    add('double-win95-shld',['fa','66b902000c00','66badc430100','68d708','9d','660fa4d110'],
        [0,0x00020001,0x000143dc,0,0x7c00,0,0,0],0x0812)
    return rows



def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('exe','rom','out'):
        p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--only')
    p.add_argument('--group2',action='store_true')
    a=p.parse_args()
    started=time.monotonic()
    exe,rom=a.exe.read_bytes(),a.rom.read_bytes()
    assert sha256(rom).hexdigest()=='21ad46a0bcf85261c283f9b00d5871984c0c1aabcc8a76d59d1d59bf11ec840d'
    a.out.mkdir(exist_ok=False)
    result=dict(complete=False,EXE_SHA256=sha256(exe).hexdigest(),cases=[])
    def save():
        (a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    positives=shift_cases() if a.group2 else double_shift_cases()
    cases=[(*item,1)for item in positives]
    if not a.group2:
        cases.extend([
            ('double-shift-limit-before-immediate','fa0fa406ffff01',literal(ip=0x7c01,retired=1),{},2),
            ('double-shift-zero-validates-limit','fa660fac06fdff00',literal(ip=0x7c01,retired=1),{},2),
        ])
    if a.only:
        cases=[case for case in cases if a.only==case[0]]
    assert cases
    try:
        for name,hexcode,wanted,changes,stop in cases:
            assert time.monotonic()-started<150
            sector=bytes.fromhex(hexcode).ljust(510,b'\0')+b'\x55\xaa'
            image=sector+bytes(737280-512)
            cold=owned_removable_firmware(initial(sector,rom,9))
            expected=bytearray(cold)
            for at,value in changes.items():
                expected[at:at+len(value)]=value
            if stop==2:expect_real_fault(wanted,expected)
            g=run(exe,image,initial_RAM=cold,host_clock=lambda *_:0,seconds=5,native_guard=16000000)
            row=dict(name=name,complete=False,wanted=wanted,actual=g['state'],
                     stop=g['stop'],RAM_equal=g['effective_RAM']==expected)
            if stop==2:row['diagnostic']=g['diagnostic']
            result['cases'].append(row)
            save()
            assert g['state']==wanted and g['stop']==stop and row['RAM_equal'],row
            assert g['scratch']==bytes(8388608) and g['native_completed']
            assert not g['handles'] and not g['allocations'] and not g['scratch_exists']
            assert g['pending']==g['ISR']==g['shadow']==0 and g['input_unchanged']
            assert g['INT09_restored'] and g['INT24_restored'] and g['exit_code']==(0 if stop==1 else 2)
            row['complete']=True
        result['complete']=True
        print('PASS',len(cases),'cold shifts and preserved boundaries',flush=True)
    except BaseException as err:
        result['error']=repr(err)
        raise
    finally:
        result['seconds']=time.monotonic()-started
        result['source_bookends']=a.exe.read_bytes()==exe and a.rom.read_bytes()==rom
        save()

if __name__=='__main__':
    main()
