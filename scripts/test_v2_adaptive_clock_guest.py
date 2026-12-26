"""Cold public609-instruction custom IRQ0;literal full CPU/RAM/IRR oracle.

The host supplies elapsed ticks,not an accepted IRQ or handler result. The
guest installs its own vector,preserves AX/CX,executes600 LOOPs,counts the
interrupt,issues EOI and IRETs. Two acceptances must remain pending-safe.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct,re
from pathlib import Path
from build_v2 import layout
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from unicorn import UC_HOOK_MEM_WRITE


def retained_short(a):
    """Original clock equations in the current MZ,not a repaired flat shim."""
    exe=a.exe.read_bytes();m=layout(exe[32:]);data=0x10100+m['data_file_offset'];rows=[]
    names={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',a.exe.with_name('native.map').read_text(),re.M)}
    cases=(('owned',300,'',False,(0,10),321,[256],10,9,0),
           ('zero-elapsed',300,'',False,(0,),304,[],0,0,0),
           ('retirement-carry',65535,'',False,(0,),65539,[],0,0,0),
           ('custom08',300,'c7062000807dc70622000000',False,(0,10),312,[256],0,0,0),
           ('custom08-one-tick',300,'c7062000807dc70622000000',False,(0,1),312,[256],0,0,0),
           ('custom1C',300,'c7067000807dc70672000000',False,(0,10),324,[256],1,0,0),
           ('masked',300,'',True,(0,10),323,[304],10,9,0),
           ('midnight',300,'66c7066c04ab001800',False,(0,10),324,[256],5,9,1),
           ('midnight-roll-wrap',300,'66c7066c04ab001800c6067004ff',False,(0,10),325,[256],5,9,0),
           ('masked-multiple-days',800,'',True,(0,0x1800af,0x1800ae,0x1800ad),823,[804],0x1800ad,3*0x1800b0-4,2),
           ('outer-midnight',300,'',False,(0x1800ae,3),321,[256],5,4,0),
           ('spacing',10000,'',False,tuple(range(41)),10055,[256,4352,8448],38,35,0))
    a.out.mkdir();record=dict(complete=False,EXE=hashlib.sha256(exe).hexdigest(),cases=rows,qualification='Retained original short-handler CPU/fullRAM clock equations in the current cold MZ;old flat-shim failure remains separate.')
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    save()
    try:
        for name,count,prefix,masked,source,steps,accepts,ticks,folded,roll in cases:
            assert time.monotonic()-START<120
            code=bytes.fromhex(prefix)+bytes([0xfa if masked else 0xfb])+b'\xb9'+struct.pack('<H',count)+b'\xe2\xfe'+(b'\xfb\x90'if masked else b'')+b'\xfa\xf4'
            sector=bytearray(512);sector[:len(code)]=code;sector[510:]=b'\x55\xaa'
            if name.startswith('custom'):
                body=bytes.fromhex('50fe060050b020e62058cf'if name.startswith('custom08')else'fe060005cf');sector[384:384+len(body)]=body
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));want=bytearray(cold)
            struct.pack_into('<I',want,0x46c,ticks);want[0x470]=roll;return_ip=0x7c08 if masked else 0x7c04+len(bytes.fromhex(prefix))
            if name.startswith('custom08'):
                want[0x20:0x24]=struct.pack('<HH',0x7d80,0);want[0x5000]=1
                struct.pack_into('<4H',want,0x7bf8,0,return_ip,0,0x202)
            elif accepts:
                if name=='custom1C':want[0x70:0x74]=struct.pack('<HH',0x7d80,0);want[0x900]=1
                struct.pack_into('<8H',want,0x7bf0,0xff33,0xf000,0x287 if name.startswith('midnight')else 0x297,0,0,return_ip,0,0x202)
            machine=[None];observed=[]
            def observe(u,pc,size,unused):
                if machine[0]is not None:return
                machine[0]=u;at=data+names['v2_irq_acceptances']
                def accepted(v,access,address,width,value,unused):
                    if address==at and width==2:observed.append(int.from_bytes(v.mem_read(data+m['arch']+136,4),'little'))
                u.hook_add(UC_HOOK_MEM_WRITE,accepted,begin=at,end=at+1)
            def clock():
                n=0 if machine[0]is None else int.from_bytes(machine[0].mem_read(data+m['arch']+136,4),'little')//256
                return source[min(n,len(source)-1)]
            image=bytes(sector)+bytes(737280-512)
            g=run(exe,image,initial_RAM=cold,observer=observe,observer_points=('step',),host_clock=clock,seconds=20,native_guard=16000000)
            row=dict(name=name,PASS=False,actual=g['state'],actual_acceptances=observed);rows.append(row);save()
            assert g['state']==literal(ip=0x7c00+len(code),retired=steps),(name,g['state'])
            assert g['effective_RAM']==want and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000],name
            assert observed==accepts,(name,observed,accepts)
            assert g['pending']==int(name=='spacing')and g['ISR']==g['shadow']==0
            assert g['native_completed']and g['exit_code']==0 and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            for field,value,width in(('v2_clock_folded',folded,4),('v2_clock_due',int(name=='spacing'),4),('v2_clock_credit',0,1)):
                assert int.from_bytes(machine[0].mem_read(data+names[field],width),'little')==value,(name,field)
            row['PASS']=True;save()
        record['complete']=True
    except BaseException as e:record['error']=repr(e);raise
    finally:record['seconds']=time.monotonic()-START;save()
    print('PASS',len(rows),'cold retained timer equations/fullCPU/fullRAM/IRR/cleanup')


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--baseline',action='store_true');p.add_argument('--short-controls',action='store_true')
    p.add_argument('--firmware-debug-vector', action='store_true', help='Expect the owned INT 68h firmware vector')
    a=p.parse_args();assert not a.out.exists()
    if a.firmware_debug_vector and a.short_controls:
        p.error('--firmware-debug-vector applies to the long IRQ0 control')
    if a.short_controls:return retained_short(a)
    exe=a.exe.read_bytes();m=layout(exe[32:]);data=0x10100+m['data_file_offset']
    names={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',a.exe.with_name('native.map').read_text(),re.M)}
    code=bytes.fromhex('fac7062000007dc70622000000c70600050000fb803e00050272f9faf4')
    # AX/CX saves;600 LOOPs;counter;EOI;CX/AX restores;IRET =609 retirements.
    handler=bytes.fromhex('5051b95802e2fefe060005b020e6205958cf')
    boot=bytearray(512);boot[:len(code)]=code;boot[256:256+len(handler)]=handler;boot[510:]=b'\x55\xaa'
    image=bytes(boot)+bytes(737280-512);cold=owned_removable_firmware(initial(boot,a.rom.read_bytes(),9))
    want=bytearray(cold);want[0x20:0x24]=struct.pack('<HH',0x7d00,0);want[0x500:0x502]=b'\x02\0'
    if a.firmware_debug_vector:
        want[0x1a0:0x1a4] = bytes.fromhex('80ff00f0')
    want[0x7bf6:0x7c00]=struct.pack('<5H',0,0,0x7c14,0,0x297)
    expected=literal(flags=0x46,ip=0x7c1d,retired=4965 if a.baseline else 13049)
    accepts=[256,4352 if a.baseline else 12436];machine=[None];observed=[]
    def observe(u,pc,size,unused):
        if machine[0]is not None:return
        machine[0]=u;at=data+names['v2_irq_acceptances']
        def accepted(v,access,address,width,value,unused):
            if address==at and width==2:observed.append(int.from_bytes(v.mem_read(data+m['arch']+136,4),'little'))
        u.hook_add(UC_HOOK_MEM_WRITE,accepted,begin=at,end=at+1)
    def clock():return 0 if machine[0]is None else int.from_bytes(machine[0].mem_read(data+m['arch']+136,4),'little')//256
    a.out.mkdir();r=dict(complete=False,baseline=a.baseline,EXE=hashlib.sha256(exe).hexdigest(),expected=expected,expected_acceptances=accepts,bound=30,qualification=__doc__,firmware_debug_vector=a.firmware_debug_vector)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    save()
    try:
        g=run(exe,image,initial_RAM=cold,observer=observe,observer_points=('step',),host_clock=clock,seconds=30,native_guard=8000000)
        r.update(actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file','extra_files')},actual_acceptances=observed);save()
        for k in('effective_RAM','scratch','screen'):(a.out/(k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
        assert g['state']==expected,(g['state'],expected)
        assert g['effective_RAM']==want and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        assert observed==accepts,(observed,accepts)
        assert g['pending']==1 and g['ISR']==g['shadow']==0
        assert g['native_completed']and g['stop']==1 and g['exit_code']==0
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()
    print('PASS cold609-instruction IRQ0/fullCPU/fullRAM/pending/cleanup;baseline',a.baseline)


if __name__=='__main__':main()
