"""Literal native-port routing controls,not a VGA renderer or Windows pass."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,subprocess,struct
from itertools import product
from pathlib import Path
from v2_harness import run
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from common import ROOT


def vm_cases(build,out):
    from v2_v86_execution_cases import make,BASE
    # In-byte and crossed-byte permissions must both reject the whole access
    # before the device sees any byte. Deny only the last requested port.
    for port,width,write,deny in product((0x3c4,0x3c7),(1,2,4),(False,True),(False,True)):
        regs=BASE.copy();regs[2]=0x55660000|port
        if not deny and not write:
            mask=(1<<(width*8))-1
            regs[0]=(regs[0]&~mask)|sum((((port+i)*17+3)&255)<<(8*i)for i in range(width))
        op=('out dx,'if write else'in ')+('al'if width==1 else'ax'if width==2 else'eax')+(''if write else',dx')
        bit=(port&7)+width-1
        yield make(f'VGA-{port:x}-{width}-{write}-{deny}',
                   [f'mov dx,{port}']+([]if deny else[op]),regs,0x20002,literal,build,out,
                   pg=True,vm_flags=0x20002,tss=True,port=port,bitmap=(1<<bit)if deny else 0,
                   touches=((16,False),),terminal=op if deny else'db 0fh,0bh',
                   retired_body=1 if deny else 2,ip=0x503 if deny else None,
                   stop=5,diag=(13 if deny else 6,0,0)),port,width,write,deny


def cases():
    for port in range(0x3b0,0x3e0):
        for write in(False,True):yield port,1,write,'vga',False
    for width in(2,4):
        for port in(0x3b0,0x3c4,0x3dc):
            for write in(False,True):yield port,width,write,'vga',False
    for port in (0x3af,0x3e0):
        for write in(False,True):yield port,1,write,'empty',False
    for port,width in((0x3df,2),(0x3de,4)):
        for write in(False,True):yield port,width,write,'closed',False
    # Immediate ports are8-bit,not aliases of03CCh/03D4h.
    for write in(False,True):yield 0xd4,2,write,'closed',True


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--first-only',action='store_true');p.add_argument('--v86',action='store_true');p.add_argument('--aperture',action='store_true');p.add_argument('--gc-alias',action='store_true');p.add_argument('--native-probe',action='store_true');p.add_argument('--fixture-boundary',action='store_true');a=p.parse_args();assert not a.out.exists();a.out.mkdir(parents=True)
    exe=a.exe.read_bytes();rom=a.rom.read_bytes();rows=[];r=dict(complete=False,EXE_SHA256=hashlib.sha256(exe).hexdigest(),cases=rows,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    def build(source,target):
        with target.with_suffix('.stdout').open('xb')as o,target.with_suffix('.stderr').open('xb')as e:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(target),str(source)],stdout=o,stderr=e)
            receipt=dict(PID=child.pid,source=str(source));r.setdefault('builds',[]).append(receipt);save()
            receipt.update(numeric_wait=child.wait(timeout=10),forced=False,EOF=True);save()
        assert receipt['numeric_wait']==0
    selected=[(0x3cc,1,False,'vga',False)]if a.first_only else list(cases())
    try:
        if a.fixture_boundary:
            raw=bytes.fromhex('fa66b8ddccbbaabacc03ecf4');sector=raw.ljust(510,b'\0')+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,rom,18))
            def failed(p,w):raise RuntimeError('Deliberate unmodeled device')
            for name,callback in(('missing',None),('raises',failed),('invalid-byte',lambda p,w:None)):
                g=run(exe,sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=5,native_guard=4000000,host_video_input=callback,retain_incomplete=True)
                row=dict(name=name,PASS=False,actual=g['state'],boundary=g['incomplete_boundary']);rows.append(row);save()
                assert not g['native_completed']and g['exit_code']is None and g['stop']==0
                assert g['state']['registers'][0]==0xaabbccdd and g['state']['retired']==3
                assert 'placeholder discarded'in g['incomplete_boundary']
                row['PASS']=True;save()
            r['complete']=True;print('PASS3 fixture-failure boundaries,no guest AL/retirement publication,no false cleanup/exit',flush=True);return
        if a.native_probe:
            binary=a.out/'VGA.sector';build(ROOT/'src/guest/vga_passthrough.asm',binary)
            sector=binary.read_bytes();assert len(sector)==512 and sector[-2:]==b'\x55\xaa'
            ip=struct.unpack_from('<H',sector,sector.index(b'VGAPORT1')+8)[0]
            cold=owned_removable_firmware(initial(sector,rom,18));ram=bytearray(cold)
            ram[0x4000]=0x67;ram[0x6ffc:0x7000]=bytes.fromhex('0f000200')
            regs={'index':0,'mask':15};events=[]
            def receive(p,w):
                assert w==1
                value=0x67 if p==0x3cc else regs['index']if p==0x3c4 else regs['mask']if p==0x3c5 else None
                assert value is not None;events.append(['IN',p,value]);return value
            def send(p,w,v):
                assert w==1 and p in(0x3c4,0x3c5);events.append(['OUT',p,v]);regs['index'if p==0x3c4 else'mask']=v
            want=literal([0xbeef,0,0,0,0x7000,0,0,0],ip=ip,retired=55)
            g=run(exe,sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=8000000,host_video_input=receive,host_video_output=send)
            row=dict(name='native-public-probe-fixture',PASS=False,expected=want,actual=g['state'],events=events,report=g['report']);rows.append(row);save()
            assert g['state']==want,(want,g['state'])
            assert g['effective_RAM']==ram and g['screen']==cold[0xb8000:0xbc000]
            assert regs==dict(index=0,mask=15)
            assert events==[['IN',0x3cc,0x67],['IN',0x3c4,0],['OUT',0x3c4,2],['IN',0x3c5,15],['OUT',0x3c5,0],['IN',0x3c5,0],['OUT',0x3c5,15],['OUT',0x3c4,0]]
            assert g['native_completed']and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;r['complete']=True;print('PASS public native probe literal fixture,55ret,restored card registers/cell',flush=True);return
        if a.aperture:
            for at in (0xa0000,0xaffff,0xb0000,0xbffff):
                segment=at>>4;offset=at&15
                # Ordinary guest segment load/store/read; no harness injection
                # into the device aperture. The host fixture is byte-addressed,
                # so this proves mapping/aliasing,not VGA planar write modes.
                raw=bytes.fromhex('fab8')+segment.to_bytes(2,'little')+bytes.fromhex('8ed8c606')+offset.to_bytes(2,'little')+bytes.fromhex('5aa0')+offset.to_bytes(2,'little')+b'\xf4'
                sector=raw.ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,rom,18));ram=bytearray(cold);ram[at]=0x5a
                want=literal([segment&0xff00|0x5a,0,0,0,0x7c00,0,0,0],ip=0x7c00+len(raw),retired=6)
                want['segments'][3]=segment;want['bases'][3]=segment*16
                g=run(exe,sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=5,native_guard=4000000)
                row=dict(name=f'aperture-{at:05X}',PASS=False,expected=want,actual=g['state'],report=g['report']);rows.append(row);save()
                assert g['state']==want and g['effective_RAM']==ram
                assert g['scratch']==bytes(8388608),'Device memory leaked to RAM backing'
                assert g['screen']==ram[0xb8000:0xbc000]
                assert g['stop']==1 and g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
                row['PASS']=True;save()
            gc_index=22 if a.gc_alias else 6
            raw=bytes.fromhex('faba ce03 b8')+bytes([gc_index,1])+bytes.fromhex('ef b90000 e2fe f4')
            sector=raw.ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,rom,18));events=[]
            def receive(p,w):assert(p,w)==(0x3ce,1);events.append(['IN',p,gc_index]);return gc_index
            def send(p,w,v):assert w==1;events.append(['OUT',p,v])
            want=literal([0x100+gc_index,0,0x3ce,0,0x7c00,0,0,0],ip=0x7c00+len(raw),retired=65542)
            g=run(exe,sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=40000000,host_video_input=receive,host_video_output=send)
            row=dict(name='graphics-no-heartbeat-at-65536',PASS=False,expected=want,actual=g['state'],events=events,report=g['report']);rows.append(row);save()
            assert g['state']==want and g['effective_RAM']==cold
            assert g['screen']==cold[0xb8000:0xbc000]
            assert 'HEARTBEATS=00000000' in g['report'],'Cleanup can restore an illegal overlay;check actual update count too'
            assert events==[['OUT',0x3ce,gc_index],['OUT',0x3cf,1],['IN',0x3ce,gc_index]]
            assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
            r['complete']=True;print('PASS',len(rows),'direct aperture/fullRAM/no-backing controls',flush=True);return
        if a.v86:
            from v2_v86_execution_cases import BASE
            for item,port,width,write,deny in vm_cases(build,a.out):
                assert time.monotonic()-START<180
                name,code,want,changes,_,meta=item
                sector=bytes.fromhex(code).ljust(510,b'\0')+b'\x55\xaa'
                cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold)
                # The cold firmware's default INT 68h vector materializes with RAM page zero.
                ram[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')
                for at,value in changes.items():ram[at:at+len(value)]=value
                events=[]
                def receive(p,w):
                    assert w==1;value=(p*17+3)&255;events.append(['IN',p,value]);return value
                def send(p,w,v):assert w==1;events.append(['OUT',p,v])
                g=run(exe,sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=16000000,host_video_input=receive,host_video_output=send)
                expected_events=[]if deny else[['OUT'if write else'IN',port+i,(BASE[0]>>(8*i))&255 if write else((port+i)*17+3)&255]for i in range(width)]
                row=dict(name=name,PASS=False,expected=want,actual=g['state'],events=events,diagnostic=g['protected_diagnostic'],report=g['report']);rows.append(row);save()
                assert g['state']==want,(name,'CPU',want,g['state'])
                assert g['effective_RAM']==ram,(name,'full RAM')
                assert events==expected_events,(name,'device effects',events,expected_events)
                assert g['protected_diagnostic']==dict(zip(('vector','error','reason'),meta['diagnostic']))
                assert g['stop']==meta['stop']and not g['pending']and not g['ISR']and not g['shadow']
                assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
                row['PASS']=True;save()
            r['complete']=True;print('PASS',len(rows),'paged V86 byte/word/dword bitmap controls',flush=True);return
        for port,width,write,route,imm in selected:
            assert time.monotonic()-START<180
            op=bytes([0xe7 if write else 0xe5,port])if imm else(bytes([0xee if write else 0xec])if width==1 else(bytes([0x66])if width==4 else b'')+bytes([0xef if write else 0xed]))
            prep=bytes.fromhex('fa66b8ddccbbaa66ba')+(0x11220000+port).to_bytes(4,'little')
            raw=prep+op+b'\xf4';sector=raw.ljust(510,b'\0')+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,rom,18));ram=bytes(cold);events=[]
            def receive(p,w):
                assert w==1;value=(p*17+3)&255;events.append(['IN',p,value]);return value
            def send(p,w,v):assert w==1;events.append(['OUT',p,v])
            regs=[0xaabbccdd,0,0x11220000+port,0,0x7c00,0,0,0]
            expected_events=[]
            if route=='vga':
                if write:
                    for i in range(width):
                        expected_events.append(['OUT',port+i,(0xaabbccdd>>(i*8))&255])
                        # Internal read of the actual GC index is side-effect-free;
                        # it gates the host heartbeat,not another guest I/O request.
                        if port+i==0x3cf:expected_events.append(['IN',0x3ce,(0x3ce*17+3)&255])
                else:
                    expected_events=[['IN',port+i,((port+i)*17+3)&255]for i in range(width)]
                    mask=(1<<(8*width))-1;regs[0]=(regs[0]&~mask)|sum(v<<(i*8)for i,(_,_,v)in enumerate(expected_events))
            elif route=='empty' and not write:
                regs[0]=(regs[0]&~0xff)|0xff
            closed=route=='closed'
            expected=literal(regs,ip=0x7c00+(len(prep)if closed else len(raw)),retired=3 if closed else 5)
            g=run(exe,sector+bytes(1474560-512),initial_RAM=cold,seconds=5,native_guard=4000000,host_video_input=receive,host_video_output=send)
            row=dict(name=f'{"OUT"if write else"IN"}-{port:04X}-{width}'+('-imm'if imm else''),route=route,PASS=False,expected=expected,actual=g['state'],events=events,stop=g['stop'],report=g['report']);rows.append(row);save()
            assert g['state']==expected,(row['name'],'architecture',expected,g['state'])
            assert g['effective_RAM']==ram and g['screen']==ram[0xb8000:0xbc000]
            assert events==expected_events,(row['name'],'ordered native port effects',events,expected_events)
            assert g['stop']==(2 if closed else 1)and g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']
            row['PASS']=True;save()
        r['complete']=True;print('PASS',len(rows),'literal VGA port order/value/width/span controls',flush=True)
    except BaseException as error:r['error']=repr(error);raise
    finally:r['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
