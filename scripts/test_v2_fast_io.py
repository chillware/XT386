"""Literal byte-port/FLAGS/alias controls for the fast-I/O replacement.

Expected architecture and RAM come from the existing independent public
fixtures, not a candidate/reference snapshot. No physical port passthrough.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,subprocess
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import literal,port_cases,pic_cases,nmi_cases,pic_interrupt_case
from test_v2_floppy_media import owned_removable_firmware
from test_bios_post import initial

H=lambda b:hashlib.sha256(b).hexdigest()


def cases():
    yield from port_cases()
    yield from pic_cases()
    yield from nmi_cases()
    raw,state,changes=pic_interrupt_case()
    yield('PIC-actual-IRQ',raw,state,changes,{},dict(clock_irq_at=256))
    # Actual guest PUSH/POPF creates these flags; IF/DF never enter host FLAGS.
    for name,body,flags,n in (
        ('CLI-preserves-arithmetic','fa68d70a9dfaf4',0x8d7,5),
        ('STI-shadow-next-CLI','fa68d7089dfb90faf4',0x8d7,7)):
        raw=bytes.fromhex(body)
        yield(name,body,literal([0,0,0,0,0x7c00,0,0,0],flags=flags,ip=0x7c00+len(raw),retired=n),
              {0x7bfe:bytes.fromhex('d70a'if name.startswith('CLI')else'd708')})

def dma_page_cases(build, out):
    from v2_dma_cases import boundaries, cases as real_dma_cases, protected_cases
    for name, code, state, changes, _, dma in (
            *real_dma_cases(literal), *protected_cases(literal, build, out)):
        if name in {'DMA-all-pages', 'DMA-AT-page-mapper', 'DMA-PE16-84-delay',
                    'DMA-PE32-84-delay', 'DMA-paging-CR3-A20-lifetime'}:
            yield name, code, state, changes, {}, dict(DMA=dma)
    for name, code, state, _, dma in boundaries(literal):
        if name in {'DMA-frontier-unmodeled-page-mirror', 'DMA-frontier-odd-DMA2'}:
            yield name, code, state, {}, {}, dict(DMA=dma, exit=2, stop=2)


def absent_serial_cases():
    # Selected inner inventory has no UART,independent of outer COM hardware.
    for base in (0x3f8,0x2f8,0x3e8,0x2e8):
        for offset in range(8):
            for value in (0,0xa5,0xff):
                port=base+offset
                raw=bytes.fromhex('fa68d7089d66b8ddccbbaa66ba')+(0x55660000+port).to_bytes(4,'little')+bytes((0xec,0xb0,value,0xee,0xec,0xf4))
                regs=[0xaabbccff,0,0x55660000+port,0,0x7c00,0,0,0]
                yield(f'absentUART-{port:04x}-{value:02x}',raw.hex(),literal(regs,0x8d7,0x7c00+len(raw),10),{0x7bfe:bytes.fromhex('d708')})

    # Unknown neighbors and unsupported wide buses must remain closed.
    for port in (0x3e7,0x3f0,0x2e7,0x2f0):
        raw=bytes.fromhex('fa68d7089d66b8ddccbbaa66ba')+(0x55660000+port).to_bytes(4,'little')+b'\xec'
        yield(f'absentUART-neighbor-{port:04x}',raw.hex(),literal([0xaabbccdd,0,0x55660000+port,0,0x7c00,0,0,0],0x8d7,0x7c00+len(raw)-1,5),{0x7bfe:bytes.fromhex('d708')},{},dict(stop=2,exit=2))
    for width,op in((2,b'\xed'),(4,b'\x66\xed')):
        raw=bytes.fromhex('fa68d7089d66b8ddccbbaa66baf8036655')+op
        yield(f'absentUART-wide-{width}',raw.hex(),literal([0xaabbccdd,0,0x556603f8,0,0x7c00,0,0,0],0x8d7,0x7c00+len(raw)-len(op),5),{0x7bfe:bytes.fromhex('d708')},{},dict(stop=2,exit=2))


def absent_serial_vm_cases(build,out):
    from v2_v86_execution_cases import make,BASE
    for port in (0x3f8,0x2f8,0x3ea,0x2ef):
        r=BASE.copy();r[0]=0xaabbccff;r[2]=(BASE[2]&~65535)|port
        for iopl in (0,3):
            flags=0x20002|(iopl<<12)
            yield make('absentUART-'+str(port)+'-'+str(iopl),[f'mov dx,{port}','in al,dx','out dx,al'],r,flags,literal,build,out,pg=True,tss=True,port=port,touches=((16,False),),vm_flags=flags,stop=5,diag=(6,0,0))
        r=BASE.copy();r[2]=(BASE[2]&~65535)|port
        yield make('absentUART-deny-'+str(port),[f'mov dx,{port}'],r,0x20002,literal,build,out,pg=True,tss=True,port=port,bitmap=1<<(port&7),touches=((16,False),),vm_flags=0x20002,terminal='in al,dx',stop=5,diag=(13,0,0),ip=0x503,retired_body=1)

def vm_cases(build,out):
    from v2_v86_execution_cases import make,BASE
    def item(name,body,regs=None,**kw):
        flags=kw.pop('flags',0x23002)
        # The retained default terminal is UD2. After its admitted #UD support,
        # this deliberately invalid IDT reports vector6/stop5,with the same
        # completed I/O CPU and RAM. Explicit unsupported terminals stay2.
        if 'terminal'not in kw:kw.update(stop=5,diag=(6,0,0))
        return make('fastIO-'+name,body,BASE.copy()if regs is None else regs,flags,literal,build,out,pg=True,vm_flags=flags,**kw)
    regs=BASE.copy();regs[0]=0xaabbcc00
    yield item('IN-immediate',['in al,20h'],regs,tss=True,touches=((16,False),))
    regs=regs.copy();regs[2]=0x55660020
    yield item('IN-DX',['mov dx,20h','in al,dx'],regs,tss=True,touches=((16,False),))
    regs=BASE.copy();regs[0]=0xaabbcc00
    yield item('OUT-IN-selector',['mov al,0bh','out 20h,al','in al,20h'],regs,tss=True,touches=((16,False),))
    yield item('IOPL0-bitmap-allows',['in al,20h'],regs,flags=0x20002,tss=True,touches=((16,False),))
    yield item('CLI-STI-shadow',['sti','nop','cli'])
    yield item('bitmap-denies-before-device',[],tss=True,bitmap=1,touches=((16,False),),terminal='out 20h,al',stop=5,diag=(13,0,0),ip=0x500,retired_body=0)
    yield item('CLI-IOPL0',[],flags=0x20002,terminal='cli',stop=5,diag=(13,0,0),ip=0x500,retired_body=0)
    yield item('prefix-CLI-IOPL0',[],flags=0x20002,terminal='db 66h,0fah',stop=5,diag=(13,0,0),ip=0x500,retired_body=0)
    yield item('no-TSS-closed',[],terminal='in al,20h',ip=0x500,retired_body=0)
    # The later wide-VGA decoder checks both TSS permissions before its
    # non-VGA profile stop. Its supervisor bitmap read sets this PTE A bit.
    yield item('word-IN-closed',[],tss=True,touches=((16,False),),terminal='in ax,20h',ip=0x500,retired_body=0)
    regs=BASE.copy();regs[0]=0xaabbccff
    q=item('slave-IN-bitmap-allows',['in al,0a1h'],regs,tss=True,port=0xa1,touches=((16,False),));q[5]['slave_mask']=255;yield q
    regs=BASE.copy();regs[0]=0xaabbcc5a
    q=item('slave-OUT-IN-bitmap-allows',['mov al,5ah','out 0a1h,al','in al,0a1h'],regs,tss=True,port=0xa1,touches=((16,False),));q[5]['slave_mask']=0x5a;yield q
    q=item('slave-bitmap-denies-before-device',[],tss=True,port=0xa1,bitmap=2,touches=((16,False),),terminal='out 0a1h,al',stop=5,diag=(13,0,0),ip=0x500,retired_body=0);q[5]['slave_mask']=255;yield q
    regs=BASE.copy();regs[0]=0xaabbcc00
    allowed=item('CMOS-diagnostic-bitmap-allows',
                 ['mov al,8eh','out 70h,al','in al,71h'],regs,
                 flags=0x20002,tss=True,port=0x71,touches=((16,False),))
    allowed[5]['CMOS_selector']=0x8e
    yield allowed
    regs=BASE.copy();regs[0]=0xaabbcc8e
    denied=item('CMOS-diagnostic-bitmap-denies',['mov al,8eh','out 70h,al'],
                regs,flags=0x20002,tss=True,port=0x71,bitmap=2,touches=((16,False),),
                terminal='in al,71h',stop=5,diag=(13,0,0),ip=0x504,retired_body=2)
    denied[5]['CMOS_selector']=0x8e
    yield denied


def boundary_cases(build,out):
    from v2_v86_execution_cases import make,BASE
    for name,body,flags,terminal,stop,diag in(
        ('pending-CLI',['cli'],0x23002,'db 0fh,0bh',5,(6,0,0)),
        ('pending-GP',[],0x20002,'cli',5,(13,0,0)),
        # MZ firmware's real IVT bytes are not a valid protected IDT8 gate:
        # original386 IDT index8 + IDTbit + externalbit = 8*8+2+1 =43h.
        ('pending-IRQ-entry',[],0x23202,'db 0fh,0bh',4,(13,0x43,0))):
        item=make('fastIO-'+name,body,BASE.copy(),flags,literal,build,out,vm_flags=flags,terminal=terminal,
                  stop=stop,diag=diag,delay_iterations=300,ip=0x500 if name=='pending-GP'else None)
        item[5].update(clock_irq_at=256,pending=1)
        yield item
    for error in(5,None):
        item=make('fastIO-bitmap-read-'+('error'if error else'short'),[],BASE.copy(),0x23002,literal,build,out,
                  tss=True,terminal='in al,20h',stop=3,ip=0x500,retired_body=0)
        item[5].update(fail=dict(operation='read',position=65536,partial=10,error=error),frames=1024,native_error=error if error else 0xff01)
        yield item


def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True)
    p.add_argument('--expected-exe',required=True);p.add_argument('--rom',type=Path,required=True)
    p.add_argument('--absent-serial',action='store_true',help='Literal no-UART selected inventory;future UART binding replaces absence')
    p.add_argument('--dma-page',action='store_true',help='Literal AT page mapper and surrounding device boundaries')
    p.add_argument('--out',type=Path,required=True);p.add_argument('--only',nargs='+');p.add_argument('--v86',action='store_true');p.add_argument('--boundaries',action='store_true');a=p.parse_args()
    assert not(a.v86 and a.boundaries)
    assert not a.dma_page or not (a.v86 or a.boundaries or a.absent_serial)
    assert not a.out.exists();blob=a.exe.read_bytes();rom=a.rom.read_bytes()
    assert len(a.expected_exe)==64 and H(blob)==a.expected_exe
    assert H(rom)=='21ad46a0bcf85261c283f9b00d5871984c0c1aabcc8a76d59d1d59bf11ec840d'
    files=[a.exe,a.rom,Path(__file__),*[ROOT/'scripts'/n for n in('v2_harness.py','test_v2_core.py','test_v2_floppy_media.py','test_bios_post.py')]]
    if a.v86 or a.boundaries:files.append(ROOT/'scripts/v2_v86_execution_cases.py')
    if a.dma_page:files.append(ROOT/'scripts/v2_dma_cases.py')
    pins={str(p):H(p.read_bytes())for p in files};rows=[];builds=[]
    a.out.mkdir();record=dict(complete=False,scope=__doc__,source_pins=pins,cases=rows,builds=builds,original_seconds=180,per_call_seconds=10)
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    save()
    def build(source,target):
        argv=[str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(target),str(source)]
        with target.with_suffix('.stdout').open('xb')as o,target.with_suffix('.stderr').open('xb')as e:
            child=subprocess.Popen(argv,stdout=o,stderr=e);b=dict(PID=child.pid,argv=argv);builds.append(b);save()
            b.update(wait=child.wait(timeout=10),forced=False,EOF=True);save()
        assert b['wait']==0
    try:
        for item in (dma_page_cases(build,a.out)if a.dma_page else absent_serial_vm_cases(build,a.out)if a.absent_serial and a.v86 else absent_serial_cases()if a.absent_serial else boundary_cases(build,a.out)if a.boundaries else vm_cases(build,a.out)if a.v86 else cases()):
            if a.only and item[0]not in a.only:continue
            assert time.monotonic()-START<170,'Original public-control bound'
            name,code,expected,changes=item[:4];raw=bytes.fromhex(code)if isinstance(code,str)else code
            assert len(raw)<=510 or(len(raw)==512 and raw[-2:]==b'\x55\xaa')
            sector=raw if len(raw)==512 else raw.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
            cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            meta=item[5]if len(item)>5 and isinstance(item[5],dict)else{}
            at=meta.get('clock_irq_at')
            machine=[None]
            def observe(u,pc,size,m):machine[0]=(u,0x10100+m['data_file_offset']+m['arch']+136)
            def clock():return int(at is not None and machine[0]is not None and int.from_bytes(machine[0][0].mem_read(machine[0][1],4),'little')>=at)
            g=run(blob,image,initial_RAM=cold,host_clock=clock,observer=observe,observer_points=('step',),seconds=10,native_guard=16000000,outer_frame_paragraphs=meta.get('frames',16384),fail=meta.get('fail'))
            row=dict(name=name,PASS=False,expected=expected,actual=g['state'],
                     CPU_equal=g['state']==expected,RAM_equal=g['effective_RAM']==ram,
                     screen_equal=g['screen']==bytes(ram[0xb8000:0xbc000]),
                     cleanup={k:g[k]for k in('native_completed','exit_code','stop','handles','allocations','scratch_exists','INT24_restored','INT09_restored','input_unchanged')},
                     PIC=g['PIC'],NMI=g.get('NMI_control_raw'),pending=g['pending'],ISR=g['ISR'],shadow=g['shadow'],provider_failures=g['provider_failures'],
                     protected_diagnostic=g['protected_diagnostic'],system=g['system'],actual_report=g['report'])
            rows.append(row)
            if a.dma_page:row['DMA']=g['DMA']
            for key in('effective_RAM','scratch'):
                (a.out/(name+'-'+key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
            save()
            assert row['CPU_equal']and row['RAM_equal']and row['screen_equal'],name
            if a.v86 or a.boundaries:
                assert g['native_completed']and g['exit_code']==2 and g['stop']==item[5]['stop']
                assert g['protected_diagnostic']==dict(zip(('vector','error','reason'),item[5]['diagnostic'])),(name,g['protected_diagnostic'],item[5]['diagnostic'])
                assert g['system']==dict(TR=item[5]['TR'],LDTR=[0]*6)
            else:assert g['native_completed']and g['exit_code']==meta.get('exit',0)and g['stop']==meta.get('stop',1) # explicit public HLT or named closed bus
            assert g['pending']==meta.get('pending',0)and not g['ISR']and not g['shadow']
            if 'slave_mask'in meta:assert g['PIC8259']['mask1']==meta['slave_mask']
            if 'CMOS_selector' in meta:assert g['NMI_control_raw']==meta['CMOS_selector']
            if 'DMA' in meta:assert g['DMA']==meta['DMA'] and not any(g['scratch'])
            if 'fail'in meta:
                assert len(g['provider_failures'])==1
                failure=g['provider_failures'][0]
                assert all(failure[k]==v for k,v in dict(operation='read',position=65536,actual_partial_bytes=10,error=meta['fail']['error']).items())
                import re
                assert int(re.search(r'^NATIVEERR=([0-9A-F]{4})',g['report'],re.M).group(1),16)==meta['native_error']
                assert int(re.search(r'^FRAME_COUNT=([0-9A-F]{4})',g['report'],re.M).group(1),16)==3
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
            if name.startswith('nmi-'):assert g['NMI_control_raw']==item[5]
            row['PASS']=True;save()
        assert rows and (not a.only or {row['name'] for row in rows}==set(a.only))
        record['complete']=True
    except BaseException as e:record['error']=repr(e);raise
    finally:
        record.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()));save()
    print('PASS',len(rows),'cold literal byte-port/FLAGS/alias/cleanup controls')


if __name__=='__main__':main()
