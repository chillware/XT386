"""Literal CPL0->CPL3 IRET and word RETF boundaries. Observe the paged CLI separately."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,itertools,json,os,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def descriptor(base,limit,access,flags=0):
    return struct.pack('<HHBBBB',limit&65535,base&65535,(base>>16)&255,access,flags|((limit>>16)&15),base>>24)


def v86_regression(a):
    """Reuse original literal VM-entry cases on the actual MZ packaging.

    The old flat single-step image has outgrown its loader layout. Stop at
    the next genuine guest boundary without changing CPU/RAM. This is an
    entry-state comparison,not a product-cleanup or completed guest run.
    """
    from v2_v86_entry_cases import make
    H=lambda b:hashlib.sha256(b).hexdigest();pins={str(q):H(q.read_bytes())for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_v86_entry_cases.py',ROOT/'scripts/v2_harness.py',*sorted((ROOT/'src/v2').glob('*.inc')))}
    r=dict(PID=os.getpid(),complete=False,cases=[],pins=pins,scope='Actual MZ VM-entry boundary/fullCPU/full8MiB;native guest intentionally incomplete;standalone cleanup tested separately')
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
    def build(src,dst):
        with dst.with_suffix('.stdout').open('xb')as out,dst.with_suffix('.stderr').open('xb')as err:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],cwd=ROOT,stdout=out,stderr=err);r.setdefault('builds',[]).append(dict(PID=child.pid));save()
            wait=child.wait(timeout=10);r['builds'][-1].update(numeric_wait=wait,forced=False);save();assert wait==0
    try:
        for name,cfg in(('CS32',dict(cs32=True)),('SS32-high-ESP',dict(ss32=True,linear=0x12ff6)),('paged-cross',dict(paging=True)),('paged-stale-frame',dict(paging=True,stale=True))):
            item=make(name,cfg,build,a.out,literal);raw=bytes.fromhex(item[1]);sector=raw+bytes(510-len(raw))+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));expected=bytearray(cold)
            for at,data in item[3].items():expected[at:at+len(data)]=data
            observed=[]
            def observer(u,pc,size,m):
                base=0x10100+m['data_file_offset']+m['arch'];flags=int.from_bytes(u.mem_read(base+132,4),'little')
                if flags&0x20000:observed.append(True);u.emu_stop()
            row=dict(name=name,complete=False,expected=item[2]);r['cases'].append(row);save()
            g=run(a.exe.read_bytes(),sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,observer=observer,observer_points=('step',),seconds=10,native_guard=32000000,retain_incomplete=True)
            row.update(actual=g['state'],stop=g['stop'],native_completed=g['native_completed'],RAM_equal=g['effective_RAM']==expected,pending=g['pending'],ISR=g['ISR']);save()
            assert observed and g['state']==item[2],(name,g['state'],item[2])
            assert g['effective_RAM']==expected,(name,'fullRAM',[(hex(i),x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],expected))if x!=y][:16])
            assert not g['pending']and not g['ISR']and not g['native_completed']
            row['complete']=True;save();print('PASS MZ VM boundary',name,flush=True)
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==v for q,v in pins.items()));save()


def check_cli(exe, image, cold, files, clock, want, expected, row, save):
    """Fresh run through CLI. No snapshot or changes to the return fixture."""
    from unicorn import UC_HOOK_MEM_WRITE
    # CLI at CPL3 with IOPL zero faults before clearing IF or retiring.
    # Its fetch sets PTE.A. IDT base is zero and page zero is absent.
    # A #PF can replace #GP. A second #PF requires #DF. Failure to
    # enter #DF shuts down the 386. XT386 retains the first diagnostic.
    faults = []
    def observe(machine, _pc, _size, layout):
        cr2 = 0x10100 + layout['data_file_offset'] + layout['arch'] + 120
        def record(_machine, _op, address, size, value, _data):
            if address == cr2 and value:
                faults.append(value)
        machine.hook_add(UC_HOOK_MEM_WRITE, record, begin=cr2, end=cr2+3)

    ram = bytearray(expected)
    ram[0xd008] |= 0x20
    cpu = dict(want, cr2=8*8)
    g = run(exe, image, initial_RAM=cold, extra_files=files, host_clock=clock,
            seconds=10, native_guard=32000000, observer=observe, observer_points=('start',))
    row['cli'] = dict(expected=cpu, cr2_writes=faults, ram_equal=g['effective_RAM']==ram,
                      **{k:g[k] for k in ('state','system','stop','exit_code','native_completed',
                                           'protected_diagnostic','GP_delivery','pending','ISR','shadow')})
    save()
    assert faults == [13*8, 14*8, 8*8], faults
    assert g['state'] == cpu, (g['state'], cpu)
    assert g['effective_RAM'] == ram, [(hex(i),x,y) for i,(x,y) in
                                      enumerate(zip(g['effective_RAM'],ram)) if x!=y][:16]
    assert g['system'] == row['actual']['system']
    assert g['protected_diagnostic'] == dict(vector=13,error=0,reason=0)
    d = g['GP_delivery']
    assert (d['primary_vector'],d['primary_error'],d['first_length']) == (13,0,1)
    assert (d['secondary_vector'],d['secondary_error'],d['nested_class']) == (14,0,2)
    assert g['native_completed'] and (g['stop'],g['exit_code']) == (5,2)
    assert not g['pending'] and not g['ISR'] and not g['shadow']
    assert not g['handles'] and not g['allocations'] and not g['scratch_exists']
    assert g['INT24_restored'] and g['INT09_restored']


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only');p.add_argument('--boundaries',action='store_true');p.add_argument('--extended',action='store_true');p.add_argument('--v86-regression',action='store_true')
    p.add_argument('--word',action='store_true',help='Verify five-word frames and mixed-width inner and outer stacks')
    p.add_argument('--retf',action='store_true',help='Use a four-word RETF frame and verify unchanged FLAGS')
    a=p.parse_args();a.out.mkdir(exist_ok=False)
    if a.retf:a.word=True
    if a.v86_regression:return v86_regression(a)
    H=lambda b:hashlib.sha256(b).hexdigest()
    pins={str(q):H(q.read_bytes())for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',*sorted((ROOT/'src/v2').glob('*.inc')))}
    r=dict(PID=os.getpid(),complete=False,cases=[],pins=pins,outer_seconds=240)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
    configs=[(cs,ss,ncs,nss,ldt,'valid')for cs,ss,ncs,nss,ldt in itertools.product((16,32),repeat=5)if ldt in(16,32)]
    # Last product coordinate is an independent GDT/LDT choice,not a size.
    if a.boundaries:configs=[(32,32,16,16,32,k)for k in('old-span','null-CS','CS-data','CS-NP','null-SS','SS-RPL','SS-readonly','SS-NP','IP-limit','SS-before-IP','RF','padding','retain-DS','conform-DS','cross-frame','ordinary-target')]
    if a.extended:configs=[(32,32,16,16,32,k)for k in('paging','provider-read-error','provider-read-short','pending','paging-ordinary-target')]
    if a.word:
        assert not a.boundaries and not a.extended
        configs=[(16,16,16,16,ldt,k)for ldt in (16,32) for k in
                 ('valid','cross-frame','old-span','CS-NP','SS-NP','SS-before-IP','paging')]
        configs.extend((16,32,16,outer,16,kind) for outer in (16,32)
                       for kind in ('inner-high-ESP','inner-64K-crossing'))
    save()
    try:
        for cs,ss,ncs,nss,ldtk,kind in configs:
            ldt=ldtk==32;name=f'CS{cs}-SS{ss}-to{ncs}-{nss}-'+('LDT'if ldt else'GDT')+'-'+kind
            if a.only and a.only!=name:continue
            assert time.monotonic()-START<220
            pg=kind in('paging','paging-ordinary-target');provider=kind.startswith('provider-')
            stack_page = 6 if a.word else 0x16
            def phys(at):return (({5:0x35000,stack_page:0x36000}.get(at>>12,at&~4095))|(at&4095))if pg else at
            source=(0x6ffc if a.retf else 0x6ffa if a.word else 0x16ff4 if ss==32 else 0x6ff4)if kind=='cross-frame'else(0x16fc0 if ss==32 else 0x6fc0)
            if kind=='inner-64K-crossing':
                source=0x10004-(8 if a.retf else 10)
            oldesp=source if a.word or ss==32 else 0xa5a50000|source
            csel=0x1f if ldt else 0x1b;ssel=0x27 if ldt else 0x23
            if kind=='null-CS':csel=3
            if kind=='null-SS':ssel=3
            if kind=='SS-RPL':ssel&=~1
            flags=0x10246 if kind=='RF'else 0x246
            live_flags=0x3cd7 if a.retf else 0x3002
            ip=0x1000 if kind in('IP-limit','SS-before-IP')else 0x100
            frame=[ip,csel|(0xa5a50000 if kind=='padding'else 0),flags,0x123401fc,ssel|(0x88770000 if kind=='padding'else 0)]
            if a.retf:
                del frame[2]
                flags=live_flags
            ca=0xf2 if kind=='CS-data'else 0x7a if kind=='CS-NP'else 0xfa
            sa=0xf0 if kind=='SS-readonly'else 0x72 if kind in('SS-NP','SS-before-IP')else 0xf2
            code=descriptor(0x2000,0xfff,ca,0x40 if ncs==32 else 0)
            stack=descriptor(0x3000,0xfff,sa,0x40 if nss==32 else 0)
            slot = 2 if a.word else 4
            oldlim=source+(len(frame)-(2 if kind=='old-span'else 0))*slot-1
            gdt=bytes(8)+descriptor(0,65535,0x9a,0x40 if cs==32 else 0)+descriptor(0,oldlim,0x92,0x40 if ss==32 else 0)+code+stack+descriptor(0x5000,0xfff,0x82)+descriptor(0x4000,65535,0xf2)+descriptor(0x6000,65535,0x9e)
            stores={phys(source+i*slot):(v&((1<<(slot*8))-1)).to_bytes(slot,'little')for i,v in enumerate(frame)}
            stores[0x2100]=bytes.fromhex('b8efbef4')if kind.endswith('ordinary-target')else b'\xfa'
            if ldt:stores.update({phys(0x5018):code,phys(0x5020):stack})
            if provider:stores.update({0x3000:bytes.fromhex('44332211'),0x4000:bytes.fromhex('88776655')})
            entries={0xc000:0xd007,0xd008:0x2007,0xd00c:0x3007,0xd014:0x35001,0xd01c:0x7003,0xd000+stack_page*4:0x36003}if pg else{}
            for at,v in entries.items():stores[at]=struct.pack('<I',v)
            prep=['cli']
            for at,data in stores.items():
                prep +=[f'mov ax,{at>>4}','mov es,ax']
                for i in range(0,len(data),4):
                    v=data[i:i+4];prep +=[f'mov '+{1:'byte',2:'word',4:'dword'}[len(v)]+f' [es:{(at&15)+i}],{int.from_bytes(v,"little")}']
            if pg:prep+=['mov eax,0c000h','mov cr3,eax']
            header_offset = 0x184 if a.word else 0x180
            prep+=[f'lgdt [{0x7c00+header_offset}]',f'mov eax,{0x80000011 if pg else 0x11}','mov cr0,eax','jmp 8:entry']
            enter=['mov ax,10h','mov ds,ax','mov ss,ax','mov ax,33h','mov es,ax','xor ax,ax','mov fs,ax','mov gs,ax']
            if ldt:enter+=['mov ax,28h','lldt ax']
            ds=0x33 if kind=='retain-DS'else 0x38 if kind=='conform-DS'else 0x10
            if ds!=0x10:enter +=[f'mov ax,{ds}','mov ds,ax']
            regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,oldesp,0x12345678,0xabcdef01,0x88776655]
            enter +=[f'mov {n},{v}'for n,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]
            if kind=='pending':enter+=['mov ecx,2200','again: dec ecx','jnz again']
            enter+=[f'push dword {live_flags}','popfd']
            entry_offset=0x130 if pg else 0x100
            opcode = 'retf' if a.retf else 'iret' if a.word else 'iretd'
            text='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(prep)+f'\ntimes {entry_offset}-($-$$)db 0\nbits {cs}\nentry:\n'+'\n'.join(enter)+f'\ntested: {opcode}\nfinish:\ntimes {header_offset}-($-$$)db 0\ndw 63\ndd 7da0h\ndb "OUTIRET1"\ndw tested,finish\ntimes 1a0h-($-$$)db 0\ndb '+','.join(str(x)for x in gdt)+'\ntimes 510-($-$$)db 0\ndw 0aa55h\n'
            src=a.out/(name+'.asm');dst=a.out/(name+'.sector');src.write_text(text,encoding='utf-8')
            with dst.with_suffix('.stdout').open('xb')as out,dst.with_suffix('.stderr').open('xb')as err:
                child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],cwd=ROOT,stdout=out,stderr=err);r.setdefault('builds',[]).append(dict(PID=child.pid));save()
                try:wait=child.wait(timeout=10);forced=False
                except subprocess.TimeoutExpired:child.terminate();wait=child.wait(timeout=2);forced=True
                r['builds'][-1].update(numeric_wait=wait,forced=forced);save();assert wait==0 and not forced
            sector=dst.read_bytes();tested,end=struct.unpack_from('<HH',sector,sector.index(b'OUTIRET1')+8)
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));expected=bytearray(cold)
            for at,data in stores.items():expected[at:at+len(data)]=data
            expected[phys(source-4):phys(source-4)+4]=struct.pack('<I',live_flags)
            expected[0x7dad]=0x9b;expected[0x7db5]=0x93;expected[0x7dd5]=0xf3
            if ds==0x38:expected[0x7ddd]=0x9f
            before=len(prep)+len(enter)+(4398 if kind=='pending'else 0);fault=kind in('old-span','null-CS','CS-data','CS-NP','null-SS','SS-RPL','SS-readonly','SS-NP','IP-limit','SS-before-IP');unchanged=fault or provider
            want=literal(regs,flags=live_flags if unchanged else flags,ip=tested if unchanged else ip,retired=before+(0 if unchanged else 1))
            if kind=='pending':want['registers'][1]=0
            want.update(cr0=0x80000011 if pg else 0x11,cr3=0xc000 if pg else 0,segments=[0x33,8,0x10,ds,0,0],bases=[0x4000,0,0,0x4000 if ds==0x33 else 0x6000 if ds==0x38 else 0,0,0],limits=[65535,65535,oldlim,65535 if ds!=0x10 else oldlim,0,0],access=[0xf3,0x9b,0x93,0xf3 if ds==0x33 else 0x9f if ds==0x38 else 0x93,0,0],attributes=[1,0x41 if cs==32 else 1,0x41 if ss==32 else 1,1 if ds!=0x10 else 0x41 if ss==32 else 1,0,0],tables=[[63,0x7da0],[1023,0]])
            if not unchanged:
                want.update(CPL=3,EIP=ip,EFLAGS=flags);want['registers'][4]=0x01fc if a.word else 0x123401fc
                if kind in ('inner-high-ESP','inner-64K-crossing') and nss==16:
                    want['registers'][4]=0x000101fc
                for i,sel,base,attr,ar in((1,csel,0x2000,0x41 if ncs==32 else 1,0xfb),(2,ssel,0x3000,0x41 if nss==32 else 1,0xf3)):
                    want['segments'][i]=sel;want['bases'][i]=base;want['limits'][i]=0xfff;want['attributes'][i]=attr;want['access'][i]=ar
                if ds==0x10:
                    for field in('segments','bases','limits','attributes','access'):want[field][3]=0
                for at in((0x501d,0x5025)if ldt else(0x7dbd,0x7dc5)):expected[phys(at)]|=1
            if pg:
                ldt_page = 0x35061 if ldt else 0x35001
                for at,v in((0xc000,0xd027),(0xd014,ldt_page),(0xd01c,0x7063),(0xd000+stack_page*4,0x36063)):expected[at:at+4]=struct.pack('<I',v)
            row=dict(name=name,complete=False,expected=want);r['cases'].append(row);save()
            clock_calls=[0]
            # Outer startup and CPU clock reset both establish the baseline.
            def clock():clock_calls[0]+=1;return 2 if kind=='pending'and clock_calls[0]>=3 else 0
            fail=dict(operation='read',position=0x5000,partial=10,error=5 if kind.endswith('error')else None)
            seen = []
            def observe_word(machine,_pc,_size,layout):
                cpl = 0x10100 + layout['data_file_offset'] + layout['arch'] + 141
                if machine.mem_read(cpl,1)[0] == 3:
                    seen.append(True)
                    machine.emu_stop()
            options = dict(fail=fail,outer_frame_paragraphs=1024) if provider else {}
            from build_v2 import layout
            exe = a.exe.read_bytes()
            files = {r'C:\TOOLS\GLABIOS.ROM': a.rom.read_bytes()} if layout(exe[32:]).get('external_rom') else {}
            options['extra_files'] = files
            split = not a.word and kind == 'paging'
            if split:
                row['sector_sha256'] = H(sector)
                assert H(sector) == '00a3b9d511d0c148114b752d31f125a08f5fc41d52ccbb6246acd0eee8d6476b'
            if split or (a.word and not fault):
                options.update(observer=observe_word,observer_points=('step',),retain_incomplete=True)
            g=run(a.exe.read_bytes(),sector+bytes(737280-512),initial_RAM=cold,host_clock=clock,seconds=10,native_guard=32000000,**options)
            row['actual']={k:g[k]for k in('state','system','stop','exit_code','native_error','pending','ISR','shadow','protected_diagnostic','native_completed')}
            for k in('effective_RAM','scratch','screen'):
                if g[k]is not None:(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            (a.out/(name+'-expected.gz')).write_bytes(gzip.compress(expected,mtime=0));save()
            assert g['state']==want,(name,g['state'],want)
            assert g['effective_RAM']==expected,(name,'fullRAM',[(hex(i),x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],expected))if x!=y][:16])
            assert g['system']==dict(TR=[0]*6,LDTR=[0x28,0x5000,0xfff,0x82,0,1]if ldt else[0]*6)
            if split or (a.word and not fault):
                assert seen and g['stop']==0 and not g['native_completed']
                assert not g['pending'] and not g['ISR'] and not g['shadow']
                if split:
                    check_cli(exe, sector.ljust(737280, b'\0'), cold, files, clock, want, expected, row, save)
                row['complete']=True;save();print('PASS IRETD and CLI' if split else 'PASS word return',name,flush=True);continue
            vector=12 if kind=='old-span'else 11 if kind in('CS-NP','SS-NP','SS-before-IP')else 13
            error=0 if kind in('old-span','null-CS','null-SS','IP-limit')else(csel&0xfffc if kind.startswith('CS-')else ssel&0xfffc)
            if not provider:assert g['protected_diagnostic']==dict(vector=vector,error=error,reason=0)if fault else g['protected_diagnostic']==dict(vector=13,error=0,reason=0)
            else:
                row['provider_failures']=g['provider_failures'];save();assert len(g['provider_failures'])==1 and all(g['provider_failures'][0][k]==v for k,v in dict(operation='read',position=0x5000,actual_partial_bytes=10,error=fail['error']).items())
                assert g['native_error']==(5 if kind.endswith('error')else 0xff01)
            assert g['native_completed']and g['stop']==(3 if provider else 2 if fault and vector in (11,12) else 5)and g['exit_code']==(1 if provider else 2)
            assert g['pending']==(1 if kind=='pending'else 0)and not g['ISR']and not g['shadow']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']
            row['complete']=True;save();print('PASS',name,flush=True)
        assert r['cases'],'No selected case';r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==v for q,v in pins.items()));save()


if __name__=='__main__':main()
