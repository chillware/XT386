"""Literal normal protected CPL3->CPL0 external IRQ,not V86 reflection."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,itertools,json,os,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_v2_outer_iret import descriptor
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only',nargs='*');p.add_argument('--boundaries',action='store_true');p.add_argument('--extended',action='store_true')
    p.add_argument('--rf1',action='store_true',help='New-context literal:asynchronous normalCPL3 RF1 saves/preserves RF until handler instruction completes;original-operation inference,not silicon proof')
    p.add_argument('--flat-kernel',action='store_true',help='Public kernel CS32 has base0/4GiB limit,like the actual Windows monitor;old limited-CS cases stay unchanged')
    a=p.parse_args();a.out.mkdir(exist_ok=False)
    assert not a.flat_kernel or not (a.boundaries or a.extended)
    H=lambda b:hashlib.sha256(b).hexdigest();pins={str(q):H(q.read_bytes())for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_outer_iret.py',*sorted((ROOT/'src/v2').glob('*.inc')))}
    r=dict(PID=os.getpid(),complete=False,cases=[],pins=pins,outer_seconds=240)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
    configs=[(cs,ss,pg,k)for cs,ss,pg,k in itertools.product((16,32),(16,32),(False,True),('interrupt','trap'))]
    if a.flat_kernel:configs=[row for row in configs if row[0]==32]
    if a.boundaries:configs=[(32,32,True,k)for k in('IDT-NP','IDT-limit','CS-NP','CS-null','SS-NP','SS-type','SS-RPL','SS-limit','target-limit','TSS-short','task-gate')]
    if a.extended:configs=[(32,32,True,k)for k in('cross-frame','return','provider-read-error','provider-read-short','RF-closed','keyboard')]+[(32,32,False,k)for k in('provider-late-write-error','provider-late-write-short','descriptor-frame-alias','conforming-target','same-level-target','ring1-target','ring2-target')]+[(16,16,True,'cross-frame')]
    save()
    try:
        for cs,ss,pg,kind in configs:
            if a.rf1 and kind=='RF-closed':continue # old closed-domain fixture stays historical
            name=f'CS{cs}-SS{ss}-PG{int(pg)}-'+kind
            if a.only and name not in a.only:continue
            assert time.monotonic()-START<220
            provider=kind.startswith('provider-');late=kind.startswith('provider-late-');cross=kind=='cross-frame'or late;a0=late or kind=='descriptor-frame-alias'or kind.endswith('-target')
            rf_return=a.rf1 and kind=='return'
            def phys(at):return ({6:0x36000,9:0x39000,0x16:0x56000,0x17:0x57000}.get(at>>12,at&~4095)|(at&4095))if pg else at
            source=0x16fc0 if ss==32 else 0x6fc0;oldesp=source if ss==32 else 0xa5a50000|source
            kernelSP=0x1ffff+22 if kind=='SS-limit'else 0x800d if kind=='descriptor-frame-alias'else 0x17008 if cross else 0x16f80
            if ss==16 and kind=='SS-limit':kernelSP=0x10000+22
            effectiveSP=(kernelSP if ss==32 else kernelSP&65535)-20
            ret=[0x100,0x1b,0x10246 if a.rf1 or kind=='RF-closed'else 0x246,0x1fc,0x23]
            gdt=bytes(8)+descriptor(0,0xfffff if a.flat_kernel else 65535,0x9a,0xc0 if a.flat_kernel else 0x40 if cs==32 else 0)+descriptor(0,0x1ffff if ss==32 else 65535,0x92,0x40 if ss==32 else 0)+descriptor(0x2000,0xfff,0xfa)+descriptor(0x3000,0xfff,0xf2)+descriptor(0x6000,99 if kind=='TSS-short'else 103,0x89)+descriptor(0x4000,65535,0xf2)
            stores={phys(source+i*4):struct.pack('<I',v)for i,v in enumerate(ret)}
            stores.update({phys(0x6004):struct.pack('<I',kernelSP),phys(0x6008):struct.pack('<I',0x8 if kind=='SS-type'else 0x13 if kind=='SS-RPL'else 0x10)})
            if rf_return:stores[0x2100]=bytes.fromhex('90cd0800') # NOP,then admitted software gate to kernelHLT
            if a0:stores[0x8000]=descriptor(0,65535,{'conforming-target':0x9e,'same-level-target':0xfa,'ring1-target':0xba,'ring2-target':0xda}.get(kind,0x9a),0x40)
            entries={0xc000:0xd007,0xd008:0x2007,0xd00c:0x3007,0xd018:0x36003,0xd01c:0x7003,0xd024:0x39001,0xd058:0x56003}if pg else{}
            if pg and cross:entries[0xd05c]=0x57003
            for at,v in entries.items():stores[at]=struct.pack('<I',v)
            prep=['cli']
            for at,data in stores.items():
                prep +=[f'mov ax,{at>>4}','mov es,ax']
                for i in range(0,len(data),4):prep +=[f'mov dword [es:{(at&15)+i}],{int.from_bytes(data[i:i+4],"little")}']
            gate_high=0x8500 if kind=='task-gate'else 0x0e00 if kind=='IDT-NP'else 0x8f00 if kind=='trap'else 0x18e00 if kind=='target-limit'else 0x8e00
            if rf_return:gate_high=0xee00 # hardware ignores DPL;subsequent public INT8 uses DPL3
            gate_selector=0 if kind=='CS-null'else 0x240 if a0 else 8
            gate_address=0x9048 if kind=='keyboard'else 0x9040;gate_low=gate_address&15
            prep+=['xor ax,ax','mov es,ax',f'mov ax,{phys(gate_address)>>4}','mov es,ax',f'mov word [es:{gate_low}],handler',f'mov word [es:{gate_low+2}],{gate_selector}',f'mov dword [es:{gate_low+4}],{gate_high}']
            if pg:prep+=['mov eax,0c000h','mov cr3,eax']
            prep+=['lgdt [7da0h]','lidt [7da6h]',f'mov eax,{0x80000011 if pg else 0x11}','mov cr0,eax','jmp 8:entry']
            enter=['mov ax,10h','mov ds,ax','mov ss,ax','mov ax,33h','mov es,ax','xor ax,ax','mov fs,ax','mov gs,ax','mov ax,28h','ltr ax']
            if kind=='CS-NP':enter+=['mov byte [7dcdh],1bh']
            if kind=='SS-NP':enter+=['mov byte [7dd5h],12h']
            if a0:enter+=['mov byte [7dd5h],92h'] # Cached SS remains93;bothIRQ descriptors A0.
            regs=[0xaabbccdd,2200,0x55667788,0x99aabbcc,oldesp,0x12345678,0xabcdef01,0x88776655]
            enter +=[f'mov {n},{v}'for n,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]+['again: dec ecx','jnz again','push dword 3002h','popfd']
            gdt_limit=0x247 if a0 else 55
            idt_limit=0x3f if kind=='IDT-limit'else 0x4f if kind=='keyboard'else 0x47
            text='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(prep)+f'\ntimes 130h-($-$$)db 0\nbits {cs}\nentry:\n'+'\n'.join(enter)+'\ntested: iretd\nhandler: mov al,20h\nout 20h,al\n'+('iretd'if kind=='return'else'cli\nhlt'if kind=='trap'else'hlt')+'\nfinish:\ntimes 1a0h-($-$$)db 0\ndw '+str(gdt_limit)+'\ndd 7dc0h\ndw '+str(idt_limit)+'\ndd 9000h\ndb "USERIRQ1"\ndw tested,finish,handler\ntimes 1c0h-($-$$)db 0\ndb '+','.join(str(v)for v in gdt)+'\ntimes 510-($-$$)db 0\ndw 0aa55h\n'
            if rf_return:text=text.replace('out 20h,al\niretd','out 20h,al\nmov word [ss:9040h],finish\niretd').replace('finish:\n','finish: hlt\n')
            src=a.out/(name+'.asm');dst=a.out/(name+'.sector');src.write_text(text,encoding='utf-8')
            with dst.with_suffix('.stdout').open('xb')as out,dst.with_suffix('.stderr').open('xb')as err:
                child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],cwd=ROOT,stdout=out,stderr=err);r.setdefault('builds',[]).append(dict(PID=child.pid));save();wait=child.wait(timeout=10);r['builds'][-1].update(numeric_wait=wait,forced=False);save();assert wait==0
            sector=dst.read_bytes();tested,end,handler=struct.unpack_from('<HHH',sector,sector.index(b'USERIRQ1')+8)
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));expected=bytearray(cold)
            for at,data in stores.items():expected[at:at+len(data)]=data
            gate=struct.pack('<HHI',handler,gate_selector,gate_high)
            expected[phys(gate_address):phys(gate_address)+8]=gate;expected[phys(source-4):phys(source-4)+4]=struct.pack('<I',0x3002)
            for at,val in((0x7dcd,0x9b),(0x7dd5,0x93),(0x7ddd,0xfb),(0x7de5,0xf3),(0x7ded,0x8b),(0x7df5,0xf3)):expected[at]=val
            if kind=='CS-NP':expected[0x7dcd]=0x1b
            if kind=='SS-NP':expected[0x7dd5]=0x12
            if a0:expected[0x7dd5]=0x92
            failed=kind not in('interrupt','trap','cross-frame','return','keyboard')
            before=len(prep)+len(enter)+4398;regs[0]=0xaabbcc20;regs[1]=0;regs[4]=(kernelSP&0xffff0000)|(effectiveSP&65535)if ss==16 else effectiveSP
            want=literal(regs,flags=0x46,ip=end,retired=before+4+(kind=='trap'))
            want.update(CPL=0,cr0=0x80000011 if pg else 0x11,cr3=0xc000 if pg else 0,segments=[0x33,8,0x10,0,0,0],bases=[0x4000,0,0,0,0,0],limits=[65535,65535,0x1ffff if ss==32 else 65535,0,0,0],access=[0xf3,0x9b,0x93,0,0,0],attributes=[1,0x41 if cs==32 else 1,0x41 if ss==32 else 1,0,0,0],tables=[[gdt_limit,0x7dc0],[idt_limit,0x9000]])
            if a.flat_kernel:want['limits'][1]=0xffffffff;want['attributes'][1]=0xc1
            if failed:
                want.update(CPL=3,EIP=0x100,EFLAGS=ret[2],retired=before+1,segments=[0x33,0x1b,0x23,0,0,0],bases=[0x4000,0x2000,0x3000,0,0,0],limits=[65535,0xfff,0xfff,0,0,0],access=[0xf3,0xfb,0xf3,0,0,0],attributes=[1,1,1,0,0,0]);want['registers'][0]=0xaabbccdd;want['registers'][4]=0x1fc
            else:
                for i,v in enumerate([0x103,0x1b,0x246,0x1fc,0x23]if rf_return else ret):expected[phys(effectiveSP+i*4):phys(effectiveSP+i*4)+4]=struct.pack('<I',v)
            if late:
                # Declared writer order:allfive slots,stackA,then codeA.
                # CodeA's provider fill spills the high frame page and fails.
                for i in range(5):expected[phys(effectiveSP+i*4):phys(effectiveSP+i*4)+4]=struct.pack('<I',ret[i])
                expected[0x7dd5]=0x93
            if kind=='return'and not rf_return:
                want.update(CPL=3,EIP=0x100,EFLAGS=0x246,segments=[0x33,0x1b,0x23,0,0,0],bases=[0x4000,0x2000,0x3000,0,0,0],limits=[65535,0xfff,0xfff,0,0,0],access=[0xf3,0xfb,0xf3,0,0,0],attributes=[1,1,1,0,0,0]);want['registers'][4]=0x1fc
            if rf_return:
                want.update(EIP=end+1,retired=before+8)
                expected[phys(gate_address):phys(gate_address)+2]=struct.pack('<H',end)
            if pg:
                before_tss=kind in('IDT-NP','IDT-limit','CS-NP','CS-null','TSS-short','task-gate','RF-closed')
                for at,v in((0xc000,0xd027),(0xd018,0x36063 if ss==16 else 0x36003 if before_tss else 0x36023),(0xd01c,0x7063),(0xd024,0x39001 if kind in('IDT-limit','RF-closed')else 0x39021),(0xd058,0x56063 if ss==32 else 0x56003)):expected[at:at+4]=struct.pack('<I',v)
                if cross:expected[0xd05c:0xd060]=struct.pack('<I',0x57063 if ss==32 else 0x57003)
                if rf_return:
                    expected[0xd008:0xd00c]=struct.pack('<I',0x2027)
                    expected[0xd024:0xd028]=struct.pack('<I',0x39061)
            if a.rf1 and failed:want['EFLAGS']|=0x10000
            row=dict(name=name,complete=False,expected=want,RF1_origin=a.rf1);r['cases'].append(row);save();calls=[0]
            def clock():calls[0]+=1;return int(calls[0]>=3 and kind!='keyboard')
            fail=dict(operation='write'if late else'read',position=phys(0x17000 if late else 0x6000),partial=10,error=5 if kind.endswith('error')else None)
            options={};entry=[];user_return=[];saved_IRQ_frame=[]
            if a.rf1:
                from v2_code_map import code_symbols
                from build_v2 import layout
                from unicorn import UC_HOOK_CODE
                names=code_symbols((a.exe.parent/'native.map').read_text(),layout(a.exe.read_bytes()[32:]));installed=[False]
                def observe(machine,pc,size,m):
                    if installed[0]:return
                    installed[0]=True;at=0x10100+m['data_file_offset']+m['arch']
                    def begin(u,where,n,unused):
                        raw=bytes(u.mem_read(at,142))
                        if not entry and raw[141]==0 and int.from_bytes(raw[128:132],'little')==handler:
                            entry.append(dict(flags=int.from_bytes(raw[132:136],'little'),pending=u.mem_read(0x10100+m['data_file_offset']+m['pending'],1)[0],ISR=u.mem_read(0x10100+m['data_file_offset']+m['isr'],1)[0]))
                            if rf_return:
                                for i in range(20):
                                    address=phys(effectiveSP+i);frame=int.from_bytes(u.mem_read(0x10100+m['data_file_offset']+m['physical']+(address>>12)*2,2),'little');assert frame
                                    saved_IRQ_frame.append(u.mem_read(frame*16+(address&4095),1)[0])
                        if rf_return and raw[141]==3 and int.from_bytes(raw[128:132],'little')==0x100:user_return.append(int.from_bytes(raw[132:136],'little'))
                    for q in('v2_complex_step.start','v2_checked_step.start'):
                        pos=0x10100+names[q]['PC'];machine.hook_add(UC_HOOK_CODE,begin,begin=pos,end=pos)
                options=dict(observer=observe,observer_points=('step',))
            g=run(a.exe.read_bytes(),sector+bytes(737280-512),initial_RAM=cold,host_clock=clock,seconds=10,native_guard=32000000,**options,**(dict(fail=fail,outer_frame_paragraphs=1024)if provider else dict(keyboard_words=(0x1e61,))if kind=='keyboard'else{}))
            row['actual']={k:g[k]for k in('state','system','stop','exit_code','native_error','pending','ISR','shadow','protected_diagnostic','native_completed')};row['report']=g['report'];row['provider_failures']=g['provider_failures'];save()
            (a.out/(name+'-RAM.gz')).write_bytes(gzip.compress(g['effective_RAM'],mtime=0));(a.out/(name+'-expected.gz')).write_bytes(gzip.compress(expected,mtime=0))
            if provider:(a.out/(name+'-scratch.gz')).write_bytes(gzip.compress(g['scratch'],mtime=0))
            assert g['state']==want,(name,g['state'],want)
            assert g['effective_RAM']==expected,(name,'fullRAM',[(hex(i),x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],expected))if x!=y][:20])
            assert g['system']==dict(TR=[0x28,0x6000,99 if kind=='TSS-short'else 103,0x8b,0,1],LDTR=[0]*6)
            if provider:
                row['provider_failures']=g['provider_failures'];save();assert len(g['provider_failures'])==1 and all(g['provider_failures'][0][k]==v for k,v in dict(operation=fail['operation'],position=fail['position'],actual_partial_bytes=10,error=fail['error']).items())
                assert g['native_error']==(5 if kind.endswith('error')else 0xff01)
                if late:assert g['scratch'][0x17000:0x1700a]==bytes.fromhex('fc010000230000000000')
            elif failed:
                diagnostic={'IDT-NP':(11,0x43),'IDT-limit':(13,0x43),'CS-NP':(11,9),'CS-null':(13,1),'SS-NP':(12,0x11),'SS-type':(10,9),'SS-RPL':(10,0x11),'SS-limit':(12,0),'target-limit':(13,0),'TSS-short':(65535,0),'task-gate':(65535,0),'descriptor-frame-alias':(65535,0),'RF-closed':(65535,0),'conforming-target':(65535,0),'same-level-target':(65535,0),'ring1-target':(65535,0),'ring2-target':(65535,0)}[kind]
                assert g['protected_diagnostic']==dict(vector=diagnostic[0],error=diagnostic[1],reason=0)
                assert 'IRQCOUNT=00000000'in g['report']
            elif kind=='keyboard':
                row['keyboard_event']=g['keyboard_event'];save();assert g['keyboard_event']['IRQs']==1 and g['keyboard_event']['phase']==2 and g['keyboard_event']['data']==0x1e and 'IRQCOUNT=00000000'in g['report']
            else:assert 'IRQCOUNT=00000001'in g['report']
            if a.rf1:
                row['first_handler_entry']=entry;save()
                if not failed:assert entry==[dict(flags=0x10246 if kind=='trap'else 0x10046,pending=0,ISR=2 if kind=='keyboard'else 1)],entry
                else:assert not entry
                if rf_return:
                    row.update(saved_IRQ_frame=bytes(saved_IRQ_frame).hex(),first_user_return_flags=user_return);save()
                    assert bytes(saved_IRQ_frame)==struct.pack('<5I',*ret)and user_return==[0x10246]
            assert g['native_completed']and g['stop']==(3 if provider else 4 if failed else 5 if kind=='return'and not rf_return else 1)and g['exit_code']==(1 if provider else 2 if failed or kind=='return'and not rf_return else 0)and (provider or not g['native_error'])and g['pending']==int(failed)and not g['ISR']and not g['shadow']
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']
            row['complete']=True;save();print('PASS',name,flush=True)
        assert r['cases'];r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==v for q,v in pins.items()));save()


if __name__=='__main__':main()
