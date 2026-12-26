"""Cold literal flat-CS32 near indirect CALL/JMP, before fast admission.

Guest code installs its own GDT/paging and warms its own operands/stack.
Full CPU/effective8MiB RAM and cleanup are literal expectations. Native hit
observations separately test the internal fast-lane performance contract.
No original utility, guest state or hidden cache is patched for a pass.
The named pending-input controls explicitly offer one modeled IRQ latch.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,re,struct,subprocess
from pathlib import Path
from common import ROOT
from build_v2 import layout
from v2_code_map import code_symbols,tight_bias_offset,tight_cursor_ip
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from unicorn import UC_HOOK_CODE

REGS=('eax','ecx','edx','ebx','esp','ebp','esi','edi')
BASE=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x17000,0x12345678,0xabcdef01,0x88776655]


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--require-fast',action='store_true')
    p.add_argument('--push-cli',action='store_true',help='Separate PUSH and CLI literals with crossed operands, aliasing, and a pending IRQ')
    p.add_argument('--stack-recent',action='store_true',help='Displace the warm stack proof before indirect CALL or PUSH')
    p.add_argument('--frames',type=int,choices=(3,4),help='Constrained public eviction control;MZ requires at least3 frames;default retains the existing outerDOS budget')
    p.add_argument('--only',nargs='*')
    p.add_argument('--require-early-SS16',action='store_true',help='Excluded SS16 CALL must reach checked execution before a speculative fast operand read')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    H=lambda x:hashlib.sha256(x).hexdigest()
    raw_exe=a.exe.read_bytes();m=layout(raw_exe[32:]);maps=a.exe.with_name('native.map');symbols=code_symbols(maps.read_text(),m)
    data_labels={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',maps.read_text(),re.M)}
    pins={str(q):H(q.read_bytes())for q in(a.exe,maps,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py')}
    rows=[];builds=[];record=dict(complete=False,cases=rows,builds=builds,pins=pins,scope=__doc__,bound_seconds=180,requested_frames=a.frames)
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    cases=[dict(kind='reg',reg=r)for r in REGS]
    cases +=[dict(kind='reg',reg='eax',jump=True),dict(kind='jump',ss16=True)]
    cases +=[dict(kind=k)for k in('call','jump')]
    cases +=[dict(kind='call',ptr=0x20fff),dict(kind='call',sp=0x17002),
             dict(kind='call',sp=0x7c08),dict(kind='call',alias=True),
             dict(kind='call',pg=True),dict(kind='jump',pg=True),
             dict(kind='call',pg=True,high=True),dict(kind='call',ss16=True)]
    cases +=[dict(kind='reg',reg='ebx',flag_bits=1),dict(kind='call',flag_bits=0x401),
             dict(kind='call',pending=True),dict(kind='call',ss16=True,pending=True)]
    cases +=[dict(kind='call',pg=True,invalidate=k)for k in('same-CR3','PG-cycle')]
    if a.push_cli:
        cases=[dict(kind='push'),dict(kind='push',pg=True),
               dict(kind='push',alias=True),dict(kind='push',ptr=0x20fff),
               dict(kind='push',sp=0x17002),dict(kind='push',ss16=True),
               dict(kind='cli'),dict(kind='cli',pending=True)]
    if a.stack_recent:
        cases=[dict(kind=kind,pg=pg,recent=True)for kind in ('call','push')for pg in (False,True)]
    save()
    try:
        for c in cases:
            assert time.monotonic()-START<180
            kind=c['kind'];reg=c.get('reg');pg=c.get('pg',False);high=c.get('high',False)
            sp=c.get('sp',0x17000)|(0x80000000 if high else 0);ptr=c.get('ptr',0x20000)|(0x80000000 if high else 0)
            if c.get('ss16'):ptr=0x2000
            stack_at=((sp&65535)if c.get('ss16')else sp)-4
            if c.get('alias'):ptr=sp-4
            repeat=1 if kind in ('reg','push','cli')or c.get('alias')else 4
            name='-'.join([kind,reg or 'mem',f'SP{sp:08X}',f'PTR{ptr:08X}']+(['PG']if pg else[])+(['SS16']if c.get('ss16')else[])+(['JMP']if c.get('jump')else[]))
            if c.get('flag_bits'):name+=f'-FLAGS{c["flag_bits"]:X}'
            if c.get('pending'):name+='-pending'
            if c.get('invalidate'):name+='-'+c['invalidate']
            if c.get('recent'):name+='-recent-SS'
            if a.only and name not in a.only:continue
            prep=['cli'];entries={}
            if pg:
                # Only these explicit pages are present. High aliases share
                # the same physical bytes; no fake fixed manager mapping.
                entries={0x9000:0xa007,0xa01c:0x7007,0xa048:0x12003,0xa058:0x16003,0xa05c:0x17003,0xa060:0x18003,0xa080:0x20003,0xa084:0x21003}
                if high:entries.update({0x9800:0xb007,0xb048:0x12003,0xb058:0x16003,0xb05c:0x17003,0xb060:0x18003,0xb080:0x20003})
                prep +=[f'mov dword [{at}],{value}'for at,value in entries.items()]+['mov eax,9000h','mov cr3,eax']
            prep +=['lgdt [gdt_ptr]',f'mov eax,{0x80000011 if pg else 0x11}','mov cr0,eax','jmp dword 8:entry']
            registers=BASE.copy();registers[4]=sp
            entry=['mov ax,10h','mov ss,ax','mov ds,ax','mov es,ax']+[f'mov {r},{v}'for r,v in zip(REGS,registers)]
            setup=['push eax','pop eax'];stub=None
            if c.get('recent'):setup+=['mov dword [ss:esp+0ffch],eax']
            if kind=='reg':
                if reg=='esp':stub=sp;setup +=[f'mov dword [{stub}],09090c390h'];target=str(stub)
                else:target='callee';setup +=[f'mov {reg},callee']
                tested=('jmp 'if c.get('jump')else'call ')+reg
                body=tested+'\nafter_call:\nhlt\nendpoint:\ncallee: nop\n'+('jmp after_call'if c.get('jump')else'ret')+'\n'
            elif kind=='cli':
                setup += ['push dword 207h','popfd']
                body='cli\nafter_call:\nhlt\nendpoint:\ncallee: nop\n'
            else:
                value=0x76543210
                target=str(0x80012000)if high else'callee'
                if high:stub=0x80012000;setup +=[f'mov dword [{stub}],09090c343h']
                setup +=[f'mov edx,{value if kind=="push" else target}',f'mov dword [{ptr}],edx',f'mov edx,[{ptr}]',f'mov ecx,{repeat}']
                operand='dword [esp-4]'if c.get('alias')else f'dword [{ptr}]'
                tested=('call 'if kind=='call'else'jmp ')+operand
                if kind=='push':body='push '+operand+'\nafter_call:\nhlt\nendpoint:\ncallee: nop\n'
                elif kind=='call':body=tested+'\nafter_call:\ndec ecx\njnz tested\nhlt\nendpoint:\ncallee: inc ebx\nret\n'
                else:body=tested+'\nafter_call:\nhlt\ncallee: inc ebx\ndec ecx\njnz tested\nhlt\nendpoint:\n'
            if c.get('invalidate'):
                # Guest-originated context changes,not observer mutation.
                # Re-prime the operand afterward so the transfer hit remains
                # independently testable;the code pointer must re-resolve.
                setup +=(['mov eax,9000h','mov cr3,eax']if c['invalidate']=='same-CR3'else
                          ['mov eax,11h','mov cr0,eax','mov eax,80000011h','mov cr0,eax'])
                setup +=[f'mov eax,{BASE[0]}',f'mov edx,[{ptr}]','push eax','pop eax']
            if c.get('flag_bits',0)&0x400:setup.append('std')
            if c.get('flag_bits',0)&1:setup.append('stc')
            source='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(prep)+'\nbits 32\nentry:\n'+'\n'.join(entry+setup)+'\ntested:\n'+body
            source+='align 8\ngdt: dq 0\ndb 0ffh,0ffh,0,0,0,09ah,0cfh,0\ndb 0ffh,0ffh,0,0,0,092h,'+('0'if c.get('ss16')else'0cfh')+',0\ngdt_ptr: dw 23\ndd gdt\ndb "IND32LIT"\ndd tested,after_call,endpoint,callee,gdt\ntimes 510-($-$$) db 0\ndw 0aa55h\n'
            src=a.out/(name+'.asm');binary=a.out/(name+'.sector');src.write_text(source)
            with binary.with_suffix('.stdout').open('xb')as out,binary.with_suffix('.stderr').open('xb')as err:
                child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(binary),str(src)],stdout=out,stderr=err)
                receipt=dict(PID=child.pid,source=str(src));builds.append(receipt);save();receipt.update(numeric_wait=child.wait(timeout=10),forced=False,EOF=True);save()
            assert receipt['numeric_wait']==0
            sector=binary.read_bytes();tested_ip,after,endpoint,callee,gdt=struct.unpack_from('<5I',sector,sector.index(b'IND32LIT')+8)
            target=stub if stub is not None else callee
            changes={gdt+13:b'\x9b',gdt+21:b'\x93',stack_at&0x7fffffff:struct.pack('<I',BASE[0])}
            if c.get('recent'):changes[stack_at+0x1000]=struct.pack('<I',BASE[0])
            if stub is not None:changes[stub&0x7fffffff]=bytes.fromhex('90c39090'if kind=='reg'else'43c39090')
            if kind=='reg':
                if reg!='esp':registers[REGS.index(reg)]=target
                retired=len(prep)+len(entry)+len(setup)+4;flags=2
            elif kind=='cli':
                changes[stack_at]=struct.pack('<I',0x207)
                retired=len(prep)+len(entry)+len(setup)+2;flags=7
            elif kind=='push':
                registers[1],registers[2],registers[4]=1,value,sp-4
                changes[ptr&0x7fffffff]=struct.pack('<I',value)
                changes[stack_at&0x7fffffff]=struct.pack('<I',value)
                retired=len(prep)+len(entry)+len(setup)+2;flags=2
            else:
                registers[1]=0;registers[2]=target;registers[3]=(BASE[3]+repeat)&0xffffffff
                changes[ptr&0x7fffffff]=struct.pack('<I',target)
                retired=len(prep)+len(entry)+len(setup)+repeat*(5 if kind=='call'else 4)+1;flags=0x46
            flags|=c.get('flag_bits',0)
            if kind in ('call','reg')and not c.get('jump'):changes[stack_at&0x7fffffff]=struct.pack('<I',after)
            if pg:
                active={7,(sp-4)>>12,ptr>>12}
                if c.get('recent'):active.add((stack_at+0x1000)>>12)
                if c.get('ptr')==0x20fff:active.add((ptr+3)>>12)
                if stub is not None:active.add(stub>>12)
                for at,value in entries.items():
                    if at in(0x9000,0x9800):bits=0x20 if at==0x9000 or high else 0
                    else:
                        page=((at-(0xb000 if at>=0xb000 else 0xa000))//4)|(0x80000 if at>=0xb000 else 0)
                        bits=0x60 if page in active else 0
                    changes[at]=struct.pack('<I',value|bits)
            want=literal(registers,flags=flags,ip=endpoint,retired=retired)
            limit=65535 if c.get('ss16')else 0xffffffff
            want.update(segments=[16,8,16,16,0,0],bases=[0]*6,limits=[limit,0xffffffff,limit,limit,65535,65535],attributes=[1 if c.get('ss16')else 0xc1,0xc1,1 if c.get('ss16')else 0xc1,1 if c.get('ss16')else 0xc1,1,1],cr0=0x80000011 if pg else 0x11,cr3=0x9000 if pg else 0,tables=[[23,gdt],[0x3ff,0]])
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),18));ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            hits=[];resolves=[];fast_reads=[];evicted_code=[];installed=[];offered=[]
            def observe(u,pc,size,unused):
                if installed:return
                installed.append(True)
                completion={'push':'v2_flat32_indirect_push_store','cli':'v2_flat32_cli'}.get(kind,'v2_flat32_indirect_committed')
                if completion in symbols:
                    at=0x10100+symbols[completion]['PC']
                    u.hook_add(UC_HOOK_CODE,lambda *args:hits.append(1),begin=at,end=at)
                at=0x10100+symbols['v2_tight_resolve']['PC']
                u.hook_add(UC_HOOK_CODE,lambda *args:resolves.append(1),begin=at,end=at)
                at=0x10100+symbols['v2_flat32_indirect_memory_ready']['PC']
                u.hook_add(UC_HOOK_CODE,lambda *args:fast_reads.append(1),begin=at,end=at)
                if a.frames:
                    from unicorn.x86_const import UC_X86_REG_AX
                    at=0x10100+symbols['v2_forget_frame']['PC']
                    def eviction(machine,pc,size,unused):
                        direct=int.from_bytes(machine.mem_read(0x10100+m['data_file_offset']+data_labels['v2_direct_frame'],2),'little')
                        if direct and direct==machine.reg_read(UC_X86_REG_AX):evicted_code.append(direct)
                    u.hook_add(UC_HOOK_CODE,eviction,begin=at,end=at)
                if c.get('pending'):
                    dispatch=0x10100+symbols['v2_tight_dispatch_2100']['PC'];data=0x10100+m['data_file_offset']
                    def input_event(machine,at,size,unused):
                        ip=tight_cursor_ip(machine,m,tight_bias_offset(raw_exe),1)if at==dispatch else int.from_bytes(machine.mem_read(data+m['arch']+128,4),'little')
                        if ip==tested_ip and not offered:machine.mem_write(data+m['pending'],b'\1');offered.append(True)
                    for key in('v2_tight_dispatch_2100','v2_complex_step.start','v2_checked_step.start'):
                        at=0x10100+symbols[key]['PC'];u.hook_add(UC_HOOK_CODE,input_event,begin=at,end=at)
            options=dict(outer_frame_paragraphs=(a.frames+1)*256)if a.frames else{}
            g=run(raw_exe,sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=10000000,observer=observe,observer_points=('start',),**options)
            row=dict(name=name,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,successful_fast_transfers=len(hits),code_resolves=len(resolves),speculative_fast_operand_reads=len(fast_reads),evicted_current_code_frames=len(evicted_code),PASS=False);rows.append(row);save()
            assert g['state']==want,(name,want,g['state'])
            assert row['RAM_equal'],(name,[(i,x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],ram))if x!=y][:16])
            if a.require_early_SS16 and c.get('ss16')and kind=='call':assert not fast_reads,'SS16 is outside this fast CALL domain'
            if a.require_fast:assert len(hits)==(0 if(c.get('ss16')and kind!='jump')or c.get('ptr')==0x20fff or sp==0x17002 else repeat)
            assert g['native_completed']and g['stop']==1 and g['exit_code']==0 and g['pending']==int(c.get('pending',False))and g['ISR']==g['shadow']==0
            if a.frames:assert f'FRAME_COUNT={a.frames:04X}\r\n'in g['report']
            if a.frames==3 and pg:assert evicted_code,'This paging pressure control must actually evict its live code frame'
            if c.get('pending'):assert offered and 'IRQCOUNT=00000000'in g['report']
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            (a.out/(name+'-RAM.gz')).write_bytes(gzip.compress(g['effective_RAM'],mtime=0));row['PASS']=True;save();print('PASS',name,flush=True)
        assert rows,'No selected controls executed'
        record['complete']=True
    except BaseException as error:record['error']=repr(error);raise
    finally:record.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()));save()


if __name__=='__main__':main()
