"""Independent literal SS.B1 basic-stack oracles,before the Windows PUSH fix.

Original386 PUSH/POP. Native host remains8086.
These public guests load their own descriptors and execute their own code.
No hidden-cache,register or guest-RAM injection.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,re,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from build_v2 import layout
from v2_code_map import tight_bias_offset,tight_cursor_ip
from unicorn import UC_HOOK_CODE

BASE=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x17000,0x12345678,0xabcdef01,0x88776655]


def configurations():
    for bits in (16,32):
        for width in (2,4):
            yield dict(bits=bits,width=width,kind='immediate')
            yield dict(bits=bits,width=width,kind='register')
            yield dict(bits=bits,width=width,kind='old-ESP')
        yield dict(bits=bits,width=4,kind='immediate',sp=0x17002)
        yield dict(bits=bits,width=4,kind='immediate',sp=0x10000)
        yield dict(bits=bits,width=4,kind='near-call')
        yield dict(bits=bits,width=4,kind='POPFD-Windows')
        for width in (2,4):
            yield dict(bits=bits,width=width,kind='segment')
            yield dict(bits=bits,width=width,kind='pop-ESP-alias',sp=0x1fffe if width==2 else 0x1fffc)
            yield dict(bits=bits,width=width,kind='POPSS-to16',sp=0x1fffe)
        yield dict(bits=bits,width=4,kind='pop-memory-ESP',sp=0x1fffe)
        for width in (2,4):
            for kind in ('aggregate','aggregate-poison','near-cleanup','far-call','ENTER0','ENTER1','ENTER2','ENTER3','ENTER31','ENTER32'):
                yield dict(bits=bits,width=width,kind=kind)
            for gate_type in ('interrupt','trap'):
                yield dict(bits=bits,width=width,kind='INT-'+gate_type)
        yield dict(bits=bits,width=4,kind='immediate',sp=0x80018002,paging=True)
        yield dict(bits=bits,width=4,kind='aggregate',sp=0x80018002,paging=True)
        yield dict(bits=bits,width=4,kind='INT-interrupt',sp=0x80018002,paging=True)
        for kind in ('near-cleanup','far-call','far-call-indirect'):
            yield dict(bits=bits,width=4,kind=kind,sp=0x80018002,paging=True)
        yield dict(bits=bits,width=4,kind='immediate',limit=0x16ffd,fault=True)
        for width in (2,4):
            for kind in ('signed-immediate','push-memory-ESP','pop-memory-ESP','far-call-indirect'):
                yield dict(bits=bits,width=width,kind=kind)
            for seg in ('es','cs','ds','fs','gs'):
                yield dict(bits=bits,width=width,kind='segment-'+seg)
            for seg in ('es','ds','fs','gs'):
                yield dict(bits=bits,width=width,kind='load-segment-'+seg)
        for kind in ('immediate','aggregate','ENTER2','far-call','INT-interrupt'):
            yield dict(bits=bits,width=4,kind=kind,sp=0x7df0)
        for kind in ('aggregate','ENTER2','far-call','INT-interrupt'):
            yield dict(bits=bits,width=4,kind=kind,limit=0x16ffd,fault=True)
        for err in ('type','NP','CS-null'):
            yield dict(bits=bits,width=4,kind='INT-interrupt',gate_error=err,fault=True)
        yield dict(bits=bits,width=4,kind='immediate',sp=0x17002,provider=True)
        yield dict(bits=bits,width=4,kind='ENTER2',provider=True)
        yield dict(bits=bits,width=4,kind='immediate',pending=True)
        yield dict(bits=bits,width=4,kind='IRETD-RF')
        for width in(2,4):yield dict(bits=bits,width=width,kind='ENTER3',sp=0x7000,alias_bp=True)
        for width in (2,4):
            for kind in ('ENTER0','ENTER2','ENTER31'):
                yield dict(bits=bits,width=width,kind=kind,ss32=False,sp=0x12347000)
        yield dict(bits=bits,width=4,kind='ENTER2',ss32=False,sp=0x12347000,bad_bp=True,fault=True)


def make(c,build,out):
    bits=c['bits'];width=c['width'];kind=c['kind'];sp=c.get('sp',0x17000);pg=c.get('paging',False);big=c.get('ss32',True)
    repeat=c.get('repeat',1);cleanup=c.get('cleanup',6)
    frame_sp=sp if big else sp&65535
    frame_bp=sp if c.get('alias_bp')else 0x18040 if big or c.get('bad_bp')else 0x8040
    w='word'if width==2 else'dword';reg='bx'if width==2 else'ebx'
    source='bp'if width==2 else'ebp';esp='sp'if width==2 else'esp'
    value=0x3002;body=[f'push {w} 3002h',f'pop {reg}'];flags=2
    if kind=='register':
        source_index=c.get('source_index',5)
        source=(('ax','cx','dx','bx','sp','bp','si','di')if width==2 else('eax','ecx','edx','ebx','esp','ebp','esi','edi'))[source_index]
        value=(sp if source_index==4 else BASE[source_index])&((1<<(8*width))-1);body=[f'push {source}',f'pop {reg}']
    if kind=='old-ESP':value=sp&((1<<(8*width))-1);body=[f'push {esp}',f'pop {reg}']
    if kind=='signed-immediate':value=(1<<(8*width))-128;body=[('o32 'if width==4 and bits==16 else'o16 'if width==2 and bits==32 else'')+'push byte -128',f'pop {reg}']
    if kind=='POPFD-Windows':body=['push dword 3002h','popfd'];flags=0x3002
    if kind=='near-call':body=['call dword callee'];value=None
    seed=None;tail='';model_changes={};extra_ret=0
    if kind=='segment':value=16;body=[('o32 'if width==4 and bits==16 else'o16 'if width==2 and bits==32 else'')+'push ss',f'pop {reg}']
    if kind=='pop-ESP-alias':
        value=0x1234 if width==2 else 0x12345678;seed=value;body=[f'pop {esp}']
    if kind=='POPSS-to16':
        value=0x18 if width==2 else 0xa5a50018;seed=value;body=[('o32 'if width==4 and bits==16 else'o16 'if width==2 and bits==32 else'')+'pop ss','nop']
    if kind=='pop-memory-ESP':value=0xa1b2c3d4&((1<<(8*width))-1);seed=value;body=[('a32 'if bits==16 else'')+f'pop {w} [esp]']
    if kind=='push-memory-ESP':value=0xa1b2c3d4&((1<<(8*width))-1);seed=value;body=[('a32 'if bits==16 else'')+f'push {w} [esp]',f'pop {reg}']
    prefix='o32 'if width==4 and bits==16 else'o16 'if width==2 and bits==32 else''
    if kind in('aggregate','aggregate-poison'):
        body=['pushad'if width==4 else'pushaw','popad'if width==4 else'popaw'];value=None
        for n,v in enumerate((BASE[0],BASE[1],BASE[2],BASE[3],sp,BASE[5],BASE[6],BASE[7])):model_changes[sp-(n+1)*width]=(v&((1<<(8*width))-1)).to_bytes(width,'little')
        if kind=='aggregate-poison':
            poison=0xdeadbeef&((1<<(8*width))-1);body.insert(1,('a32 'if bits==16 else'')+f'mov {w} [ss:esp+{3*width}],{poison}');model_changes[sp-5*width]=poison.to_bytes(width,'little')
    if kind=='near-cleanup':
        body=[f'call {w} callee'];tail='callee: '+prefix+f'ret {cleanup}\n';value=None;extra_ret=1
    if kind in('far-call','far-call-indirect'):
        body=[f'call {w} 8:callee'];tail='callee: '+prefix+'retf 6\n';value=None;extra_ret=1
        if kind=='far-call-indirect':body=[f'call far {w} [farptr]'];tail+='farptr: '+('dd'if width==4 else'dw')+' callee\ndw 8\n'
    if kind.startswith('segment-'):
        seg=kind.split('-')[-1];value=8 if seg=='cs'else 16 if seg in('es','ds')else 0;body=[prefix+f'push {seg}',f'pop {reg}']
    if kind.startswith('load-segment-'):
        seg=kind.split('-')[-1];body=[prefix+'push ss',prefix+f'pop {seg}'];value=None
    if kind.startswith('ENTER'):
        level=int(kind[5:]);body=[prefix+f'enter 24,{level}',prefix+'leave'];value=None
    if kind=='IRETD-RF':
        body=['push dword 10002h','push dword 8','push dword after_iret','iretd','after_iret: pushfd','pop ebx'];value=2  # PUSHFD clears RF in the saved image.
    gate=kind.startswith('INT-')
    if gate:
        body=['sti','int 20h'];flags=2;value=0x202 if kind=='INT-trap'else 2
        tail='handler: '+('pushfd\npop ebx\niretd\n'if width==4 else'pushfw\npop bx\niretw\n');extra_ret=3
    if repeat!=1:
        assert bits==32 and width==4 and kind in('immediate','signed-immediate','register','old-ESP','near-call','near-cleanup')
        body=body*(repeat-1)+['trace_target: '+body[0]]+body[1:]
        extra_ret*=repeat
    if c.get('warm_stack'):
        assert bits==32 and width==4 and repeat==1 and kind in('pop-ESP-alias','near-cleanup')
        body=['push eax','pop eax']+body
    prep=['cli']
    if seed is not None:prep +=[f'mov ax,{sp>>4}','mov es,ax',f'mov {w} [es:{sp&15}],{seed}','mov ax,0','mov es,ax']
    prep+=['lgdt [gdt_ptr]','mov eax,11h','mov cr0,eax','jmp dword 8:entry']
    if gate:prep.insert(2,'lidt [idt_ptr]')
    entries={0x9000:0xa007,0xa01c:0x7007,0x9800:0xb003,0xb05c:0x32003,0xb060:0x34003}if pg else{}
    if pg:
        prep[1:1]=[f'mov dword [{at}],{v}'for at,v in entries.items()]+['mov eax,9000h','mov cr3,eax']
        prep[prep.index('mov eax,11h')]='mov eax,80000011h'
    registers=BASE.copy();registers[4]=sp
    if kind.startswith('ENTER'):registers[5]=frame_bp
    entry=['mov ax,10h','mov ss,ax','mov ds,ax','mov es,ax']+[f'mov {r},{v}'for r,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),registers)]
    if c.get('provider'):entry.insert(4,'mov word [4000h],1357h')
    text='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(prep)+f'\nbits {bits}\nentry:\n'+'\n'.join(entry)+'\ntested:\n'+'\n'.join(body)+'\nreturn_here:\n'+('cli\n' if gate else '')+'hlt\nafter_hlt:\n'
    if kind=='near-call':text+='callee: mov ebx,0beefh\n'+('o32 ret'if bits==16 else'ret')+'\n'
    text+=tail
    extra=kind=='POPSS-to16'
    text+='align 8\ngdt: dq 0\ndb 0ffh,0ffh,0,0,0,09ah,'+('0cfh'if bits==32 else'0')+',0\ndb 0ffh,0ffh,0,0,0,092h,0cfh,0\n'+('db 0ffh,0ffh,0,0,0,092h,0,0\n'if extra else'')+f'gdt_ptr: dw {31 if extra else 23}\ndd gdt\n'
    if gate:
        typ=(0x8e if width==4 else 0x86)+(kind=='INT-trap')
        if c.get('gate_error')=='type':typ=2
        if c.get('gate_error')=='NP':typ&=127
        text+=f'gate: dw handler,{0 if c.get("gate_error")=="CS-null"else 8}\ndb 0,{typ}\ndw 0\nidt_ptr: dw 107h\ndd gate-100h\ndb "GATECASE"\ndw gate\n'
    if kind=='IRETD-RF':text+='db "RFCASE01"\ndw after_iret\n'
    if repeat!=1:text+='db "SS32TRCE"\ndd trace_target\n'
    text+='db "SS32CASE"\ndw tested,return_here,after_hlt,gdt\ntimes 510-($-$$) db 0\ndw 0aa55h\n'
    limit=c.get('limit',0xffffffff)
    if limit!=0xffffffff:text=text.replace('db 0ffh,0ffh,0,0,0,092h,0cfh,0',f'db {limit&255},{(limit>>8)&255},0,0,0,092h,{0x40|(limit>>16)},0')
    if not big:text=text.replace('db 0ffh,0ffh,0,0,0,092h,0cfh,0','db 0ffh,0ffh,0,0,0,092h,0,0')
    name=f'{kind}-CS{bits}-op{width*8}-ESP{sp:08X}'+('-PG'if pg else'')+('-fault-'+c.get('gate_error','SS-limit')if c.get('fault')else'')+('-provider'if c.get('provider')else'')+('-pending'if c.get('pending')else'')
    if not big:name+='-SS16'
    if c.get('alias_bp'):name+='-frame-alias'
    if repeat!=1:name+=f'-repeat{repeat}'
    if 'source_index'in c:name+=f'-source{c["source_index"]}'
    if c.get('warm_stack'):name+='-warm'
    if 'cleanup'in c:name+=f'-cleanup{cleanup}'
    source_file=out/(name+'.asm');binary=out/(name+'.sector');source_file.write_text(text);build(source_file,binary)
    raw=binary.read_bytes();tested,retip,end,gdt=struct.unpack_from('<4H',raw,raw.index(b'SS32CASE')+8)
    retired=len(prep)+len(entry)+len(body)+1+extra_ret+int(gate)
    if kind=='near-call':value=retip;registers[3]=0xbeef;retired+=2*repeat
    elif kind=='pop-ESP-alias':registers[4]=value if width==4 else((sp+width)&0xffff0000)|value
    elif kind in('POPSS-to16','pop-memory-ESP'):registers[4]=(sp+width)&0xffffffff
    elif kind in('near-cleanup','far-call','far-call-indirect'):registers[4]=sp+cleanup*repeat
    elif value is not None and kind not in('POPFD-Windows','aggregate')and not kind.startswith('ENTER'):registers[3]=value if width==4 else(registers[3]&0xffff0000)|value
    e=literal(registers,flags=flags,ip=end,retired=retired)
    e.update(segments=[16,8,16,16,0,0],bases=[0]*6,limits=[0xffffffff,0xffffffff if bits==32 else 0xffff,0xffffffff,0xffffffff,0xffff,0xffff],attributes=[0xc1,0xc1 if bits==32 else 1,0xc1,0xc1,1,1],cr0=0x11,tables=[[31 if extra else 23,gdt],[0x3ff,0]])
    if gate:e['tables'][1]=[0x107,struct.unpack_from('<H',raw,raw.index(b'GATECASE')+8)[0]-0x100]
    if kind.startswith('load-segment-'):
        n={'es':0,'ds':3,'fs':4,'gs':5}[seg];e['segments'][n]=16;e['limits'][n]=0xffffffff;e['attributes'][n]=0xc1
    if pg:e.update(cr0=0x80000011,cr3=0x9000)
    if limit!=0xffffffff:
        for n in (0,2,3):e['limits'][n]=limit;e['attributes'][n]=0x41
    if not big:
        for n in(0,2,3):e['limits'][n]=65535;e['attributes'][n]=1
    changes={gdt+13:b'\x9b',gdt+21:b'\x93'}
    if seed is not None:changes[sp]=int(seed).to_bytes(width,'little')
    if kind=='IRETD-RF':
        changes[sp-12]=struct.pack('<III',struct.unpack_from('<H',raw,raw.index(b'RFCASE01')+8)[0],8,2)
    elif gate:
        changes[sp-3*width]=retip.to_bytes(width,'little')+(8).to_bytes(width,'little')+(0x202).to_bytes(width,'little')
        changes[sp-4*width]=value.to_bytes(width,'little')
    elif kind in('aggregate','aggregate-poison'):changes.update(model_changes)
    elif kind in('near-cleanup','far-call','far-call-indirect'):
        changes[sp-width]=(8 if kind!='near-cleanup'else retip).to_bytes(width,'little')
        if kind!='near-cleanup':changes[sp-2*width]=retip.to_bytes(width,'little')
        if repeat!=1:
            # Explicit E8 rel32 forms are five bytes;each RET imm16 discards
            # six bytes without reading them. No target-derived expectation.
            changes={at:value for at,value in changes.items()if at!=sp-width}
            for n in range(repeat):changes[sp+n*cleanup-width]=(tested+(n+1)*5).to_bytes(width,'little')
    elif kind.startswith('load-segment-'):changes[sp-width]=(16).to_bytes(width,'little')
    elif kind.startswith('ENTER'):
        level=int(kind[5:])&31;changes[frame_sp-width]=(frame_bp&((1<<(width*8))-1)).to_bytes(width,'little')
        if level:
            for n in range(1,level):changes[frame_sp-(n+1)*width]=(frame_bp&((1<<(width*8))-1)).to_bytes(width,'little')if c.get('alias_bp')else bytes(width)
            changes[frame_sp-(level+1)*width]=((frame_sp-width)&((1<<(width*8))-1)).to_bytes(width,'little')
    if kind=='POPSS-to16':e['segments'][2]=24;e['attributes'][2]=1;e['limits'][2]=65535;changes[gdt+29]=b'\x93'
    elif kind=='pop-memory-ESP':changes[sp+width]=int(value).to_bytes(width,'little')
    elif kind!='pop-ESP-alias'and value is not None and not gate:changes[sp-width]=int(value).to_bytes(width,'little')
    if c.get('warm_stack')and kind=='pop-ESP-alias':changes[sp-width]=BASE[0].to_bytes(width,'little')
    if pg:
        touched={at>>12 for start,data in changes.items()for at in range(start,start+len(data))}
        def physical(at):
            if at>>12==0x80017:return 0x32000|(at&4095)
            if at>>12==0x80018:return 0x34000|(at&4095)
            return at
        changes={physical(at+i):bytes([v])for at,data in changes.items()for i,v in enumerate(data)}
        # Literal written byte ranges identify which stack PTEs get A/D;
        # do not mark the neighboring present page merely for being mapped.
        bits_by_entry={0x9000:0x20,0xa01c:0x60,0x9800:0x20,
                       0xb05c:0x60 if 0x80017 in touched else 0,
                       0xb060:0x60 if 0x80018 in touched else 0}
        for at,v in entries.items():changes[at]=struct.pack('<I',v|bits_by_entry[at])
    if c.get('fault'):
        e['registers']=BASE.copy();e['registers'][4]=sp;e['EFLAGS']=0x202 if gate else 2;e['EIP']=tested+1 if gate else tested;e['retired']=len(prep)+len(entry)+(1 if gate else 0)
        if kind.startswith('ENTER'):e['registers'][5]=frame_bp
        changes={gdt+13:b'\x9b',gdt+21:b'\x93'}
    if c.get('provider'):
        e['registers']=BASE.copy();e['registers'][4]=sp;e['EIP']=tested;e['retired']=len(prep)+len(entry)
        if kind.startswith('ENTER'):e['registers'][5]=0x18040
        changes={gdt+13:b'\x9b',gdt+21:b'\x93'}
        if kind.startswith('ENTER'):changes[sp-width]=(0x18040).to_bytes(width,'little')
        changes[0x4000]=bytes.fromhex('5713')
    return name,raw,e,changes,tested


def main():
    p=argparse.ArgumentParser()
    for name in('exe','rom','out'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--first-only',action='store_true');p.add_argument('--alias-only',action='store_true')
    p.add_argument('--flat32-hot',action='store_true',help='Literal repeated SS32 stack/near-control baseline before admitting a new fast route')
    p.add_argument('--require-flat32-hits',action='store_true',help='Observe successful new stack completions;cross-page fixtures deliberately remain checked')
    p.add_argument('--trace-tested',action='store_true',help='Retain native instruction trace for the literal tested sequence;estimated clocks,not silicon or Windows performance')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir(parents=True)
    assert not a.require_flat32_hits or a.flat32_hot
    assert not a.trace_tested or a.flat32_hot
    exe=a.exe.read_bytes();mapping=layout(exe[32:]);bias=tight_bias_offset(exe)
    labels={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',a.exe.with_name('native.map').read_text(),re.M)}
    rows=[];builds=[];record=dict(complete=False,cases=rows,builds=builds,scope=__doc__,EXE_SHA256=hashlib.sha256(a.exe.read_bytes()).hexdigest())
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    def build(src,dst):
        with dst.with_suffix('.stdout').open('xb')as o,dst.with_suffix('.stderr').open('xb')as e:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(dst),str(src)],stdout=o,stderr=e);b=dict(PID=child.pid,source=str(src));builds.append(b);save();b.update(numeric_wait=child.wait(timeout=10),forced=False,EOF=True);save()
        assert b['numeric_wait']==0
    try:
        selected=list(configurations());selected=selected[:1]if a.first_only else selected
        if a.alias_only:selected=[c for c in selected if c.get('alias_bp')]
        if a.flat32_hot:
            selected=[dict(bits=32,width=4,kind=k,repeat=4)for k in('immediate','signed-immediate','old-ESP','near-call','near-cleanup')]
            selected +=[dict(bits=32,width=4,kind='register',repeat=4,source_index=n)for n in range(8)]
            selected +=[dict(bits=32,width=4,kind='immediate',repeat=4,sp=sp,paging=pg)for sp,pg in((0x17002,False),(0x80018002,True),(0x7df0,False))]
            selected +=[dict(bits=32,width=4,kind='immediate',repeat=4,sp=sp,paging=pg)for sp,pg in((0x10000,False),(0x80018004,True),(0x80017fff,True))]
            if not a.trace_tested:
                selected +=[dict(bits=32,width=4,kind='pop-ESP-alias',warm_stack=True,sp=0x1fffc),dict(bits=32,width=4,kind='near-cleanup',warm_stack=True,cleanup=65535)]
        for config in selected:
            assert time.monotonic()-START<180
            name,raw,want,changes,tested=make(config,build,a.out)
            cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18));ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            offered=[]
            def pending(u,pc,size,m):
                base=0x10100+m['data_file_offset']
                if not offered and int.from_bytes(u.mem_read(base+m['arch']+128,4),'little')==tested:
                    offered.append(True);u.mem_write(base+m['pending'],b'\x01')
            opts={}
            if config.get('provider'):opts.update(outer_frame_paragraphs=0x400,fail=dict(operation='write',position=0x7000,partial=10,error=5))
            if config.get('pending'):opts.update(observer=pending)
            stack_completions=[];installed=[];trace=[];active=[False];trace_end=[]
            if a.require_flat32_hits or a.trace_tested:
                trace_start=struct.unpack_from('<I',raw,raw.index(b'SS32TRCE')+8)[0]if a.trace_tested else tested
                def observe(machine,pc,size,m):
                    if installed:return
                    installed.append(True)
                    def completed(u,address,size,unused):stack_completions.append(address)
                    if a.require_flat32_hits:
                        for label in('v2_flat32_stack_finish','v2_flat32_branch_absolute'):
                            at=0x10100+labels[label];machine.hook_add(UC_HOOK_CODE,completed,begin=at,end=at)
                    if a.trace_tested:
                        dispatch=0x10100+labels['v2_tight_dispatch_2100'];step=0x10100+mapping['step']
                        def native(u,address,size,unused):
                            if trace_end:return
                            ip=tight_cursor_ip(u,mapping,bias,1)if address==dispatch else int.from_bytes(u.mem_read(0x10100+mapping['data_file_offset']+mapping['arch']+128,4),'little')if address==step else None
                            if ip==trace_start:active[0]=True
                            if active[0]and ip==want['EIP']-1:
                                trace_end.append(address);active[0]=False;return
                            if active[0]:trace.append((address,bytes(u.mem_read(address,size))))
                        machine.hook_add(UC_HOOK_CODE,native)
                opts.update(observer=observe,observer_points=('step',))
            g=run(a.exe.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=10000000,**opts)
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,stop=g['stop'],pending=g['pending'],shadow=g['shadow'],report=g['report']);rows.append(row);save()
            if a.trace_tested:
                assert trace and len(trace_end)==1
                row.update(native_trace=[(pc,raw.hex())for pc,raw in trace]);save()
                from v2_price_trace import price_trace
                row.update(modeled_table_clocks=price_trace(trace,trace_end[0]),encoding_bytes=sum(len(raw)for pc,raw in trace),cost_scope='Final warmed pair: first opcode dispatch through dispatch of the finalHLT,including checked-route costs on misses. First three pairs still execute and remain in fullCPU/RAM oracle. Table plus4clocks/encoding-byte shown separately;not physical8088 or wholeboot speed.');save()
            if a.require_flat32_hits:
                row['actual_successful_stack_or_near_completions']=len(stack_completions);save()
                # All repeated pairs after the first checked write/read pair
                # must complete here. A straddling four-byte slot stays checked.
                # RET6 crosses from the initial page16 slot to page17 on
                # its second CALL. That pair legitimately republishes both
                # memos;only the final two pairs hit. Do not weaken this to
                # 'some fast instruction' or force a proof across pages.
                want_hits=(2 if config['kind']=='near-cleanup'else 1)if config.get('warm_stack')else 0 if config.get('sp')in(0x17002,0x80018002)else 4 if config['kind']=='near-cleanup'else 6
                assert len(stack_completions)==want_hits,row
            (a.out/(name+'-RAM.gz')).write_bytes(gzip.compress(g['effective_RAM'],mtime=0))
            assert g['state']==want,(name,want,g['state'])
            assert row['RAM_equal'],(name,'full8MiB physicalRAM')
            assert g['native_completed']and g['stop']==(3 if config.get('provider')else (5 if config['kind'].startswith('INT-') else 2) if config.get('fault')else 1)and g['pending']==int(config.get('pending',False))and not g['ISR']
            if config.get('pending'):assert offered and 'IRQCOUNT=00000000'in g['report']
            if config.get('provider'):
                row['provider_failures']=g['provider_failures'];save()
                assert g['native_error']==5 and len(g['provider_failures'])==1
                assert g['provider_failures'][0]['actual_partial_bytes']==10
                backing=bytearray(8388608);backing[0x7000:0x700a]=cold[0x7000:0x700a]
                assert g['scratch']==backing
            assert g['shadow']==2*int(config.get('fault',False)and config['kind'].startswith('INT-'))
            if config.get('fault'):
                pair={'type':(13,0x102),'NP':(11,0x102),'CS-null':(13,0)}.get(config.get('gate_error'),(12,0))
                assert (g['protected_diagnostic']['vector'],g['protected_diagnostic']['error'])==pair
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
        record['complete']=True;print('PASS',len(rows),'literal SS32 basic stack questions',flush=True)
    except BaseException as error:record['error']=repr(error);raise
    finally:record['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
