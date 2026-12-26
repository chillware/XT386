"""Cold literal vector6 frames, not reference-derived expected fault behavior.

Original386 9.8.6/9.5/INT and the declared later-386 opcode map. Every public
handler checks fault IP, CS, FLAGS and stack position before recording success.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct,subprocess
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware

H=lambda b:hashlib.sha256(b).hexdigest()


def make(out,opcode,*,mode='real',gate32=True,code32=False,trap=False,valid_stop=False,valid_run=False,entry_fault=None,high_ip=False,ss32=False,new_code=False):
    pm=mode=='protected';slot=4 if pm and gate32 else 2
    saved_flags=0x10002 if slot==4 else 2
    initial_sp=0x17000 if ss32 else 0x7000
    frame_start=initial_sp-slot*3
    prep=['cli','mov sp,7000h']
    if pm:
        access=0x8f if trap else 0x8e
        if not gate32:access-=8
        if entry_fault=='type-before-presence':access=2
        if entry_fault=='gate-NP':access=0xe
        prep+=['mov word [8030h],'+('0'if entry_fault=='target-limit'else'handler'),'mov word [8032h],'+('0'if entry_fault=='CS-null'else'8'),f'mov word [8034h],{access<<8}','mov word [8036h],'+('1'if entry_fault=='target-limit'else'0'),'lgdt [gdt_ptr]','lidt [idt_ptr]','mov eax,11h','mov cr0,eax','jmp 8:entry']
        if new_code:prep[3]='mov word [8032h],24'
        entry=['mov ax,10h','mov ss,ax','mov eax,0']
        if ss32:entry.insert(2,'mov esp,17000h')
        if high_ip:
            prep[2:2]=['mov ax,1000h','mov es,ax',f'mov word [es:0],{int.from_bytes(opcode,"little")}','mov ax,0','mov es,ax']
            entry.append('jmp dword 8:10000h')
    else:
        prep+=['mov word [18h],handler','mov word [1ah],0'];entry=[]
    # EBP saves are DWORDs even in16-bit handlers; frame slots follow gate size.
    w='dword'if slot==4 else'word'
    read=lambda off:f'mov eax,[ss:ebp+{off}]'if slot==4 else f'movzx eax,word [ss:ebp+{off}]'
    handler=['push ebp','mov ebp,esp','push eax',read(4),'mov [ss:2000h],eax','cmp eax,fault','jne bad',read(4+slot),'mov [ss:2004h],eax',f'cmp eax,{8 if pm else 0}','jne bad',read(4+slot*2),'mov [ss:2008h],eax',f'cmp eax,{saved_flags}','jne bad','mov eax,ebp','add eax,4',f'cmp eax,{frame_start}','jne bad','mov byte [ss:2010h],1']
    if pm:handler+=['hlt']  # Protected same-level IRET is a separate closed path.
    else:handler+=[f'add {w} [ss:ebp+4],{len(opcode)}','pop eax','pop ebp','iret']
    if ss32:
        # Inspect the frame directly, independently of stack-handler execution.
        handler=['mov eax,[ss:esp]','mov [ss:2000h],eax','cmp eax,'+('10000h'if high_ip else'fault'),'jne bad',
                 'mov eax,[ss:esp+4]','mov [ss:2004h],eax','cmp eax,8','jne bad',
                 'mov eax,[ss:esp+8]','mov [ss:2008h],eax',f'cmp eax,{saved_flags}','jne bad',
                 f'cmp esp,{frame_start}','jne bad','mov byte [ss:2010h],1','hlt']
    text='bits 16\norg 7c00h\n'+'\n'.join(prep)+f'\nbits {32 if code32 else 16}\nentry:\n'+'\n'.join(entry)+'\nfault: db '+','.join(str(v)for v in opcode)+'\nafter:\nmov eax,0beefh\nhlt\nhandler:\n'+'\n'.join(handler)+'\nbad: mov eax,0dead0006h\nhlt\n'
    stack_limit=0x6ffa if entry_fault=='stack-limit'else 0x1ffff if ss32 else 65535
    idt_limit=47 if entry_fault=='IDT-limit'else 55
    if high_ip:text=text.replace('cmp eax,fault','cmp eax,10000h')
    code_attribute=(0x40 if code32 else 0)|(1 if high_ip else 0)
    text+=f'align 8\ngdt: dq 0\ndb 0ffh,0ffh,0,0,0,09ah,{code_attribute},0\ndb {stack_limit&255},{(stack_limit>>8)&255},0,0,0,092h,{0x41 if ss32 else 0},0\ngdt_ptr: dw 23\ndd gdt\nidt_ptr: dw {idt_limit}\ndd 8000h\n'
    if new_code:text=text.replace('gdt_ptr: dw 23',f'db 0ffh,0ffh,0,0,0,09ah,{code_attribute},0\ngdt_ptr: dw 31')
    text+="db 'UDCASE01'\ndw fault,after,handler,bad,gdt\ntimes 510-($-$$) db 0\ndw 0aa55h\n"
    name=mode+('-CS32'if code32 else'')+('-gate32'if pm and gate32 else'-gate16'if pm else'')+('-trap'if trap else'')+('-highIP'if high_ip else'')+('-SS32'if ss32 else'')+('-A0-target'if new_code else'')+'-'+opcode.hex()+('-'+entry_fault if entry_fault else'')
    asm=out/(name+'.asm');bin=out/(name+'.sector');asm.write_text(text)
    subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(asm),'-o',str(bin)],check=True,timeout=10)
    raw=bin.read_bytes();fault,after,target,bad,gdt=struct.unpack_from('<5H',raw,raw.index(b'UDCASE01')+8)
    if high_ip:fault=0x10000
    flags=0x46 if pm else 2
    regs=[frame_start,0,0,0,frame_start-8,frame_start-4,0,0]if pm else[0xbeef,0,0,0,0x7000,0,0,0]
    if ss32:regs=[saved_flags,0,0,0,frame_start,0,0,0]
    e=literal(regs,flags=flags,retired=len(prep)+len(entry)+len(handler)+(0 if pm else 2))
    # HLT is the final byte before bad; the real caller's HLT ends at handler.
    e['EIP']=bad if pm else target
    if pm:
        e.update(segments=[0,8,16,0,0,0],bases=[0]*6,access=[147,155,147,147,147,147],attributes=[1,0x41 if code32 else 1,1,1,1,1],cr0=0x11,tables=[[23,gdt],[idt_limit,0x8000]])
        e['limits'][2]=stack_limit
        if ss32:e['attributes'][2]=0x41
        if high_ip:e['limits'][1]=0x1ffff
        if new_code:e['segments'][1]=24;e['tables'][0][0]=31
    changes={0x2000:struct.pack('<III',fault,8 if pm else 0,saved_flags),0x2010:b'\x01'}
    frame=struct.pack('<III',fault,8,saved_flags)if slot==4 else struct.pack('<HHH',fault,8 if pm else 0,2)
    if not pm:frame=struct.pack('<HHH',after,0,2)
    changes[frame_start]=frame
    if not ss32:
        changes[frame_start-4]=bytes(4);changes[frame_start-8]=bytes(4)
    if pm:
        changes[0x8030]=struct.pack('<HHBBH',0 if entry_fault=='target-limit'else target,0 if entry_fault=='CS-null'else 24 if new_code else 8,0,access,1 if entry_fault=='target-limit'else 0)
        changes[gdt+13]=b'\x9b';changes[gdt+21]=b'\x93'
        if new_code:changes[gdt+29]=b'\x9b'
        if high_ip:changes[0x10000]=opcode
    else:changes[0x18]=struct.pack('<HH',target,0)
    if valid_stop:
        if pm:
            e.update(registers=[0,0,0,0,0x7000,0,0,0],EIP=fault,EFLAGS=2,retired=len(prep)+len(entry))
            changes={at:v for at,v in changes.items()if at in(0x8030,gdt+13,gdt+21)}
        else:
            e=literal([0,0,0,0,0x7000,0,0,0],ip=fault,retired=len(prep))
            changes={0x18:struct.pack('<HH',target,0)}
    if valid_run:
        # The valid opcode retires, then MOV and HLT run without a #UD frame.
        e=literal([0xbeef,0,0,0,0x7000,0,0,0],ip=target,retired=len(prep)+3)
        changes={0x18:struct.pack('<HH',target,0)}
    if entry_fault:
        e.update(registers=[0,0,0,0,0x7000,0,0,0],EIP=fault,EFLAGS=2,retired=len(prep)+len(entry))
        changes={at:v for at,v in changes.items()if at==0x8030 or at in(gdt+13,gdt+21)}
    return name,raw,e,changes


def make_vm(out,build,*,opcode='0fa6',pg=False,cross=False,gate=0x8e,alias=False,flags=0x23002):
    from v2_v86_interrupt_cases import make as vm_make
    sp=0x524 if alias else 0x600c if cross else 0x7000;start=sp-36
    handler=['cmp dword [ss:esp],500h','jne bad','cmp dword [ss:esp+4],0','jne bad',
             f'cmp dword [ss:esp+8],{flags|0x10000}','jne bad',f'cmp esp,{start}','jne bad',
             'mov byte [ss:2000h],1','hlt','bad: hlt']
    name='UD-'+opcode+('-PG'if pg else'')+('-cross'if cross else'')+('-code-alias'if alias else'')+('-RF1'if flags&0x10000 else'')
    cfg=dict(vector=6,insn=opcode,gate=gate,handler=handler,pg=pg,sp=sp,flags=flags)
    if pg:cfg['entries']={0xa008:0x2003}
    if cross:cfg['cross']=True
    n,code,e,changes,extra,m=vm_make(name,build,out,literal,**cfg)
    raw=bytes.fromhex(code)+b'\x55\xaa'
    marker=bytes.fromhex('36c606002001f4');at=raw.index(marker)
    e['EIP']=0x7c00+at+len(marker);e['EFLAGS']=0x3046
    e['retired']=m['entry_retired']+10 # nine checks/branches + HLT,UD attempt zero
    def phys(la):
        if not pg:return la
        page=la>>12
        return (0x30000 if page==6 else 0x32000 if page==5 and cross else page*4096)|(la&4095)
    frame=[0x500,0,flags|0x10000,m['old']['registers'][4],0x2000,0x1111,0x3000,0x4000,0x5000]
    for i,b in enumerate(struct.pack('<9I',*frame)):changes[phys(start+i)]=bytes([b])
    changes[0x2000]=b'\x01'
    if pg:changes[0xa008]=struct.pack('<I',0x2063)
    return n,raw,e,changes


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--arpl',action='store_true',help='Original386 mode-illegalARPL versus valid protected-unimplemented boundary');p.add_argument('--first-only',action='store_true');p.add_argument('--boundaries-only',action='store_true');p.add_argument('--vm-extra-only',action='store_true');p.add_argument('--pm-extra-only',action='store_true');a=p.parse_args();assert not a.out.exists();a.out.mkdir(parents=True)
    exe=a.exe.read_bytes();rom=a.rom.read_bytes();rows=[];record=dict(complete=False,EXE_SHA256=H(exe),cases=rows,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    # Real-mode LAR raises #UD before decoding the selector operand. Include
    # its ModR/M byte so the handler resumes at the following instruction.
    configs=[dict(opcode=bytes.fromhex(x))for x in('0fa6','0fa7','660fa6','670fa7','6466f30fa6','0f0b','0fff','0f02c0')]
    configs +=[dict(opcode=bytes.fromhex(x),mode='protected',gate32=g,code32=c,trap=t)for x,g,c,t in(('0fa6',True,False,False),('0fa7',False,False,False),('660fa6',True,False,True),('0fa7',True,True,False))]
    # The MOV DR former two-byte 0F21 fixture acquired an
    # invalid memory ModRM from the following MOV,so it is now covered by the
    # explicit MOV-DR fault literals. MOV TR remains valid but unimplemented.
    # Old 0F21 stop records are retained,not retroactively relabelled.
    configs +=[dict(opcode=bytes.fromhex(x),valid_stop=True)for x in('0f24','82','d6','f1','0f07','0f10')]
    # Complete SETO, SHRD (zero count) and LFS encodings now execute.
    configs +=[dict(opcode=bytes.fromhex(x),valid_run=True) for x in ('0f90c0','0facc000','0fb4060050')]
    if a.arpl:
        configs=[dict(opcode=bytes.fromhex(x))for x in('63c0','6338','666338','676338','6466f36338')]
        configs +=[dict(opcode=bytes.fromhex(x),mode='protected',code32=c,valid_stop=True)for c in(False,True)for x in('63c0','6338')]
    if a.first_only:configs=configs[:1]
    if a.boundaries_only:configs=[dict(opcode=bytes.fromhex('0fa6'),mode='protected',entry_fault=x)for x in('IDT-limit','type-before-presence','gate-NP','CS-null','stack-limit','target-limit')]
    if a.vm_extra_only:configs=[]
    if a.pm_extra_only:configs=[dict(opcode=bytes.fromhex('0fa6'),mode='protected',code32=True,high_ip=True),dict(opcode=bytes.fromhex('0fa7'),mode='protected',ss32=True),dict(opcode=bytes.fromhex('0fa6'),mode='protected',code32=True,high_ip=True,ss32=True),dict(opcode=bytes.fromhex('0fa6'),mode='protected',new_code=True)]
    try:
        for config in configs:
            assert time.monotonic()-START<120
            name,raw,expected,changes=make(a.out,**config);image=raw+bytes(1474560-512)
            cold=owned_removable_firmware(initial(raw,rom,18));ram=bytearray(cold)
            for at,data in changes.items():ram[at:at+len(data)]=data
            g=run(exe,image,initial_RAM=cold,seconds=10,native_guard=10000000)
            row=dict(name=name,PASS=False,expected=expected,actual=g['state'],stop=g['stop'],report=g['report'],CPU_equal=g['state']==expected,RAM_equal=g['effective_RAM']==ram);rows.append(row)
            (a.out/(name+'-RAM.gz')).write_bytes(gzip.compress(g['effective_RAM'],mtime=0));save()
            assert row['CPU_equal'],(name,'architecture',expected,g['state'])
            assert row['RAM_equal'],(name,'RAM',[(hex(i),ram[i],g['effective_RAM'][i])for i in range(len(ram))if ram[i]!=g['effective_RAM'][i]][:24])
            assert g['native_completed']and g['stop']==(5 if config.get('entry_fault')else 2 if config.get('valid_stop')else 1)and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
            if config.get('entry_fault'):
                expected_secondary={'IDT-limit':(13,0x32),'type-before-presence':(13,0x32),'gate-NP':(11,0x32),'CS-null':(13,0),'stack-limit':(12,0),'target-limit':(13,0)}[config['entry_fault']]
                d=g['GP_delivery'];assert d['count']==0 and d['primary_vector']==6 and d['primary_error']==0 and d['nested_class']==1
                assert (d['secondary_vector'],d['secondary_error'])==expected_secondary
            row['PASS']=True;save();print('PASS literal UD',name,flush=True)
        if not a.first_only and not a.boundaries_only and not a.pm_extra_only:
            def assemble(src,dst):subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
            vm_configs=(dict(opcode='6338'),dict(opcode='666338',gate=0x8f),dict(opcode='6338',pg=True),dict(opcode='676338',pg=True,cross=True),dict(opcode='6338',pg=True,alias=True),dict(opcode='6338',flags=0x33002))if a.arpl else(dict(pg=True,alias=True),dict(flags=0x33002))if a.vm_extra_only else(dict(),dict(opcode='660fa7',gate=0x8f),dict(pg=True),dict(pg=True,cross=True))
            for cfg in vm_configs:
                name,raw,expected,changes=make_vm(a.out,assemble,**cfg)
                cold=owned_removable_firmware(initial(raw,rom,18));ram=bytearray(cold)
                for at,data in changes.items():ram[at:at+len(data)]=data
                g=run(exe,raw+bytes(1474560-512),initial_RAM=cold,seconds=10,native_guard=10000000)
                row=dict(name=name,PASS=False,expected=expected,actual=g['state'],stop=g['stop'],report=g['report'],CPU_equal=g['state']==expected,RAM_equal=g['effective_RAM']==ram);rows.append(row);save()
                (a.out/(name+'-RAM.gz')).write_bytes(gzip.compress(g['effective_RAM'],mtime=0))
                assert row['CPU_equal'],(name,'architecture',expected,g['state'])
                assert row['RAM_equal'],(name,'RAM',[(hex(i),ram[i],g['effective_RAM'][i])for i in range(len(ram))if ram[i]!=g['effective_RAM'][i]][:24])
                assert g['GP_delivery']['count']==1 and g['GP_delivery']['primary_vector']==6
                assert g['native_completed']and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']
                row['PASS']=True;save();print('PASS literal UD',name,flush=True)
        record['complete']=True
    except BaseException as error:record['error']=repr(error);raise
    finally:record['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
