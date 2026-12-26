"""Literal cold guest-owned IDT/TSS V86 software entry/return oracles."""
import struct
from v2_v86_execution_cases import BASE


def make(name,build,out,literal,**c):
    pg=c.get('pg',False);big=c.get('ss32',False);vector=c.get('vector',0x21)
    flags=c.get('flags',0x23002);sp=c.get('sp',0x7000)
    selectors=list(c.get('selectors',[0x1111,0,0x2000,0x3000,0x4000,0x5000]))
    initial_regs=list(c.get('initial_regs',BASE))
    old=[0x500,0,flags,initial_regs[4],selectors[2],selectors[0],selectors[3],selectors[4],selectors[5]]
    gate=bytearray(struct.pack('<HHBBH',c.get('target',0x7d40)&65535,c.get('cs',0x20),c.get('reserved',0),c.get('gate',0xee),c.get('target',0x7d40)>>16))
    tss_limit=c.get('tss_limit',0x1ff)
    tss_desc=struct.pack('<H',tss_limit)+bytes.fromhex('000001890000')
    descs=[bytes(8),bytes.fromhex('ffff0000009a0000'),bytes.fromhex('ffff000000920000'),tss_desc,bytes.fromhex(c.get('code','ffff0000009a0000')),bytes.fromhex(c.get('stack','ffff000000920000'))]
    if big:descs[5]=descs[5][:6]+bytes([descs[5][6]|0x40])+descs[5][7:]
    before=bytes.fromhex(c.get('before',''))
    vm=before+bytes.fromhex(c.get('insn','cd'+bytes([vector]).hex()))+bytes.fromhex(c.get('after',''))+b'\x0f\x0b'
    prep=['cli','mov si,7d80h','mov di,4fc0h','mov cx,18','rep movsw','mov si,7da4h','mov di,500h',f'mov cx,{len(vm)}','rep movsb']
    stores={0x3000+vector*8:bytes(gate)}
    if c.get('idt_limit')is not None:pass
    for at,v in stores.items():
        for i in range(0,len(v),4):prep.append(f'mov dword [{at+i}],{int.from_bytes(v[i:i+4],"little")}')
    prep+=['mov ax,1000h','mov es,ax',f'mov dword [es:4],{sp}',f'mov word [es:8],{c.get("ss",0x28)}','mov ax,0','mov es,ax']
    prep+=c.get('prep_extra',[])
    entries={}
    if pg:
        entries={0x9000:0xa007,0xa000:7,0xa00c:0x3003,0xa010:0x4003,0xa014:0x5003,0xa018:c.get('stack_page',0x30003),0xa01c:0x7003,0xa040:0x10003}
        if c.get('cross'):entries[0xa014]=0x32003
        if c.get('high_stack'):entries.update({0x9800:0xb003,0xb018:0x30003})
        entries.update(c.get('entries',{}))
        prep += [f'mov dword [{at}],{v}'for at,v in entries.items()]
        prep+=['mov eax,9000h','mov cr3,eax']
    prep+=['lgdt [7db8h]','lidt [7dbeh]','mov eax,'+('80000011h'if pg else'11h'),'mov cr0,eax','jmp 8:entry']
    enter=['mov ax,10h','mov ss,ax']+([]if c.get('noTR')else['mov ax,18h','ltr ax'])+[f'mov {r},{v}'for r,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),initial_regs[:4]+[0x4fc0]+initial_regs[5:])]+['iretd']
    handler=c.get('handler')or(['push eax','mov ax,28h','mov ds,ax','pop eax','mov dword [1100h],12345678h','iretd']if c.get('roundtrip')else['hlt'])
    if c.get('roundtrip')and pg:entries[0xa004]=0x31003;prep.insert(-5,f'mov dword [0a004h],{entries[0xa004]}')
    text='bits16\norg 7c00h\n'+'\n'.join(prep)+'\ntimes 100h-($-$$) db 0\nentry:\n'+'\n'.join(enter)+'\ntimes 140h-($-$$) db 0\nhandler:\n'+'\n'.join(handler)+'\ntimes 180h-($-$$) db 0\ndd '+','.join(str(v)for v in old)+'\ntimes 1a4h-($-$$) db 0\ndb '+','.join(str(v)for v in vm)+'\ntimes 1b8h-($-$$) db 0\ndw 2fh\ndd 7dc8h\ndw '+str(c.get('idt_limit',0x10f))+'\ndd 3000h\ntimes 1c8h-($-$$) db 0\n'+''.join('db '+','.join(str(v)for v in desc)+'\n'for desc in descs)+'times 510-($-$$) db 0\ndw 0aa55h\n'
    text=text.replace('bits16','bits 16')
    asm=out/('VM-int-'+name+'.asm');bin=out/('VM-int-'+name+'.sector');asm.write_text(text);build(asm,bin);raw=bin.read_bytes()
    regs=list(c.get('regs',BASE))
    e=literal(regs.copy(),ip=0x7d41,flags=flags&~0x34100&(~0x200 if c.get('gate',0xee)&15==14 else 0xffffffff),retired=len(prep)+len(enter)+2+c.get('before_count',0))
    e.update(segments=[0,0x20,0x28,0,0,0],bases=[0]*6,limits=[0,65535,65535,0,0,0],access=[0,155,147,0,0,0],attributes=[0,1,0x41 if big else 1,0,0,0],CPL=0,cr0=0x80000011 if pg else 0x11,cr3=0x9000 if pg else 0,tables=[[47,0x7dc8],[c.get('idt_limit',0x10f),0x3000]])
    e['registers'][4]=(sp-36)&0xffffffff if big else((sp&0xffff0000)|((sp-36)&65535))
    e['access'][1]=descs[4][5]|1
    if c.get('code32'):e['attributes'][1]=0x41
    if c.get('high_stack'):e['limits'][2]=0xffffffff;e['attributes'][2]=0xc1
    if c.get('roundtrip'):
        e.update(segments=selectors,bases=[s*16 for s in selectors],limits=[65535]*6,access=[147,155,147,147,147,147],attributes=[1]*6,CPL=3,EFLAGS=flags,EIP=0x500+len(vm)-2,retired=e['retired']-1+len(handler));e['registers']=BASE.copy()
    frame=[0x500+len(vm)-2,0,flags,BASE[4],selectors[2],selectors[0],selectors[3],selectors[4],selectors[5]]
    changes={0x4fc0:struct.pack('<9I',*old),0x500:vm,0x7dd5:b'\x9b',0x7ddd:b'\x93',0x7ded:bytes([descs[4][5]|1]),0x7df5:bytes([descs[5][5]|1])}|stores
    for i,v in enumerate(struct.pack('<IH',sp,c.get('ss',0x28))):changes[0x10004+i]=bytes([v])
    if not c.get('noTR'):changes[0x7de5]=b'\x8b'
    logical=(sp-36)&65535 if not big else sp-36
    packed=struct.pack('<9I',*frame)
    for i,b in enumerate(packed if not c.get('fault')or c.get('committed_frame')else b''):
        if c.get('committed_tail')and i<36-c['committed_tail']:continue
        la=logical+i;physical=la
        if pg:
            page=la>>12;entry=entries.get(0xb000+(page&1023)*4 if page>=0x80000 else 0xa000+page*4);assert entry is not None,(name,hex(la));physical=(entry&~4095)|(la&4095)
        changes[physical]=bytes([b])
    if c.get('roundtrip'):
        changes[0x31100 if pg else 0x1100]=bytes.fromhex('78563412')
        # Handler's PUSH EAX is below the entry frame and is not undone by POP.
        physical=logical-4 if not pg else((entries[0xa000+((logical-4)>>12)*4]&~4095)|((logical-4)&4095))
        changes[physical]=struct.pack('<I',BASE[0])
    if pg:
        used={0,3,4,7,16,logical>>12,(sp-1)>>12}
        dirty={7,logical>>12,(sp-1)>>12}
        if c.get('roundtrip'):used.add(1);dirty.add(1)
        for at,v in entries.items():
            directory=at in(0x9000,0x9800);page=0x80000+(at-0xb000)//4 if at>=0xb000 else(at-0xa000)//4
            changes[at]=struct.pack('<I',v|(0x20 if directory or page in used else 0)|(0x40 if not directory and page in dirty else 0))
    oldstate=literal(regs.copy(),ip=0x500+len(before),flags=flags,retired=len(prep)+len(enter)+c.get('before_count',0));oldstate.update(segments=selectors,bases=[s*16 for s in selectors],CPL=3,cr0=e['cr0'],cr3=e['cr3'],tables=e['tables'])
    if c.get('fault'):
        e=oldstate.copy();changes.pop(0x7ded);changes.pop(0x7df5)
        if pg:
            used={0,4,7}|set(c.get('reads',()))
            for at,v in entries.items():changes[at]=struct.pack('<I',v|(0x20 if at==0x9000 or (at-0xa000)//4 in used else 0)|(0x40 if (at-0xa000)//4==7 else 0))
    return ('VM-int-'+name,raw[:510].hex(),e,changes,{},dict(old=oldstate,frame=frame,TR=[24,0x10000,tss_limit,139,0,1]if not c.get('noTR')else[0]*6,config=c,entry_retired=len(prep)+len(enter),stop=c.get('stop',5)if c.get('fault')else(2 if c.get('roundtrip')else 1),diagnostic=c.get('diag',(65535,0,0)),page_reason=0,literal_only='Detected-undelivered entry fault or explicit unsupported domain; no equality to a v1 exception-delivery trace claimed.'if c.get('fault')else None))


def cases(build,out,literal):
    return [make(name,build,out,literal,**cfg)for name,cfg in[
        ('entry',{}),('trap-IF1',dict(gate=0xef,flags=0x23202)),('interrupt-IF1',dict(flags=0x23202)),
        ('gate-RPL-ignored',dict(cs=0x23)),('operand66-gate32',dict(insn='66cd21')),('SS32',dict(ss32=True)),
        ('PG-supervisor-stack',dict(pg=True)),('PG-cross',dict(pg=True,sp=0x600c,cross=True)),
        ('frame-code-alias',dict(pg=True,sp=0x524,stack_page=3)),
        ('handler-IRETD',dict(roundtrip=True)),('PG-handler-IRETD',dict(pg=True,roundtrip=True)),
        ('software-INT8-noerror',dict(vector=8)),('INT3-IOPL0',dict(vector=3,insn='cc',flags=0x20002)),('INTO-IOPL0',dict(vector=4,insn='ce',flags=0x20802))]]


def extra_cases(build,out,literal):
    rows=[make(n,build,out,literal,**c)for n,c in[
      ('SS16-high-SP',dict(sp=0x12347000)),
      ('frame-GDT-A1-alias',dict(sp=0x7e00,code='ffff0000009b0000',stack='ffff000000930000')),
      ('PG-stack-readonly-supervisor',dict(pg=True,stack_page=0x30001)),
      ('CS32',dict(code32=True,code='ffff0000009a4000')),
      ('SS32-high-TSS-alias',dict(ss32=True,sp=0x10008,high_stack=True,stack='ffff00000092cf00'))]]
    item=make('pending-entry',build,out,literal);item[5].update(pending=(1,),devices='010000',literal_only='Native pending-edge bookkeeping fixture, no physical8259 acknowledgment claim.');rows.append(item)
    item=make('pending-trap-ISR',build,out,literal,flags=0x23202,gate=0xef);item[5].update(event_at=(item[5]['entry_retired'],(1,1,0)),devices='010100',literal_only='Native ISR/pending fixture; software entry neither EOI nor hardware acceptance.');rows.append(item)
    regs=BASE.copy();regs[0]=0xaabb2000
    item=make('shadow-GP',build,out,literal,before='b800208ed0',before_count=2,regs=regs,gate=0x8e,fault=True,stop=5,diag=(13,0x10a,0));item[5].update(pending=(1,),devices='010001');rows.append(item)
    return rows


def boundaries(build,out,literal):
    rows=[('IDT-limit',dict(idt_limit=0x10e),5,(13,0x10a,0)),
      ('gate-type',dict(gate=0xe2),5,(13,0x10a,0)),('gate-DPL-before-NP',dict(gate=0x0e),5,(13,0x10a,0)),
      ('gate-NP',dict(gate=0x6e),5,(11,0x10a,0)),('gate16-closed',dict(gate=0xe6),2,(65535,0,0)),
      ('taskgate-closed',dict(gate=0xe5),2,(65535,0,0)),('reserved-closed',dict(reserved=1),2,(65535,0,0)),
      ('CS-null',dict(cs=0),5,(13,0,0)),('CS-index',dict(cs=0x40),5,(13,0x40,0)),
      ('CS-type-before-NP',dict(code='ffff000000120000'),5,(13,0x20,0)),
      ('CS-DPL',dict(code='ffff000000fa0000'),5,(13,0x20,0)),('CS-conforming',dict(code='ffff0000009e0000'),5,(13,0x20,0)),
      ('CS-NP',dict(code='ffff0000001a0000'),5,(11,0x20,0)),('TR-invalid-closed',dict(noTR=True),2,(65535,0,0)),
      ('CS-NP-before-DPL',dict(code='ffff0000007a0000'),5,(11,0x20,0)),
      ('CS-execute-only-closed',dict(code='ffff000000980000'),2,(65535,0,0)),
      ('SS-null',dict(ss=0),5,(13,0,0)),('SS-index',dict(ss=0x40),5,(10,0x40,0)),
      ('SS-RPL',dict(ss=0x2b),5,(10,0x28,0)),('SS-DPL-before-NP',dict(stack='ffff000000720000'),5,(10,0x28,0)),
      ('SS-readonly',dict(stack='ffff000000900000'),5,(10,0x28,0)),('SS-NP',dict(stack='ffff000000120000'),5,(12,0x28,0)),
      ('stack-limit-before-target',dict(stack='ff0f000000920000',target=0x10000),5,(12,0,0)),
      ('target-limit',dict(target=0x10000),5,(13,0,0)),('stack-wrap-closed',dict(sp=16),2,(65535,0,0)),
      ('PG-stack-limit-before-walk',dict(pg=True,stack='ff0f000000920000',reads=(3,16)),5,(12,0,0)),
      ('IOPL-before-IDT',dict(flags=0x20002,idt_limit=0),5,(13,0,0)),
      ('accessed-frame-alias-closed',dict(sp=0x7e00),2,(65535,0,0))]
    return [make('boundary-'+n,build,out,literal,**(cfg|dict(fault=True,stop=stop,diag=diag)))for n,cfg,stop,diag in rows]
