"""Independent public cold VM execution programs and integer/RAM oracles."""
import struct

BASE=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x12347000,0x12345678,0xabcdef01,0x88776655]


def make(name,body,regs,flags,literal,build,out,*,pg=False,vm_flags=0x23002,changes=None,touches=(),tss=False,bitmap=0,port=0x20,deny=None,stop=2,diag=(65535,0,0),terminal='db 0fh,0bh',retired_body=None,ip=None,enter_extra=(),page_reason=0,literal_only=None,protected=False,delay_iterations=0):
    selectors=[0]*6
    frame=[0x500,8 if protected else 0,vm_flags,BASE[4],0,0,0,0,0]
    prep=['cli']+[f'mov dword [{0x4ff0+i*4}],{v}'for i,v in enumerate(frame)]
    prep+=['mov si,7d80h','mov di,500h','mov cx,payload_end-payload','rep movsb']
    initial={}if changes is None else dict(changes)
    # Initial data is explicit guest MOVs, not hidden Python RAM injection.
    prepared_es=0
    for at,value in list(initial.items()):
        # The setup itself is real mode. Use an ordinary ES override for
        # high physical fixture data, rather than requiring the unrelated
        # address32 immediate-store lane before reaching the VM oracle.
        segment=at>>4 if at>65535 else 0
        if segment!=prepared_es:
            prep += [f'mov ax,{segment}','mov es,ax'];prepared_es=segment
        address=f'es:{at&15}'if segment else str(at)
        if len(value)==4:prep += [f'mov dword [{address}],{int.from_bytes(value,"little")}']
        elif len(value)==2:prep += [f'mov word [{address}],{int.from_bytes(value,"little")}']
        else:prep += [f'mov byte [{"es:"+str((at&15)+i)if segment else str(at+i)}],{v}'for i,v in enumerate(value)]
    if prepared_es:prep += ['mov ax,0','mov es,ax']
    entries={}
    if pg:
        entries={0x9000:0xa007,0xa000:7,0xa004:0x31007,0xa008:0x32007,0xa00c:0x33007,0xa010:0x4003,0xa014:0x5003,0xa018:0x30007,0xa01c:0x7007}
        if tss:entries[0xa040]=0x10003
        if deny:
            at,value=deny;entries[at]=value
        prep += [f'mov dword [{at}],{v}'for at,v in entries.items()]
    if tss:
        prep += ['mov ax,1000h','mov es,ax','mov word [es:66h],80h',f'mov word [es:{0x80+(port>>3)}],{bitmap}','mov ax,0','mov es,ax']
        initial[0x10066]=struct.pack('<H',0x80);initial[0x10080+(port>>3)]=struct.pack('<H',bitmap)
    if delay_iterations:
        assert 1<=delay_iterations<=65535
        prep += [f'mov cx,{delay_iterations}','fixture_delay: loop fixture_delay']
    if pg:prep += ['mov eax,9000h','mov cr3,eax']
    prep += ['lgdt [7db8h]','mov eax,'+('80000011h'if pg else'11h'),'mov cr0,eax','jmp 8:entry']
    enter=['mov ax,10h','mov ss,ax']+(['mov ds,ax','mov es,ax']if protected else[])+(['mov ax,18h','ltr ax']if tss else[])+list(enter_extra)+[f'mov {r},{v}'for r,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),BASE[:4]+[0x4ff0]+BASE[5:])]+['iretd']
    if protected:enter[-1]='jmp word 500h' # same-CPL IRETD is a separate closed domain
    text='bits 16\norg 7c00h\n'+'\n'.join(prep)+'\ntimes 140h-($-$$) db 0\nentry:\n'+'\n'.join(enter)+'\ntimes 180h-($-$$) db 0\npayload:\n'+'\n'.join(body+[terminal])+"""
payload_end:
times 1b8h-($-$$) db 0
dw """+('1fh'if tss else'17h')+"""
dd 7dc0h
times 1c0h-($-$$) db 0
dq 0
db 0ffh,0ffh,0,0,0,09ah,0,0
db 0ffh,0ffh,0,0,0,092h,0,0
"""+('db 0ffh,1,0,0,1,089h,0,0\n'if tss else'')+'times 510-($-$$) db 0\ndw 0aa55h\n'
    asm=out/('VM-run-'+name+'.asm');binary=out/('VM-run-'+name+'.sector');asm.write_text(text);build(asm,binary);raw=binary.read_bytes()
    # Strip only the known right padding after the public payload, not guest
    # instructions or complete source context. Explicit terminal is nonzero.
    payload=raw[0x180:0x1b8].rstrip(b'\0');assert len(payload)<=56
    e=literal(regs,flags=flags,ip=0x500+len(payload)-2 if ip is None else ip,retired=len(prep)+len(enter)+(len(body)if retired_body is None else retired_body)+(delay_iterations-1 if delay_iterations else 0))
    e.update(CPL=3,segments=selectors,bases=[0]*6,tables=[[0x1f if tss else 0x17,0x7dc0],[0x3ff,0]],cr0=0x80000011 if pg else 0x11,cr3=0x9000 if pg else 0)
    if protected:e.update(CPL=0,segments=[0x10,8,0x10,0x10,0,0])
    ram={0x4ff0:struct.pack('<9I',*frame),0x500:payload,0x7dcd:b'\x9b',0x7dd5:b'\x93'}|initial
    if tss:ram[0x7ddd]=b'\x8b'
    used={0,7}if protected else{0,7,4,5}
    for page,write in touches:
        used.add(page)
    for at,v in entries.items():
        page=(at-0xa000)//4 if at!=0x9000 else None
        value=v
        if at==0x9000:value|=0x20
        elif page in used:value|=0x20
        if page==7 or any(page==p and w for p,w in touches):value|=0x40
        ram[at]=struct.pack('<I',value)
    return ('VM-run-'+name,raw[:510].hex(),e,ram,{},dict(stop=stop,diagnostic=diag,TR=[0x18,0x10000,0x1ff,0x8b,0,1]if tss else[0]*6,payload=payload.hex(),body_count=len(body),entry_retired=len(prep)+len(enter),page_reason=page_reason,literal_only=literal_only))


def resident_cases(literal,build,out):
    rows=[]
    # Different segment banks, same linear page. The first ordinary ES
    # access supplies translation; the DS access must retain the same checks.
    r=BASE.copy();r[0]=0xaabb1357;r[3]=0x99aa1357
    rows.append(make('resident-read',['mov ax,[es:1000h]','mov bx,[1000h]'],r,0x23002,literal,build,out,
                     pg=True,changes={0x31000:b'\x57\x13'},touches=((1,False),)))
    for name,seed in (('resident-write',{0x31000:b'\0\0'}),('resident-frame-change',{})):
        rows.append(make(name,['mov [es:1000h],ax','mov [1002h],ax'],BASE.copy(),0x23002,literal,build,out,
                         pg=True,changes=seed,touches=((1,True),)))
        rows[-1][3][0x31000]=bytes.fromhex('ddccddcc')
    r=BASE.copy();r[0]=0xaabb1357
    rows.append(make('resident-first-dirty',['mov ax,[es:1000h]','mov [1002h],ax'],r,0x23002,literal,build,out,
                     pg=True,changes={0x31000:b'\x57\x13'},touches=((1,True),)))
    rows[-1][3][0x31002]=bytes.fromhex('5713')
    r[3]=0x99aa7856
    rows.append(make('resident-crossing',['mov ax,[es:1000h]','mov bx,[1fffh]'],r,0x23002,literal,build,out,
                     pg=True,changes={0x31000:b'\x57\x13',0x31ffe:b'\x34\x56',0x32000:b'\x78\x12'},
                     touches=((1,False),(2,False))))
    r=BASE.copy();r[0]=0xaabbcc02
    rows.append(make('resident-code-alias',['mov byte [es:1600h],0a5h','mov byte [150ch],2','mov al,1'],r,0x23002,
                     literal,build,out,pg=True,deny=(0xa004,7),touches=((1,True),)))
    rows[-1][3][0x600]=b'\xa5';rows[-1][3][0x50c]=b'\x02'
    return rows


def cases(literal,build,out):
    rows=[]
    for pg in (False,True):
        r=BASE.copy();r[0]=0x11223344;r[3]=0x11223345
        rows.append(make('scalar-'+str(pg),['mov eax,11223344h','mov [1000h],eax','add dword [1000h],1','mov ebx,[1000h]'],r,0x23002,literal,build,out,pg=pg,touches=((1,True),)))
        rows[-1][3][0x31000 if pg else 0x1000]=bytes.fromhex('45332211')
        r=BASE.copy();r[0]=0x87654321;r[3]=0x99aa1234;r[4]=BASE[4]
        rows.append(make('stack-'+str(pg),['push dword 87654321h','pop eax','push word 1234h','pop bx'],r,0x23002,literal,build,out,pg=pg,touches=((6,True),)))
        rows[-1][3][0x30ffc if pg else 0x6ffc]=bytes.fromhex('21433412') # later word overwrites high slot bytes
    r=BASE.copy()
    rows.append(make('IOPL3-word-flags',['pushf','popf'],r,0x23002,literal,build,out,touches=((6,True),)))
    rows[-1][3][0x6ffe]=b'\x02\x30'
    # Literal instruction-specific privilege oracles, written before the VM
    # prefetch frontier is removed. Faulting instructions retire zero.
    for label,op in [('CLI','cli'),('STI','sti'),('PUSHF','pushf'),('POPF','popf'),('IRET','iret'),('INT','int 21h')]:
        rows.append(make('IOPL0-'+label,[],BASE.copy(),0x20002,literal,build,out,vm_flags=0x20002,terminal=op,retired_body=0,ip=0x500,stop=5,diag=(13,0,0)))
    for label,op,vector in [('HLT','hlt',13),('MOV-CR','mov eax,cr0',13),('CLTS','clts',13),('LMSW','lmsw ax',13),('LGDT','lgdt [1000h]',13),('LIDT','lidt [1000h]',13),('SLDT','sldt ax',6),('STR','str ax',6),('LLDT','lldt ax',6),('LTR','ltr ax',6)]:
        rows.append(make(label,[],BASE.copy(),0x23002,literal,build,out,terminal=op,retired_body=0,ip=0x500,stop=5,diag=(vector,0,0)))
    for label,op,vm in [('INT3','int3',0x20002),('INT-IOPL3','int 21h',0x23002),('INTO-taken','into',0x23802)]:
        rows.append(make(label,[],BASE.copy(),vm,literal,build,out,vm_flags=vm,terminal=op,retired_body=0,ip=0x500,stop=4))
    rows.append(make('INTO-not-taken',['into'],BASE.copy(),0x20002,literal,build,out,vm_flags=0x20002))
    rows.append(make('POPF-preserves-IOPL',['push word 0','popf'],BASE.copy(),0x23002,literal,build,out))
    rows[-1][3][0x6ffe]=b'\0\0'
    rows.append(make('IRET-word',['pushf','push cs','push word 506h','iret'],BASE.copy(),0x23002,literal,build,out))
    rows[-1][3][0x6ffa]=bytes.fromhex('060500000230')
    for label,op in [('PUSHFD','pushfd'),('POPFD','popfd'),('IRETD','iretd')]:
        rows.append(make(label+'-closed',[],BASE.copy(),0x23002,literal,build,out,terminal=op,retired_body=0,ip=0x500))
    r=BASE.copy();r[0]=0xaabb2000
    rows.append(make('segment-reloads',['mov ax,1234h','mov ds,ax','mov fs,ax','mov ss,ax','mov ax,2000h','mov ss,ax','nop'],r,0x23002,literal,build,out))
    rows[-1][2]['segments']=[0,0,0x2000,0x1234,0x1234,0];rows[-1][2]['bases']=[0,0,0x20000,0x12340,0x12340,0]
    r=BASE.copy();r[6]=0xfffe
    rows.append(make('EA32-limit-first',['mov esi,0fffeh'],r,0x23002,literal,build,out,pg=True,terminal='a32 mov eax,[esi]',retired_body=1,ip=0x506,stop=5,diag=(13,0,0)))
    r=BASE.copy();r[4]=0x1234fffe
    rows.append(make('SS-limit-first',['mov esp,1234fffeh'],r,0x23002,literal,build,out,pg=True,terminal='pop eax',retired_body=1,ip=0x506,stop=5,diag=(12,0,0)))
    r=BASE.copy();r[0]=0xaabbcc02
    rows.append(make('code-SMC',['mov byte [506h],2','mov al,1'],r,0x23002,literal,build,out,pg=True,touches=((0,True),)))
    rows[-1][3][0x506]=b'\x02'
    for label,entry,op,warm in [('supervisor-miss',0x31003,'mov ax,[1000h]',False),('readonly-write',0x31005,'mov [1000h],ax',False),('supervisor-hit',0x31003,'mov ax,[1000h]',True),('readonly-hit',0x31005,'mov [1000h],ax',True)]:
        rows.append(make(label,[],BASE.copy(),0x23002,literal,build,out,pg=True,deny=(0xa004,entry),enter_extra=['mov ax,[1000h]']if warm else[],touches=((1,False),)if warm else(),terminal=op,retired_body=0,ip=0x500,page_reason=6,literal_only='Detected user-page protection; failed-walk side effects/full PF delivery intentionally outside current source profile, not a v1 delivered-fault comparison.'))
    for pg in (False,True):
        for vm in (0x20002,0x23002):
            r=BASE.copy();r[0]=0xaabbcc00
            rows.append(make(f'bitmap-permit-{pg}-{vm:x}',['in al,20h'],r,vm,literal,build,out,pg=pg,vm_flags=vm,tss=True,touches=((16,False),)if pg else()))
            rows.append(make(f'bitmap-deny-{pg}-{vm:x}',[],BASE.copy(),vm,literal,build,out,pg=pg,vm_flags=vm,tss=True,bitmap=1,touches=((16,False),)if pg else(),terminal='out 20h,al',retired_body=0,ip=0x500,stop=5,diag=(13,0,0)))
    for pg in(False,True):
        # Raw VM far CALL to the RETF immediately after an otherwise skipped
        # stop, then RETF to the original stop: literal two-word frame.
        rows.append(make(f'far-call-{pg}',['call 0:507h'],BASE.copy(),0x23002,literal,build,out,pg=pg,touches=((6,True),),terminal='db 0fh,0bh,0cbh',retired_body=2,ip=0x505))
        rows[-1][3][0x30ffc if pg else 0x6ffc]=bytes.fromhex('05050000')
    r=BASE.copy();r[0]=0x11223344;r[3]=0x11223344
    rows.append(make('cross-data',['mov eax,11223344h','mov [1ffeh],eax','mov ebx,[1ffeh]'],r,0x23002,literal,build,out,pg=True,touches=((1,True),(2,True))))
    rows[-1][3][0x31ffe]=bytes.fromhex('4433');rows[-1][3][0x32000]=bytes.fromhex('2211')
    r=BASE.copy();r[0]=0x11223344;r[4]=0x12347002
    rows.append(make('cross-stack',['mov esp,12347002h','push dword 11223344h','pop eax'],r,0x23002,literal,build,out,pg=True,touches=((6,True),(7,True))))
    rows[-1][3][0x30ffe]=bytes.fromhex('4433');rows[-1][3][0x7000]=bytes.fromhex('2211')
    r=BASE.copy();r[0]=0xaabbf000
    rows.append(make('readonly-ROM',['mov ax,0f000h','mov ds,ax','mov byte [0f000h],55h'],r,0x23002,literal,build,out))
    rows[-1][2]['segments'][3]=0xf000;rows[-1][2]['bases'][3]=0xf0000
    rows.append(make('CLI-STI-shadow',['cli','sti','nop','cli'],BASE.copy(),0x23002,literal,build,out))
    rows.append(make('prefix-GP',[],BASE.copy(),0x23002,literal,build,out,terminal='db 66h,67h,0f4h',ip=0x500,stop=5,diag=(13,0,0)))
    rows.append(make('no-TSS-IOboundary',[],BASE.copy(),0x23002,literal,build,out,terminal='in al,20h',ip=0x500))
    r=BASE.copy();r[0]=0xaabb1000
    rows.append(make('system-TLB-user-denied',['in al,20h','mov ax,1000h','mov ds,ax'],r,0x23002,literal,build,out,pg=True,tss=True,touches=((16,False),),terminal='mov bl,[66h]',retired_body=3,ip=0x507,page_reason=6,literal_only='Implicit supervisor TSS fill must not grant later V86 user access; PF delivery remains outside this profile.'))
    rows[-1][2]['segments'][3]=0x1000;rows[-1][2]['bases'][3]=0x10000
    rows.append(make('directory-user-denied',[],BASE.copy(),0x23002,literal,build,out,pg=True,deny=(0x9000,0xa003),terminal='nop',retired_body=0,ip=0x500,page_reason=6,literal_only='Combined PDE U/S denies initial VM fetch; no fabricated PF delivery.'))
    rows[-1][3][0xa000]=struct.pack('<I',7)
    r=BASE.copy();r[0]=0xaabbcc02
    rows.append(make('physical-code-alias',['mov byte [1506h],2','mov al,1'],r,0x23002,literal,build,out,pg=True,deny=(0xa004,7),touches=((1,True),)))
    rows[-1][3][0x506]=b'\x02'
    for vm in(0x21002,0x22002):
        rows.append(make(f'IOPL{(vm>>12)&3}-CLI',[],BASE.copy(),vm,literal,build,out,vm_flags=vm,terminal='cli',retired_body=0,ip=0x500,stop=5,diag=(13,0,0)))
    r=BASE.copy()
    rows.append(make('SGDT',['sgdt [1000h]'],r,0x23002,literal,build,out,pg=True,touches=((1,True),)))
    rows[-1][3][0x31000]=bytes.fromhex('1700c07d0000')
    rows.append(make('SMSW',['smsw ax'],[0xaabb0011]+BASE[1:],0x23002,literal,build,out))
    for label,sp,op in [('wrapped-call',0x12340002,'call 0:507h'),('wrapped-retf',0x1234fffe,'retf')]:
        r=BASE.copy();r[4]=sp
        rows.append(make(label,[f'mov esp,{sp}'],r,0x23002,literal,build,out,terminal=op,retired_body=1,ip=0x506,literal_only='Wrapped compound VM frame remains an explicit pre-effect monitor frontier, not a claimed architectural wrapped CALL/RETF or delivered SS fault.'))
    rows.append(make('POPF-NT-data',['push word 4000h','popf'],BASE.copy(),0x27002,literal,build,out))
    rows[-1][3][0x6ffe]=bytes.fromhex('0040')
    return rows


def boundaries(literal,build,out):
    rows=[]
    # Native IRQ queue is separately labeled bookkeeping, not an external
    # physical8259 witness. IF0 keeps pending through actual VM instructions.
    for name,ops,vm,stop,ip,ret in [('pending-CLI',['cli'],0x23002,2,None,None),('pending-GP',[],0x20002,5,0x500,0),('pending-IRQ-entry',[],0x23202,4,0x500,0),('SS-shadow-GP',['mov ax,0','mov ss,ax'],0x20002,5,0x505,2)]:
        r=BASE.copy()
        if name=='SS-shadow-GP':r[0]=0xaabb0000
        item=make(name,ops,r,vm,literal,build,out,vm_flags=vm,terminal='cli'if stop==5 else'db 0fh,0bh',retired_body=ret,ip=ip,stop=stop,diag=(13,0,0)if stop==5 else(65535,0,0))
        rows.append((item,dict(pending_at=(item[5]['entry_retired'],)),None))
    # A complete first data page is already committed; a late native provider
    # read has only a ten-byte partial fill and publishes no EAX/IP/IRQ state.
    r=BASE.copy()
    for kind in('error','short'):
        item=make('provider-'+kind,['mov byte [1000h],0a5h','mov byte [2000h],05ah'],r,0x23002,literal,build,out,terminal='mov eax,[1000h]',ip=0x50a,retired_body=2)
        item[3][0x1000]=b'\xa5';item[3][0x2000]=b'\x5a'
        rows.append((item,dict(pending_at=(1,),operand_fault=(0x3f,0x1000,0x50a,kind)),kind))
        item=make('bitmap-provider-'+kind,[],BASE.copy(),0x23002,literal,build,out,tss=True,terminal='in al,20h',ip=0x500,retired_body=0)
        rows.append((item,dict(pending_at=(1,),operand_fault=(0x3f,0x10000,0x500,kind)),kind))
    r=BASE.copy();r[0]=0xaabbcc20
    item=make('ISR-bitmap-deny',['mov al,20h'],r,0x23002,literal,build,out,tss=True,bitmap=1,terminal='out 20h,al',ip=0x502,retired_body=1,stop=5,diag=(13,0,0))
    rows.append((item,dict(event_at=(item[5]['entry_retired'],(1,1,0))),None))
    return rows
