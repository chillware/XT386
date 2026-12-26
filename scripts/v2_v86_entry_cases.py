"""Cold literal protected IRETD->VM frames. No hidden-cache injection.
Frame/pop authority: retained PRM15.3/Fig15-3 and Intel guide9.3.4.1/Fig9-4;
contradictory PRM opcode block explicitly adjudicated in source contract.
"""
import struct,json


def cases(build,out,literal):
    rows=[]
    configs=[('CS16',{}),('CS32',dict(cs32=True)),('SS32',dict(ss32=True)),
      ('SS32-high-ESP',dict(ss32=True,linear=0x12ff6)),
      ('paged-stale-frame',dict(paging=True,stale=True)),('paged-cross',dict(paging=True)),('paged-high-SS32',dict(paging=True,ss32=True,linear=0x80002ff6)),
      ('frame-code-alias',dict(physical=0x7ef6,linear=0x7ef6)),
      ('raw-null-selectors',dict(selectors=[0,0,0,0,0,0],ip=0x7cf0)),
      ('raw-odd-selectors',dict(selectors=[0xffff,0x7c1,0x2493,0xfffb,0x1235,0xbeef],ip=0xe0)),
      ('high-selector-padding',dict(padding=0xa5a50000)),
      ('full-new-ESP',dict(esp=0xdeadbeef)),
      ('NT-loaded-as-data',dict(flags=0x270d7)),
      ('IOPL0',dict(flags=0x200d7)),('IOPL1',dict(flags=0x210d7)),('IOPL2',dict(flags=0x220d7)),
      ('IF1',dict(flags=0x232d7)),('shadow',dict(shadow=True))]
    for name,cfg in configs:
        rows.append(make(name,cfg,build,out,literal))
    return rows


def make(name,cfg,build,out,literal):
    wide=cfg.get('cs32',False);big=cfg.get('ss32',False);pg=cfg.get('paging',False)
    linear=cfg.get('linear',0x2ff6);physical=cfg.get('physical',(0x32000|(linear&4095)) if pg else linear)
    selectors=cfg.get('selectors',[0x1111,0x7c0,0x2492,0x3333,0x4444,0x5555]) # ES CS SS DS FS GS
    flags=cfg.get('flags',0x23000);esp=cfg.get('esp',0x123407cc);ip=cfg.get('ip',0xf0)
    padding=cfg.get('padding',0)
    frame=[ip,padding|selectors[1],flags,esp,padding|selectors[2],padding|selectors[0],padding|selectors[3],padding|selectors[4],padding|selectors[5]]
    # The initial public test emits the frame through ordinary guest stores.
    # A crossed PG frame uses noncontiguous physical pages32/34.
    stores={physical+i*4:struct.pack('<I',v)for i,v in enumerate(frame)}
    if pg:
        flat=b''.join(struct.pack('<I',v)for v in frame);stores={}
        for i,v in enumerate(flat):
            at=physical+i;at=0x34000+(at-0x33000)if at>=0x33000 else at
            stores[at]=bytes([v])
    prep=['cli']
    # Raw physical initialization in real mode via ES:offset, no paging fixture.
    for at,value in stores.items():
        prep += [f'mov ax,{at>>4}', 'mov es,ax',f'mov '+('byte'if len(value)==1 else'dword')+f' [es:{at&15}],{int.from_bytes(value,"little")}']
    prep+=['mov ax,0','mov es,ax']
    if cfg.get('old_flags'):prep += [f'push word {cfg["old_flags"]}','popf']
    entries={}
    if pg:
        entries={0x9000:0xa007,0xa01c:0x7007}
        if linear>>22:entries.update({0x9800:0xb003,0xb008:0x32003,0xb00c:0x34003})
        else:entries.update({0xa008:0x32003,0xa00c:0 if cfg.get('absent_leaf')else 0x34003})
        if cfg.get('stale'):entries[0xa028]=0xa003
        prep += [f'mov dword [{at}],{v}'for at,v in entries.items()]+['mov eax,9000h','mov cr3,eax']
    prep += ['lgdt [7db8h]','mov eax,'+('80000011h'if pg else'11h'),'mov cr0,eax','jmp '+('dword 'if wide else'')+'8:entry']
    regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,linear,0x12345678,0xabcdef01,0x88776655]
    body=['mov ax,10h','mov ss,ax']+[f'mov {reg},{v}'for reg,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]
    if cfg.get('stale'):
        body += ['mov eax,[2ff6h]','mov dword [0a008h],35003h','mov eax,0aabbccddh']
    if cfg.get('shadow'):body+=['mov ax,10h','mov ss,ax'];regs[0]=0xaabb0010
    if cfg.get('provider'):
        body += ['mov word [4000h],1357h','mov word [5000h],2468h','mov word [6000h],369ch']
    body += [cfg.get('terminal','iretd')]
    # Each full frame is initialized by a bounded outer real segment reference;
    # paged byte stores would exceed a boot sector. Pack contiguous spans into
    # up-to4-byte literal stores without crossing the selected physical page.
    if pg:
        prep=['cli'];flat=b''.join(struct.pack('<I',v)for v in frame)
        first=4096-(physical&4095)
        for segment,begin,end,offset in ((0x3200,0,first,physical&4095),(0x3400,first,36,0)):
            prep += [f'mov ax,{segment}','mov es,ax'];i=begin
            while i<end:
                width=4 if end-i>=4 else 2
                prep += [f'mov '+('dword'if width==4 else'word')+f' [es:{offset+i-begin}],{int.from_bytes(flat[i:i+width],"little")}'];i+=width
        prep+=['mov ax,0','mov es,ax']+[f'mov dword [{at}],{v}'for at,v in entries.items()]+['mov eax,9000h','mov cr3,eax','lgdt [7db8h]','mov eax,80000011h','mov cr0,eax','jmp '+('dword 'if wide else'')+'8:entry']
    text='bits 16\norg 7c00h\n'+'\n'.join(prep)+'\ntimes 0f0h-($-$$) db 90h\ndb 0fh,0bh\ntimes 100h-($-$$) db 90h\nentry:\nbits '+('32'if wide else'16')+'\n'+'\n'.join(body)+"""
times 1b8h-($-$$) db 0
dw 17h
dd 7dc0h
times 1c0h-($-$$) db 0
dq 0
"""+f'db 0ffh,0ffh,0,0,0,09ah,{0x40 if wide else 0},0\n'+f'db {cfg.get("limit",65535)&255},{(cfg.get("limit",65535)>>8)&255},0,0,0,092h,{0xcf if big else 0},0\n'+'times 510-($-$$) db 0\ndw 0aa55h\n'
    asm=out/('VM-entry-'+name+'.asm');target=out/('VM-entry-'+name+'.sector');asm.write_text(text);build(asm,target);raw=target.read_bytes()
    e=literal(regs,flags=(flags&0x7fd5)|0x20002,ip=ip,retired=len(prep)+len(body))
    e.update(CPL=3,segments=selectors,bases=[v<<4 for v in selectors],tables=[[0x17,0x7dc0],[0x3ff,0]],cr0=0x80000011 if pg else 0x11,cr3=0x9000 if pg else 0)
    e['registers'][4]=esp
    changes=dict(stores)
    if cfg.get('old_flags'):changes[0x7bfe]=struct.pack('<H',cfg['old_flags'])
    changes[0x7dcd]=b'\x9b';changes[0x7dd5]=b'\x93'
    if cfg.get('provider'):
        changes.update({0x4000:bytes.fromhex('5713'),0x5000:bytes.fromhex('6824'),0x6000:bytes.fromhex('9c36')})
    for at,value in entries.items():changes[at]=struct.pack('<I',value|(0x60 if at==0xa01c else 0x20))
    if cfg.get('stale'):
        changes[0xa008]=struct.pack('<I',0x35003);changes[0xa028]=struct.pack('<I',0xa063)
    old=literal(regs,flags=cfg.get('old_flags',2),retired=len(prep)+len(body)-1)
    # Actual IRETD offset is a known terminal byte sequence in this owned source,
    # not an observer-derived architectural result.
    native_body=raw[0x100:0x1b8].rstrip(b'\0')
    if not cfg.get('terminal'):assert native_body[-1:]==b'\xcf'
    entry_end=0x100+len(native_body)
    old['EIP']=0x7c00+entry_end-(cfg.get('terminal_bytes',1 if wide else 2))
    old.update(cr0=e['cr0'],cr3=e['cr3'],tables=e['tables'])
    old['segments'][1]=8;old['segments'][2]=0x10;old['attributes'][1]=0x41 if wide else 1
    old['attributes'][2]=0xc1 if big else 1;old['limits'][2]=0xffffffff if big else cfg.get('limit',65535)
    return ('VM-entry-'+name,raw[:510].hex(),e,changes,{},dict(old=old,frame=frame,stack=linear,physical=physical,entry_IP=old['EIP'],paging=pg,stale=cfg.get('stale',False),expected_stop=2))


def boundaries(build,out,literal):
    rows=[]
    configs=[('oldNT-task-closed',dict(old_flags=0x4002),4,(65535,0,0)),
      ('operand16-closed',dict(terminal='iret',terminal_bytes=1),4,(65535,0,0)),
      ('initial12-SS',dict(limit=0x2ffd),5,(12,0,0)),
      ('full36-SS',dict(limit=0x3005),5,(12,0,0)),
      ('SS-fault-keeps-shadow',dict(limit=0x3005,shadow=True),5,(12,0,0)),
      ('SS-before-targetGP',dict(limit=0x3005,ip=0x10000),5,(12,0,0)),
      ('targetGP-before-tail',dict(ip=0x10000),5,(13,0,0)),
      ('TF-closed',dict(flags=0x23100),4,(65535,0,0)),
      ('RF-reserved-high-closed',dict(flags=0x73000),4,(65535,0,0)),
      ('reserved-high-closed',dict(flags=0x63000),4,(65535,0,0)),
      ('nonVM-return-closed',dict(flags=0x3000),4,(65535,0,0)),
      ('PG-SS12-before-absent',dict(paging=True,limit=0x2ffd,absent_leaf=True),5,(12,0,0)),
      ('PG-SS36-before-absent',dict(paging=True,linear=0x2ff0,limit=0x2fff,absent_leaf=True),5,(12,0,0)),
      ('PG-target-before-absent',dict(paging=True,linear=0x2ff0,ip=0x10000,absent_leaf=True),5,(13,0,0)),
      ('PG-tail-absent-frontier',dict(paging=True,linear=0x2ff0,absent_leaf=True),2,(65535,0,0))]
    for terminal in ('push eax','pop eax','ret','retf','pushad'):
        configs.append(('SS32-'+terminal.replace(' ','-')+'-closed',dict(ss32=True,terminal=terminal,terminal_bytes=1 if terminal in ('ret','retf')else 2),2,(65535,0,0)))
    for name,terminal,width in [('pop-memory','pop dword [4000h]',5),('near-call-memory','call word [4000h]',4),('far-call-memory','call dword far [4000h]',5),('push-memory','push word [4000h]',4)]:
        configs.append(('SS32-'+name+'-closed',dict(ss32=True,terminal=terminal,terminal_bytes=width),2,(65535,0,0)))
    for name,cfg,stop,diag in configs:
        item=make('boundary-'+name,cfg,build,out,literal)
        if cfg.get('paging'):
            item[3][0xa00c]=bytes(4)
            item[3][0xa008]=struct.pack('<I',0x32003 if 'SS12'in name else 0x32023)
        rows.append((item,stop,diag))
    return rows
