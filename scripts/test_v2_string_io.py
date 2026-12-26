"""Independent cold INS/OUTS literals for real/protected/V86,not device emulation."""
import time
START=time.monotonic()
import argparse,json,struct,subprocess,hashlib,gzip
from pathlib import Path
from common import ROOT
from test_v2_core import expect_real_fault,literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def make(c,build,out):
    bits=c['bits'];pm=c['pm'];width=c['width'];output=c['output'];count=c.get('count',2);rep=c.get('repeat',True);df=c.get('df',False)
    port=0x3d0 if width>1 else 0x21;index=c.get('index',0x2004 if df else 0x2000);addr32=c.get('address32',bits==32)
    op=('outs'if output else'ins')+{1:'b',2:'w',4:'d'}[width]
    prefix=('a32 'if addr32 and bits==16 else'a16 'if not addr32 and bits==32 else'')
    if width!=1:prefix+=('o32 'if width==4 and bits==16 else'o16 'if width==2 and bits==32 else'')
    if c.get('override'):prefix='fs '+prefix
    body=[prefix+('rep 'if rep else'')+op]
    prep=['cli']
    if pm:prep+=['lgdt [gdt_ptr]','mov eax,11h','mov cr0,eax',f'jmp dword 8:entry']
    entry=(['mov ax,10h','mov ss,ax','mov ds,ax','mov es,ax']if pm else[])
    entry+=['mov dword [2000h],11223344h','mov dword [2004h],55667788h','mov al,0a5h','out 21h,al']
    if c.get('override'):entry+=['mov ax,1000h','mov fs,ax','mov dword [fs:2000h],0a1b2c3d4h','mov dword [fs:2004h],0e5f60718h']
    regs=[0xaabbccdd,count,port,0x99aabbcc,0x17000 if pm else 0x7c00,0x12345678,index,index]
    entry +=[f'mov {r},{v}'for r,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]+(['std']if df else['cld'])+['stc']
    if c.get('partial_limit'):entry+=['mov ax,18h','mov es,ax','mov eax,0aabbccddh']
    text='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(prep)+f'\nbits {bits}\nentry:\n'+'\n'.join(entry)+'\ntested:\n'+'\n'.join(body)+'\nhlt\nend:\n'
    if pm:text+='align 8\ngdt:dq 0\ndb 0ffh,0ffh,0,0,0,09ah,'+('0cfh'if bits==32 else'0')+',0\ndb 0ffh,0ffh,0,0,0,092h,0cfh,0\n'+('db 0,20h,0,0,0,092h,0,0\n'if c.get('partial_limit')else'')+f'gdt_ptr:dw {31 if c.get("partial_limit")else 23}\ndd gdt\n'
    text+='db "IOSTRING"\ndw tested,end'+(',gdt'if pm else'')+'\ntimes 510-($-$$)db 0\ndw 0aa55h\n'
    name=f'{"PM"if pm else"real"}{bits}-{op}-'+('REP'if rep else'single')+f'-DF{int(df)}-A{32 if addr32 else 16}-n{count}-at{index:X}'
    name+=('-FS'if c.get('override')else'')+('-fault'if c.get('fault')else'')+('-partial'if c.get('partial_limit')else'')
    if c.get('provider'):name+='-provider'
    asm=out/(name+'.asm');binary=out/(name+'.sector');asm.write_text(text);build(asm,binary);raw=binary.read_bytes();at,end=struct.unpack_from('<HH',raw,raw.index(b'IOSTRING')+8)
    n=0 if c.get('fault')or c.get('provider')else 1 if c.get('partial_limit')else count if rep else 1
    delta=n*width*(-1 if df else 1);selected=6 if output else 7;regs[selected]=((index+delta)&0xffffffff)if addr32 else(index&0xffff0000)|((index+delta)&65535)
    if rep:regs[1]=count-n
    want=literal(regs,flags=0x403 if df else 3,ip=at if c.get('fault')or c.get('partial_limit')or c.get('provider')else end,retired=len(prep)+len(entry)+(0 if c.get('fault')or c.get('partial_limit')or c.get('provider')else 2))
    changes={0x2000+i:bytes([v])for i,v in enumerate(bytes.fromhex('4433221188776655'))};bus=[]
    if pm:
        gdt=struct.unpack_from('<H',raw,raw.index(b'IOSTRING')+12)[0];changes[gdt+13]=b'\x9b';changes[gdt+21]=b'\x93'
        want.update(cr0=0x11,segments=[16,8,16,16,0,0],limits=[0xffffffff,0xffffffff if bits==32 else 65535,0xffffffff,0xffffffff,65535,65535],attributes=[0xc1,0xc1 if bits==32 else 1,0xc1,0xc1,1,1],tables=[[23,gdt],[1023,0]])
        if c.get('partial_limit'):want['segments'][0]=24;want['limits'][0]=0x2000;want['attributes'][0]=1;want['tables'][0][0]=31;changes[gdt+29]=b'\x93'
    source=bytes.fromhex('4433221188776655')
    if c.get('override'):
        want['segments'][4]=0x1000;want['bases'][4]=0x10000;source=bytes.fromhex('d4c3b2a11807f6e5')if output else source
        changes.update({0x12000+i:bytes([v])for i,v in enumerate(bytes.fromhex('d4c3b2a11807f6e5'))})
    for k in range(n):
        dest=(index+k*width*(-1 if df else 1))&((1<<(32 if addr32 else 16))-1)
        for j in range(width):
            value=(source[dest-0x2000+j]if output else 0xa5)if width==1 else(source[dest-0x2000+j]if output else 0x11+j)
            if width>1:bus.append(('out'if output else'in',port+j,value))
            if not output:changes[dest+j]=bytes([value])
    mask=(source[(index+(n-1)*width*(-1 if df else 1))-0x2000]if output and n and width==1 else 0xa5)
    return name,raw,want,changes,bus,mask


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--first-only',action='store_true');p.add_argument('--provider-only',action='store_true');a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    rows=[];d=dict(complete=False,cases=rows,EXE=hashlib.sha256(a.exe.read_bytes()).hexdigest())
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    def build(src,dst):subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    configs=[dict(bits=b,pm=pm,width=w,output=o,df=df)for b,pm in((16,False),(16,True),(32,True))for w in(1,2,4)for o in(False,True)for df in(False,True)]
    configs +=[dict(bits=16,pm=False,width=1,output=False,count=0,index=0xffffffff),dict(bits=32,pm=True,width=4,output=False,repeat=False)]
    configs +=[dict(bits=16,pm=False,width=1,output=False,index=0xffff),dict(bits=16,pm=False,width=2,output=False,index=0xffff,fault=True),dict(bits=16,pm=False,width=2,output=True,index=0xffff,fault=True),dict(bits=32,pm=True,width=4,output=False,index=0xffffffff,fault=True),dict(bits=32,pm=True,width=1,output=False,partial_limit=True)]
    configs +=[dict(bits=16,pm=False,width=1,output=o,override=True)for o in(False,True)]
    configs +=[dict(bits=32,pm=True,width=4,output=False,index=0x3ffe,provider=True)]
    if a.provider_only:configs=[c for c in configs if c.get('provider')]
    try:
        for c in(configs[:1]if a.first_only else configs):
            assert time.monotonic()-START<180
            name,raw,want,changes,want_bus,mask=make(c,build,a.out);cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18));ram=bytearray(cold)
            for at,v in changes.items():ram[at:at+len(v)]=v
            if not c['pm'] and (c.get('fault') or c.get('partial_limit')):expect_real_fault(want,ram)
            bus=[]
            def read(port,size):assert size==1;v=0x11+port-0x3d0;bus.append(('in',port,v));return v
            def write(port,size,value):assert size==1;bus.append(('out',port,value))
            opts=dict(outer_frame_paragraphs=0x400,fail=dict(operation='write',position=0x7000,partial=10,error=5))if c.get('provider')else{}
            g=run(a.exe.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=10000000,host_video_input=read,host_video_output=write,**opts)
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,bus=bus,expected_bus=want_bus,provider_failures=g['provider_failures'],report=g['report']);rows.append(row);save()
            (a.out/(name+'-RAM.gz')).write_bytes(gzip.compress(g['effective_RAM'],mtime=0))
            assert g['state']==want,(name,want,g['state'])
            assert row['RAM_equal']and bus==want_bus and g['PIC']['mask']==mask,(name,'RAM/bus/PIC')
            stop=3 if c.get('provider')else(5 if c['pm']else 2)if c.get('fault')or c.get('partial_limit')else 1
            if c.get('provider'):assert g['native_error']==5 and g['provider_failures']==[dict(operation='write',position=0x7000,requested=4096,actual_partial_bytes=10,error=5,partial_hex='00'*10)]and g['scratch']==bytes(8388608)
            assert g['native_completed']and g['stop']==stop and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
        if not a.first_only and not a.provider_only:
            from v2_v86_execution_cases import make as vm_make,BASE
            for pg in(False,True):
                for vm in(0x20002,0x23002):
                    body=['mov dx,21h','mov ecx,2','mov edi,1000h','rep insb'];regs=BASE.copy();regs[1]=0;regs[2]=(regs[2]&0xffff0000)|0x21;regs[7]=0x1002
                    item=vm_make(f'string-INS-{pg}-{vm:X}',body,regs,vm,literal,build,a.out,pg=pg,vm_flags=vm,tss=True,port=0x21,touches=(((1,True),(16,False))if pg else()),terminal='db 0fh,0bh')
                    name,code,want,changes,extra,meta=item;raw=bytes.fromhex(code);sector=raw+bytes(510-len(raw))+b'\x55\xaa';want['EIP']=0x500+len(bytes.fromhex(meta['payload']))-2
                    changes[0x31000 if pg else 0x1000]=bytes(2)
                    cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),18));ram=bytearray(cold)
                    for at,value in changes.items():ram[at:at+len(value)]=value
                    g=run(a.exe.read_bytes(),sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=10000000)
                    row=dict(name=name,PASS=False,actual=g['state'],expected=want,RAM_equal=g['effective_RAM']==ram,report=g['report']);rows.append(row);save()
                    assert g['state']==want and row['RAM_equal'],(name,'CPU/RAM',want,g['state'])
                    assert g['native_completed']and g['stop']==5 and g['protected_diagnostic']['vector']==6 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['input_unchanged']
                    row['PASS']=True;save()
                # Deny the LAST byte of a dword VGA transfer before any input.
                body=['mov dx,3d0h','mov ecx,2','mov edi,1000h'];regs=BASE.copy();regs[1]=2;regs[2]=(regs[2]&0xffff0000)|0x3d0;regs[7]=0x1000
                item=vm_make(f'string-last-byte-denied-{pg}',body,regs,0x23002,literal,build,a.out,pg=pg,tss=True,port=0x3d0,bitmap=8,touches=((16,False),)if pg else(),terminal='rep insd',retired_body=3,stop=5,diag=(13,0,0))
                name,code,want,changes,extra,meta=item;raw=bytes.fromhex(code);sector=raw+bytes(510-len(raw))+b'\x55\xaa';want['EIP']=0x500+len(bytes.fromhex(meta['payload']))-3
                cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),18));ram=bytearray(cold)
                for at,value in changes.items():ram[at:at+len(value)]=value
                bus=[]
                def denied_read(port,size):bus.append(port);return 0x55
                g=run(a.exe.read_bytes(),sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=10000000,host_video_input=denied_read)
                row=dict(name=name,PASS=False,actual=g['state'],expected=want,RAM_equal=g['effective_RAM']==ram,bus=bus,report=g['report']);rows.append(row);save()
                assert g['state']==want and row['RAM_equal']and not bus,(name,'denial before device/RAM effects',want,g['state'])
                assert g['protected_diagnostic']['vector']==13 and g['protected_diagnostic']['error']==0 and g['native_completed']and g['stop']==5
                assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['input_unchanged']
                row['PASS']=True;save()
        d['complete']=True;print('PASS',len(rows),'literal string I/O controls',flush=True)
    except BaseException as e:d['error']=repr(e);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
