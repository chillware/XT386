"""Cold standalone integration of literal V86 scalar and string programs.

Reuses the original pre-fast-lane public frame/page equations. VM cases enter
through IRETD; optional CPL0 strings use a direct near jump after loading
checked segments. No register, RAM or TLB snapshot is restored.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re,struct,subprocess
from pathlib import Path
from common import ROOT
from build_v2 import layout
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_bios_post import initial
from test_v2_supervisor32 import arithmetic
from v2_v86_execution_cases import make,BASE
from v2_harness import run
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_DX,UC_X86_REG_DS,UC_X86_REG_SS,UC_X86_REG_EFLAGS
from v2_code_map import code_symbols,tight_bias_offset,tight_cursor_ip

H=lambda b:hashlib.sha256(b).hexdigest()


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--expect-fast',action=argparse.BooleanOptionalAction,default=True)
    p.add_argument('--branches',action='store_true',help='Only the independent word Jcc/JMP/LOOP VM programs,with and without paging')
    p.add_argument('--strings',action='store_true',help='Only literal VM REP string width/direction/paging equations')
    p.add_argument('--protected-strings',action='store_true',help='Use CPL0 CS16/SS16 instead of VM for the string equations')
    p.add_argument('--single-strings',action='store_true',help='Three ordinary single elements instead of one REP instruction')
    p.add_argument('--expect-single-fast',action='store_true',help='Require two warmed byte/word string fast hits per case')
    p.add_argument('--word-returns',action='store_true',help='Three literal IRET16 frames in VM, with paged/nonpaged SS and preserved IOPL/high ESP')
    p.add_argument('--expect-return-fast',action='store_true',help='Require all three already-warmed VM IRET frame hits')
    p.add_argument('--word-pointers',action='store_true',help='Literal old DS/BX pointer aliases for VM LES/LDS, paged and nonpaged')
    p.add_argument('--expect-pointer-fast',action='store_true',help='Require one validated VM pointer memo hit per case')
    p.add_argument('--word-far',action='store_true',help='Literal repeated VM far CALL/RETF word frames and cleanup, paged and nonpaged')
    p.add_argument('--word-far-jumps',action='store_true',help='Literal VM far jumps with nonzero raw CS base, paged and nonpaged')
    p.add_argument('--expect-far-fast',choices=('call','return','jump'),help='Require actual validated VM far call/return/jump hits')
    p.add_argument('--expect-bulk',action='store_true',help='Require an actual completed native chunk in every string case')
    a=p.parse_args();due=START+60
    assert not(a.branches and a.strings)and(not a.expect_bulk or a.strings)
    assert not a.protected_strings or(a.strings and not a.expect_fast)
    assert not(a.single_strings and a.expect_bulk)
    assert not a.single_strings or a.strings
    assert not a.expect_single_fast or a.single_strings
    assert not(a.word_returns and(a.branches or a.strings or a.expect_fast))
    assert not a.expect_return_fast or a.word_returns
    assert not(a.word_pointers and(a.branches or a.strings or a.word_returns or a.expect_fast))
    assert not a.expect_pointer_fast or a.word_pointers
    assert not(a.word_far and(a.branches or a.strings or a.word_returns or a.word_pointers or a.expect_fast))
    assert not(a.word_far_jumps and(a.branches or a.strings or a.word_returns or a.word_pointers or a.word_far or a.expect_fast))
    assert not a.expect_far_fast or a.word_far or a.word_far_jumps
    assert not a.word_far_jumps or a.expect_far_fast in(None,'jump')
    files=[a.exe,a.exe.with_name('native.map'),a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/v2_v86_execution_cases.py',ROOT/'scripts/test_v2_supervisor32.py',ROOT/'scripts/test_v2_floppy_media.py']
    files.append(ROOT/'scripts/v2_code_map.py')
    files += [ROOT/'scripts'/n for n in('test_v2_core.py','test_bios_post.py','build_v2.py','common.py')]
    files.append(ROOT/'tools/nasm-2.16.03/nasm.exe')
    pins={str(f):H(f.read_bytes())for f in files};exe=a.exe.read_bytes();rom=a.rom.read_bytes();m=layout(exe[32:])
    maps=a.exe.with_name('native.map').read_text()
    bulk_sites={0x10100+v['PC']for n,v in code_symbols(maps,m).items()
                if n in('v2_repeat_bulk.done','v2_checked_repeat_bulk.done','v2_complex_repeat_bulk.done')}
    single_sites={0x10100+v['PC']for n,v in code_symbols(maps,m).items()
                  if n in('v2_tight_string_finish','v2_tight_lods8_read','v2_tight_lods16_read')}
    return_sites={0x10100+v['PC']for n,v in code_symbols(maps,m).items()
                  if n=='v2_tight_iret_frame_ready'}
    assert not a.expect_return_fast or return_sites
    pointer_sites={0x10100+v['PC']for n,v in code_symbols(maps,m).items()
                  if n=='v2_tight_pointer_ready'}
    assert not a.expect_pointer_fast or pointer_sites
    far_symbol={'call':'v2_tight_far_call_frame_ready','return':'v2_tight_far_return16.valid','jump':'v2_tight_far_jump_ready'}.get(a.expect_far_fast)
    far_sites={0x10100+v['PC']for n,v in code_symbols(maps,m).items()if n==far_symbol}if a.expect_far_fast else set()
    assert not a.expect_far_fast or far_sites
    found=re.search(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+v2_tight_dword_finish\s*$',a.exe.with_name('native.map').read_text(),re.M)
    site=0x10100+int(found.group(1),16)if found else None
    assert not a.expect_fast or site is not None
    assert not a.out.exists();a.out.mkdir()
    report=dict(complete=False,EXE=H(exe),source_pins=pins,bound_seconds=60,cases=[],qualification=__doc__+' Selected MZ literals,not the full matrix or a native timing result.')
    def save():(a.out/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    save()
    def build(asm,binary):
        remaining=due-time.monotonic();assert remaining>0,'Original VM control preparation bound'
        r=subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(asm),'-o',str(binary)],capture_output=True,timeout=remaining)
        assert r.returncode==0,(r.returncode,r.stderr.decode())
    rows=[]
    if not(a.branches or a.strings or a.word_returns or a.word_pointers or a.word_far or a.word_far_jumps):
        for pg in (False,True):
            r=BASE.copy();r[0]=0x11223344;r[3]=0x11223345
            c=make('scalar-'+str(pg),['mov eax,11223344h','mov [1000h],eax','add dword [1000h],1','mov ebx,[1000h]'],r,0x23002,literal,build,a.out,pg=pg,touches=((1,True),))
            c[3][0x31000 if pg else 0x1000]=bytes.fromhex('45332211');rows.append((c,1))
            r=BASE.copy();r[0]=0x87654321;r[3]=0x99aa1234
            c=make('stack-'+str(pg),['push dword 87654321h','pop eax','push word 1234h','pop bx'],r,0x23002,literal,build,a.out,pg=pg,touches=((6,True),))
            c[3][0x30ffc if pg else 0x6ffc]=bytes.fromhex('21433412');rows.append((c,0))
        r=BASE.copy();r[0]=r[3]=0x11223344
        c=make('cross-data',['mov eax,11223344h','mov [1ffeh],eax','mov ebx,[1ffeh]'],r,0x23002,literal,build,a.out,pg=True,touches=((1,True),(2,True)))
        c[3][0x31ffe]=bytes.fromhex('4433');c[3][0x32000]=bytes.fromhex('2211');rows.append((c,1))
        r=BASE.copy();r[0]=0x11223344;r[4]=0x12347002
        c=make('cross-stack',['mov esp,12347002h','push dword 11223344h','pop eax'],r,0x23002,literal,build,a.out,pg=True,touches=((6,True),(7,True)))
        c[3][0x30ffe]=bytes.fromhex('4433');c[3][0x7000]=bytes.fromhex('2211');rows.append((c,1))
        r=BASE.copy();r[0]=0x11223344
        rows.append((make('IOPL0-register',['mov eax,11223344h'],r,0x20002,literal,build,a.out,vm_flags=0x20002),1))
        r=BASE.copy();r[0],flags=arithmetic('inc',0xffffffff,old=0x23002)
        rows.append((make('INC-flags',['mov eax,0ffffffffh','inc eax'],r,flags,literal,build,a.out),2))
    if a.branches:
        rows=[]
        for pg in (False,True):
            r=BASE.copy();r[0]=0xaabb1234;r[1]=0x11220000;r[3]=0x99aa5678
            body=['mov cx,3','again: nop','loop again','mov ax,1234h',
                  'cmp ax,1234h','jnz bad','jz good','bad: mov bx,0bad0h',
                  'good: jmp short finish','mov bx,0bad1h','finish: mov bx,5678h']
            # One MOV,three NOPs/LOOPs,then six successes. Neither poison
            # MOV executes. CMP sets ZF/PF;all branches preserve those flags.
            rows.append((make('word-branches-'+str(pg),body,r,0x23046,
                literal,build,a.out,pg=pg,retired_body=13),0))
    if a.word_far_jumps:
        for pg in(False,True):
            for flags in(0x23002,0x23cd7):
                body=['jmp 10h:400h+(there-payload)','mov ax,0bad0h',
                      'there: jmp 0:500h+(finish-payload)','finish:']
                rows.append((make(f'far-jumps-word-PG{int(pg)}-flags{flags:x}',
                    body,BASE.copy(),flags,literal,build,a.out,pg=pg,
                    vm_flags=flags,retired_body=2),0))
    if a.word_far:
        for pg in(False,True):
            for memory in(False,True):
                for cleanup in(0,4):
                    for flags in(0x23002,0x23cd7):
                        target=0x500+4+(12 if memory else 0)+3*(4 if memory else 5)+18*bool(cleanup)+2
                        body=['push eax','pop eax']
                        if memory:body += ['mov dword [1000h],500h+(handler-payload)','mov ax,[1000h]']
                        for unused in range(3):
                            if cleanup:body += ['push word 1111h','push word 2222h']
                            body += ['call far [1000h]'if memory else'call 0:500h+(handler-payload)']
                        body += ['jmp short finish','handler: mov ax,0beefh','retf 4'if cleanup else'retf','finish:']
                        r=BASE.copy();r[0]=0xaabbbeef
                        touches=((6,True),(1,True))if memory else((6,True),)
                        c=make(f'far-word-PG{int(pg)}-mem{int(memory)}-cleanup{cleanup}-flags{flags:x}',
                            body,r,flags,literal,build,a.out,pg=pg,vm_flags=flags,
                            touches=touches,retired_body=2+2*memory+3*(3 if cleanup else 1)+6+1)
                        payload=bytes.fromhex(c[5]['payload'])
                        assert payload[target-0x500:target-0x500+3]==bytes.fromhex('b8efbe'),'Independent fixed-width handler address'
                        return_ip=target-2 # final caller JMP skips the complete handler
                        frame=(return_ip,0,0x2222,0x1111)if cleanup else(return_ip,0)
                        c[3][(0x30ffc if pg else 0x6ffc)-cleanup]=struct.pack('<'+'H'*len(frame),*frame)
                        if memory:c[3][0x31000 if pg else 0x1000]=struct.pack('<2H',target,0)
                        rows.append((c,0))
    if a.word_pointers:
        for pg in(False,True):
            for mnemonic,segment in(('les',0),('lds',3)):
                r=BASE.copy();r[0]=0xaabb5678;r[3]=0x99aa5678
                c=make(f'{mnemonic}-word-warm-PG{int(pg)}',
                    ['mov bx,1000h','mov ax,[bx]',f'{mnemonic} bx,[bx]'],r,
                    0x23002,literal,build,a.out,pg=pg,touches=((1,False),),
                    changes={0x31000 if pg else 0x1000:bytes.fromhex('78563412')})
                c[2]['segments'][segment]=0x1234;c[2]['bases'][segment]=0x12340
                rows.append((c,0))
    if a.word_returns:
        for pg in(False,True):
            for image_flags in(2,0xcd7):
                body=['push eax','pop eax']
                for unused in range(3):
                    body += [f'push word {image_flags}','push cs','push word 500h+($-payload)+4','iret']
                flags=0x23000|((image_flags&0x7fd5)|2)
                c=make(f'IRET16-warm-PG{int(pg)}-flags{image_flags:x}',body,
                    BASE.copy(),flags,literal,build,a.out,pg=pg,touches=((6,True),))
                c[3][0x30ffa if pg else 0x6ffa]=struct.pack('<3H',c[2]['EIP'],0,image_flags)
                rows.append((c,0))
    if a.strings:
        for pg in (False,True):
            for family in ('movs','stos','lods','cmps','scas'):
                for width,suffix in ((1,'b'),(2,'w'),(4,'d')):
                    for reverse in (False,True):
                        source_used=family in('movs','lods','cmps')
                        destination_used=family!='lods'
                        left=[1,2,3]if family=='cmps'else[0x11223344,0x55667788,0x99aabbcc]
                        right=[1,9,3]if family=='cmps'else[9,2,8]if family=='scas'else[0x55]*3
                        mask=(1<<(8*width))-1
                        pack=lambda values:b''.join((x&mask).to_bytes(width,'little')for x in values)
                        src=pack(left);dst=pack(right);initial_data={}
                        source_physical=0x31000 if pg else 0x1000
                        destination_physical=0x32000 if pg else 0x2000
                        for used,at,data in((source_used,source_physical,src),(destination_used,destination_physical,dst)):
                            if used:
                                for offset in range(0,len(data),4):initial_data[at+offset]=data[offset:offset+4].ljust(4,b'\0')
                        si=0x1000+(2*width if reverse else 0)if source_used else 0xffff
                        di=0x2000+(2*width if reverse else 0)if destination_used else 0xffff
                        body=[f'mov si,{si}',f'mov di,{di}','mov cx,3']
                        if family=='scas':body+=['mov eax,2']
                        if reverse:body+=['std']
                        body += [family+suffix]*3 if a.single_strings else[('repne 'if family=='scas'else'repe 'if family=='cmps'else'rep ')+family+suffix]
                        completed=2 if family in('cmps','scas')and not a.single_strings else 3
                        r=BASE.copy();r[1]=(r[1]&0xffff0000)|(3-completed)
                        if a.single_strings:r[1]=(r[1]&0xffff0000)|3
                        if a.protected_strings:r[4]=0x4ff0
                        r[6]=(r[6]&0xffff0000)|((si+(-1 if reverse else 1)*completed*width)&65535)if source_used else(r[6]&0xffff0000)|si
                        r[7]=(r[7]&0xffff0000)|((di+(-1 if reverse else 1)*completed*width)&65535)if destination_used else(r[7]&0xffff0000)|di
                        if family=='lods':r[0]=(r[0]&(~mask&0xffffffff))|(left[0 if reverse else 2]&mask)
                        if family=='scas':r[0]=2
                        flags=0x23000|(0x400 if reverse else 0)|(0x97 if family=='cmps'else 0x46 if family=='scas'else 2)
                        if a.single_strings:flags=(flags&~0x8d5)|(0x46 if family=='cmps'else 0x97 if family=='scas'else 2)
                        if a.protected_strings:flags &= ~0x23000
                        touches=tuple((page,write)for page,used,write in((1,source_used,False),(2,destination_used,family in('movs','stos')))if used)
                        c=make(f'{family}{8*width}-DF{int(reverse)}-PG{int(pg)}',body,r,flags,
                            literal,build,a.out,pg=pg,changes=initial_data,touches=touches,
                            protected=a.protected_strings,vm_flags=2 if a.protected_strings else 0x23002)
                        if family in('movs','stos'):
                            final=src if family=='movs'else pack([BASE[0]]*3)
                            for at in tuple(c[3]):
                                if destination_physical<=at<destination_physical+len(final):del c[3][at]
                            c[3][destination_physical]=final.ljust((len(final)+3)&~3,b'\0')
                        rows.append((c,1 if family=='scas'else 0))
    try:
        for c,count in rows:
            assert time.monotonic()<due,'Original VM control bound before next guest'
            name,hexcode,want,changes,unused,meta=c
            boot=bytes.fromhex(hexcode)+b'\x55\xaa';assert len(boot)==512
            image=boot+bytes(737280-512);cold=owned_removable_firmware(initial(boot,rom,9));ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            seen=[];bulk_seen=[];single_seen=[];return_seen=[];pointer_seen=[];far_seen=[];installed=[False]
            def install(u,pc,size,unused):
                if installed[0]:return
                installed[0]=True
                def bulk_finished(machine,address,size,unused):
                    arch=0x10100+m['data_file_offset']+m['arch']
                    assert machine.reg_read(UC_X86_REG_DS)==machine.reg_read(UC_X86_REG_SS)
                    assert not machine.reg_read(UC_X86_REG_EFLAGS)&0x400,'Native DF leaked from a chunk'
                    if int.from_bytes(machine.mem_read(arch+132,4),'little')&0x20000 or(a.protected_strings and int.from_bytes(machine.mem_read(arch+116,4),'little')&1):
                        bulk_seen.append(address)
                for address in bulk_sites:u.hook_add(UC_HOOK_CODE,bulk_finished,begin=address,end=address)
                def single_finished(machine,address,size,unused):single_seen.append(address)
                for address in single_sites:u.hook_add(UC_HOOK_CODE,single_finished,begin=address,end=address)
                def return_finished(machine,address,size,unused):
                    arch=0x10100+m['data_file_offset']+m['arch']
                    if int.from_bytes(machine.mem_read(arch+132,4),'little')&0x20000:
                        assert machine.reg_read(UC_X86_REG_DS)==machine.reg_read(UC_X86_REG_SS)
                        assert not machine.reg_read(UC_X86_REG_EFLAGS)&0x400
                        return_seen.append(address)
                for address in return_sites:u.hook_add(UC_HOOK_CODE,return_finished,begin=address,end=address)
                def pointer_finished(machine,address,size,unused):
                    arch=0x10100+m['data_file_offset']+m['arch']
                    if int.from_bytes(machine.mem_read(arch+132,4),'little')&0x20000:
                        assert machine.reg_read(UC_X86_REG_DS)==machine.reg_read(UC_X86_REG_SS)
                        assert not machine.reg_read(UC_X86_REG_EFLAGS)&0x400
                        pointer_seen.append(address)
                for address in pointer_sites:u.hook_add(UC_HOOK_CODE,pointer_finished,begin=address,end=address)
                def far_finished(machine,address,size,unused):
                    arch=0x10100+m['data_file_offset']+m['arch']
                    if int.from_bytes(machine.mem_read(arch+132,4),'little')&0x20000:
                        assert machine.reg_read(UC_X86_REG_DS)==machine.reg_read(UC_X86_REG_SS)
                        assert not machine.reg_read(UC_X86_REG_EFLAGS)&0x400
                        far_seen.append(address)
                for address in far_sites:u.hook_add(UC_HOOK_CODE,far_finished,begin=address,end=address)
                if site is None:return
                def finish(machine,address,size,unused):
                    arch=0x10100+m['data_file_offset']+m['arch']
                    if int.from_bytes(machine.mem_read(arch+132,4),'little')&0x20000:
                        assert machine.mem_read(arch+141,1)[0]==3
                        bias=tight_bias_offset(exe)
                        length=int(re.search(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+v2_tight_memory_length\s*$',maps,re.M).group(1),16)if bias is not None else None
                        consumed=machine.mem_read(0x10100+m['data_file_offset']+length,1)[0]if length is not None else 0
                        seen.append(tight_cursor_ip(machine,m,bias,consumed))
                u.hook_add(UC_HOOK_CODE,finish,begin=site,end=site)
            remaining=due-time.monotonic();assert remaining>0
            g=run(exe,image,initial_RAM=cold,host_clock=lambda:0,observer=install,observer_points=('step',),seconds=min(10,remaining),native_guard=4000000)
            row=dict(name=name,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,VM_fast_IPs=seen,VM_bulk_chunks=bulk_seen,single_fast_sites=single_seen,VM_return_fast_sites=return_seen,VM_pointer_fast_sites=pointer_seen,VM_far_fast_sites=far_seen,stop=g['stop'])
            report['cases'].append(row);save()
            assert g['state']==want and row['RAM_equal'],row
            assert g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
            assert len(seen)==(count if a.expect_fast else 0),(name,seen,count)
            if a.expect_bulk:assert bulk_seen,(name,'Native VM chunk not executed')
            if a.expect_single_fast:assert len(single_seen)==(0 if '32-'in name else 2),(name,single_seen)
            if a.expect_return_fast:assert len(return_seen)==3,(name,return_seen)
            if a.expect_pointer_fast:assert len(pointer_seen)==1,(name,pointer_seen)
            if a.expect_far_fast:assert len(far_seen)==(2 if a.word_far_jumps else 3),(name,far_seen)
            assert g['native_completed']and g['exit_code']==2 and g['stop']==5
            assert g['protected_diagnostic']==dict(vector=6,error=0,reason=0)
            assert g['pending']==g['ISR']==g['shadow']==0
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        assert time.monotonic()<due,'Original VM control completion bound'
        report['complete']=True
    except BaseException as e:report['error']=repr(e);raise
    finally:
        report.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(n).read_bytes())==h for n,h in pins.items()));save()
    assert report['source_bookends'];print('PASS',len(rows),'cold MZ VM/CPL0 literals;selected native paths checked')


if __name__=='__main__':main()
