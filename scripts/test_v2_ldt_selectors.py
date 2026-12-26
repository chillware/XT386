"""Literal cached-LDT selection,not a task-switch or new privilege engine."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,os,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only');p.add_argument('--tail-only',action='store_true');p.add_argument('--control-only',action='store_true');p.add_argument('--extra-only',action='store_true');a=p.parse_args();a.out.mkdir(exist_ok=False)
    H=lambda b:hashlib.sha256(b).hexdigest();pins={str(q):H(q.read_bytes())for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_core.py',ROOT/'scripts/test_bios_post.py',ROOT/'scripts/test_v2_floppy_media.py',*sorted((ROOT/'src/v2').glob('*.inc')))}
    r=dict(PID=os.getpid(),complete=False,cases=[],source_pins=pins,outer_seconds=300)
    (a.out/'executing-test.py').write_bytes(Path(__file__).read_bytes())
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
    def build(src,dst):
        with dst.with_suffix('.stdout').open('xb')as out,dst.with_suffix('.stderr').open('xb')as err:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],cwd=ROOT,stdout=out,stderr=err);rec=dict(PID=child.pid);r.setdefault('builds',[]).append(rec);save()
            try:rec.update(numeric_wait=child.wait(timeout=10),forced=False)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:wait=child.wait(timeout=2)
                except subprocess.TimeoutExpired:child.kill();wait=child.wait(timeout=2)
                rec.update(numeric_wait=wait,forced=True);save();raise
            save();assert rec['numeric_wait']==0
    configs=[(bits,seg,kind)for bits in(16,32)for seg in('es','ds','fs','gs','ss')for kind in('valid','bounds','absent-LDT','not-present','privilege-before-NP','type-before-NP')]
    configs +=[(32,'fs',kind)for kind in('cached-LDTR','reload-segment','code-alias','cross-descriptor','provider-error','provider-short','source-memory')]
    configs +=[(bits,'cs','far-call-return')for bits in(16,32)]
    configs +=[(32,'fs',kind)for kind in('provider-control-error','provider-control-short')]
    configs +=[(32,'fs',kind)for kind in('index0','LDTR-RPL','high-limit','paging','high-linear-paging')]
    save()
    try:
        for bits,seg,kind in configs:
            name=f'PM{bits}-{seg}-{kind}'
            if a.only and name!=a.only:continue
            if a.control_only and not kind.startswith('provider-control-'):continue
            if not a.control_only and kind.startswith('provider-control-'):continue
            if a.tail_only and not(kind.startswith('provider-')or kind=='source-memory'or seg=='cs'):continue
            if a.extra_only and kind not in('index0','LDTR-RPL','high-limit','paging','high-linear-paging'):continue
            assert time.monotonic()-START<280
            fault=kind in('bounds','absent-LDT','not-present','privilege-before-NP','type-before-NP');provider=kind.startswith('provider-')
            index={'es':0,'cs':1,'ss':2,'ds':3,'fs':4,'gs':5}[seg]
            selector=0x1c if seg=='ss'else 0x24 if seg=='cs'else 0x1f
            if kind=='index0':selector=7
            if kind=='high-limit':selector=0xffff
            if kind=='privilege-before-NP':selector=0x1f
            table=0x7e00 if kind=='code-alias'else 0x8fe7 if kind=='cross-descriptor'else 0x3000
            if kind=='high-linear-paging':table=0x80403000
            lim=0x1e if kind=='bounds'else 0x100fff if kind=='high-limit'else 0xfff
            pg=kind in('paging','high-linear-paging');ldt_flags=0x80 if kind=='high-limit'else 0;ldtr_selector=27 if kind=='LDTR-RPL'else 24
            def phys(a):return ({2:0x32000,3:0x33000,6:0x36000,0x80403:0x33000}.get(a>>12,a&~4095)|(a&4095))if pg else a
            access=0x92 if seg=='ss'else 0x9a if seg=='cs'else 0xf2
            if kind=='not-present':access&=127
            if kind=='privilege-before-NP':access=0x12
            if kind=='type-before-NP':access=0x78
            target=0x8000 if seg=='cs'else 0x2000
            flags=0x40 if seg=='cs'and bits==32 else 0
            descriptor=struct.pack('<HHBBBB',0xff,target&65535,(target>>16)&255,access,flags,target>>24)
            selected=table+(selector&0xfff8)
            ldt_descriptor=struct.pack('<HHBBBB',0x100 if kind=='high-limit'else lim,table&65535,(table>>16)&255,0x82,ldt_flags,table>>24)
            gdt=bytes(8)+bytes.fromhex('ffff0000009a')+bytes([0xcf if bits==32 else 0,0])+bytes.fromhex('ffff00000092cf00')+ldt_descriptor
            prep=['cli']
            if phys(selected)>65535:prep +=[f'mov ax,{(phys(selected)>>16)<<12}','mov es,ax']
            def setup_address(a):return f'es:{a&65535}'if a>65535 else str(a)
            prep +=[f'mov dword [{setup_address(phys(selected+i))}],{int.from_bytes(descriptor[i:i+4],"little")}'for i in(0,4)]+[f'mov dword [{setup_address(phys(0x20fc))}],11223344h']
            if provider:prep+=['mov dword [4000h],0a55aa55ah','mov dword [5000h],0ccddccddh']
            if kind=='reload-segment':prep+=['mov dword [40fch],0aabbccddh']
            if kind=='source-memory':prep+=['mov word [1000h],31']
            body_target=bytes.fromhex('b8efbe0000cb')if bits==32 else bytes.fromhex('66b8efbe000066cb')
            if seg=='cs':prep +=[f'mov dword [{0x8000+i}],{int.from_bytes(body_target[i:i+4].ljust(4,bytes(1)),"little")}'for i in range(0,len(body_target),4)]
            if pg:
                prep+=['mov dword [0c000h],0d003h','mov dword [0d008h],32003h',f'mov dword [0d00ch],{0 if kind=="high-linear-paging"else 0x33001}','mov dword [0d018h],36003h','mov dword [0d01ch],7003h']
                if kind=='high-linear-paging':prep+=['mov dword [0c804h],0e003h','mov dword [0e00ch],33001h']
                prep+=['mov eax,0c000h','mov cr3,eax']
            prep+=['lgdt [7d80h]',f'mov eax,{0x80000011 if pg else 0x11}','mov cr0,eax','jmp 8:entry']
            enter=['mov ax,10h','mov ds,ax','mov es,ax','mov ss,ax']
            if kind!='absent-LDT':enter+=[f'mov ax,{ldtr_selector}','lldt ax']
            if kind=='cached-LDTR':enter+=['mov word [7dbah],6000h']
            regs=[0xaabbccdd,0x11223344,0x99aa0000|selector,0x55667788,0x7000,0x12345678,0xabcdef01,0x88776655]
            enter +=[f'mov {n},{v}'for n,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]+['push dword 8d7h','popfd']
            load=f'mov {seg},'+('word [1000h]'if kind=='source-memory'else'dx')
            if kind.startswith('provider-control-'):body=['mov eax,[3000h]','hlt']
            elif seg=='cs':body=['call dword 24h:0','hlt']
            elif kind=='reload-segment':body=[load,f'mov word [{selected+2}],4000h','mov eax,[fs:0fch]','mov ebx,eax',load,'mov eax,[fs:0fch]','hlt']
            else:body=[load,f'mov eax,[{seg}:0fch]',f'mov dword [{seg}:0f8h],55667788h']+([f'mov ebx,[{seg}:0f8h]']if pg else[])+['hlt']
            text='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(prep)+f'\ntimes 100h-($-$$)db 0\nbits {bits}\nentry:\n'+'\n'.join(enter)+'\ntested:\n'+'\n'.join(body)+'\nfinish:\ntimes 180h-($-$$)db 0\ndw 31\ndd 7da0h\ndb "LDT38601"\ndw tested,finish\ntimes 1a0h-($-$$)db 0\ndb '+','.join(str(x)for x in gdt)+'\ntimes 510-($-$$)db 0\ndw 0aa55h\n'
            src=a.out/(name+'.asm');dst=a.out/(name+'.sector');src.write_text(text,encoding='utf-8');build(src,dst);sector=dst.read_bytes();tag=sector.index(b'LDT38601');tested,end=struct.unpack_from('<HH',sector,tag+8)
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));expected=bytearray(cold)
            expected[phys(selected):phys(selected)+8]=descriptor;expected[phys(0x20fc):phys(0x20fc)+4]=bytes.fromhex('44332211');expected[phys(0x6ffc):phys(0x6ffc)+4]=struct.pack('<I',0x8d7);expected[0x7dad]=0x9b;expected[0x7db5]=0x93
            if pg:
                for at,v in((0xc000,0xd023),(0xd008,0x32063),(0xd00c,0 if kind=='high-linear-paging'else 0x33061),(0xd018,0x36063),(0xd01c,0x7063)):expected[at:at+4]=struct.pack('<I',v)
                if kind=='high-linear-paging':expected[0xc804:0xc808]=struct.pack('<I',0xe023);expected[0xe00c:0xe010]=struct.pack('<I',0x33061)
            if kind=='cached-LDTR':expected[0x7dba:0x7dbc]=bytes.fromhex('0060')
            if kind=='source-memory':expected[0x1000:0x1002]=bytes.fromhex('1f00')
            if provider:expected[0x4000:0x4004]=bytes.fromhex('5aa55aa5');expected[0x5000:0x5004]=bytes.fromhex('ddccddcc')
            if kind=='reload-segment':expected[0x40fc:0x4100]=bytes.fromhex('ddccbbaa')
            if seg=='cs':expected[0x8000:0x8000+((len(body_target)+3)//4)*4]=body_target.ljust((len(body_target)+3)//4*4,bytes(1))
            before=len(prep)+len(enter)
            want=literal(regs,flags=0x8d7,ip=tested if fault or provider else end,retired=before+(0 if fault or provider else len(body)+(2 if seg=='cs'else 0)))
            want.update(cr0=0x80000011 if pg else 0x11,cr3=0xc000 if pg else 0,segments=[16,8,16,16,0,0],limits=[0xffffffff,0xffffffff if bits==32 else 65535,0xffffffff,0xffffffff,65535,65535],attributes=[0xc1,0xc1 if bits==32 else 1,0xc1,0xc1,1,1],tables=[[31,0x7da0],[1023,0]])
            if not fault and not provider:
                expected[phys(selected+5)]|=1
                if seg=='cs':want['registers'][0]=0xbeef;expected[0x6ff8:0x7000]=struct.pack('<II',end-1,8)
                else:
                    want['segments'][index]=selector;want['bases'][index]=0x4000 if kind=='reload-segment'else target;want['limits'][index]=0xff;want['access'][index]=access|1;want['attributes'][index]=1
                    want['registers'][0]=0xaabbccdd if kind=='reload-segment'else 0x11223344
                    if pg:want['registers'][3]=0x55667788
                    if kind=='reload-segment':want['registers'][3]=0x11223344;expected[selected+2:selected+4]=bytes.fromhex('0040')
                    else:expected[phys(target+0xf8):phys(target+0xf8)+4]=bytes.fromhex('88776655')
            row=dict(name=name,complete=False,expected=want);r['cases'].append(row);save();(a.out/(name+'-expected.gz')).write_bytes(gzip.compress(expected,mtime=0))
            fail=dict(operation='read',position=0x3000,partial=10,error=5 if kind.endswith('error')else None)
            g=run(a.exe.read_bytes(),sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=32000000,**(dict(fail=fail,outer_frame_paragraphs=1024)if provider else{}))
            row['actual']={k:g[k]for k in('state','system','stop','exit_code','native_error','pending','ISR','shadow','protected_diagnostic','native_completed')}
            for k in('effective_RAM','scratch','screen'):
                if g[k]is not None:(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            save();assert g['state']==want,(name,g['state'],want)
            assert g['effective_RAM']==expected,(name,'fullRAM',[(hex(i),x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],expected))if x!=y][:16])
            assert g['system']==dict(TR=[0]*6,LDTR=[0]*6 if kind=='absent-LDT'else[ldtr_selector,table,lim,0x82,ldt_flags,1])
            assert g['native_completed']and g['stop']==(3 if provider else 2 if kind=='not-present' else 5 if fault else 1)and g['exit_code']==(1 if provider else 2 if fault else 0)
            if fault:
                vector=12 if kind=='not-present'and seg=='ss'else 11 if kind=='not-present'else 13
                assert g['protected_diagnostic']==dict(vector=vector,error=selector&0xfffc,reason=0)
            if provider:
                row['provider_failures']=g['provider_failures'];save();assert len(g['provider_failures'])==1 and all(g['provider_failures'][0][k]==v for k,v in dict(operation='read',position=0x3000,actual_partial_bytes=10,error=fail['error']).items())
                assert g['native_error']==(5 if kind.endswith('error')else 0xff01)
                backing=bytearray(8388608)
                for page in(2,3,4,5):backing[page*4096:(page+1)*4096]=expected[page*4096:(page+1)*4096]
                assert g['scratch']==backing,'Exact completed spills;dirty page 7 remains resident and visible in effectiveRAM'
            else:assert g['scratch']==bytes(8388608)
            assert not g['pending']and not g['ISR']and not g['shadow']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']
            row['complete']=True;save();print('PASS',name,flush=True)
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==v for q,v in pins.items()));save()


if __name__=='__main__':main()
