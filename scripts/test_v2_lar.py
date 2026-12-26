"""Literal CPL0 LAR/LSL queries."""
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
    p.add_argument('--operation',choices=('lar','lsl'),default='lar')
    p.add_argument('--gate-query-admitted',action=argparse.BooleanOptionalAction,default=True,help='Original LAR6/7/E/F admission;old gate-frontier oracle remains available for old builds')
    p.add_argument('--legacy-lar-zero-limit', action='store_true',
                   help='Expect the historical zero limit nibble on a pre-581 build')
    p.add_argument('--firmware-debug-vector', action='store_true',
                   help='Expect the owned INT 68h vector in fixtures that touch page zero')
    p.add_argument('--checked-source-page-fault', action=argparse.BooleanOptionalAction,default=True,
                   help='Expect nested #PF and the final #DF gate lookup on the absent IDT page')
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only');p.add_argument('--modes-only',action='store_true');p.add_argument('--edges-only',action='store_true');p.add_argument('--provider-only',action='store_true');p.add_argument('--ldts-only',action='store_true');p.add_argument('--extras-only',action='store_true');a=p.parse_args();a.out.mkdir(exist_ok=False)
    H=lambda b:hashlib.sha256(b).hexdigest()
    pins={str(q):H(q.read_bytes())for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',*sorted((ROOT/'src/v2').glob('*.inc')))}
    r=dict(PID=os.getpid(),operation=a.operation,complete=False,cases=[],source_pins=pins,outer_seconds=300,
           legacy_lar_zero_limit=a.legacy_lar_zero_limit, firmware_debug_vector=a.firmware_debug_vector,
           checked_source_page_fault=a.checked_source_page_fault)
    (a.out/'executing-test.py').write_bytes(Path(__file__).read_bytes())
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
    def build(src,dst):
        with dst.with_suffix('.stdout').open('xb')as out,dst.with_suffix('.stderr').open('xb')as err:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],cwd=ROOT,stdout=out,stderr=err)
            rec=dict(PID=child.pid);r.setdefault('builds',[]).append(rec);save()
            try:rec.update(numeric_wait=child.wait(timeout=10),forced=False)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:wait=child.wait(timeout=2)
                except subprocess.TimeoutExpired:child.kill();wait=child.wait(timeout=2)
                rec.update(numeric_wait=wait,forced=True);save();raise
            save();assert rec['numeric_wait']==0
    if a.modes_only:
        from test_v2_ud import make,make_vm
        opcode='0f02c0'if a.operation=='lar'else'0f03c0'
        rows=[make(a.out,bytes.fromhex(prefix+opcode))for prefix in('','66','2e')]
        rows +=[make_vm(a.out,build,opcode=opcode,pg=pg,flags=flags)for pg in(False,True)for flags in(0x23002,0x33002)]
        try:
            for name,sector,want,changes in rows:
                cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));expected=bytearray(cold)
                for at,b in changes.items():expected[at:at+len(b)]=b
                if a.firmware_debug_vector:
                    expected[0x1a0:0x1a4] = bytes.fromhex('80ff00f0')
                row=dict(name=name,complete=False,expected=want);r['cases'].append(row);save()
                g=run(a.exe.read_bytes(),sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=32000000)
                row['actual']={k:g[k]for k in('state','stop','native_completed','pending','ISR','shadow','protected_diagnostic')}
                for k in('effective_RAM','scratch','screen'):
                    if g[k]is not None:(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
                save();assert g['state']==want and g['effective_RAM']==expected,(name,g['state'],want)
                assert g['native_completed']and g['stop']==1 and not g['pending']and not g['ISR']and not g['shadow']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']
                row['complete']=True;save();print('PASS',name,flush=True)
            r['complete']=True
        except BaseException as e:r['error']=repr(e);raise
        finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==h for q,h in pins.items()));save()
        return
    configs=[]
    for bits in(16,32):
        for width in(2,4):
            for source in('reg','mem','cross-source','cross-descriptor'):
                configs.append((bits,width,source,'data',False))
            for kind in('code','conforming-RPL3','hidden-RPL3','null','bounds','not-present','invalid-type','TSS32','gate-closed','byte-granular'):
                configs.append((bits,width,'reg',kind,False))
            configs.append((bits,width,'cross-source','data',True))
            for kind in('DS-limit','SS-limit'):configs.append((bits,width,'mem',kind,False))
            configs.append((bits,width,'cross-source','source-absent-frontier',True))
    configs +=[(32,4,'cross-source',kind,False)for kind in('provider-error','provider-short')]
    configs +=[(32,4,'reg',kind,False)for kind in('LDT-good','LDT-absent','LDT-bounds')]
    configs +=[(32,4,'reg','extra-type-'+str(t),False)for t in(1,2,3,4,5,8,10,11,12,13)]
    configs +=[(32,4,'reg','extra-dest-alias',False),(32,4,'BP-source','extra-Windows-form',False)]
    save()
    try:
        for bits,width,source,kind,pg in configs:
            name=f'PM{bits}-W{width*8}-{source}-{kind}-PG{int(pg)}'
            if a.only and name!=a.only:continue
            if a.edges_only and kind not in('DS-limit','SS-limit','source-absent-frontier'):continue
            if a.provider_only and not kind.startswith('provider-'):continue
            if not a.provider_only and kind.startswith('provider-'):continue
            if a.ldts_only and not kind.startswith('LDT-'):continue
            if not a.ldts_only and kind.startswith('LDT-'):continue
            if a.extras_only and not kind.startswith('extra-'):continue
            if not a.extras_only and kind.startswith('extra-'):continue
            assert time.monotonic()-START<280
            table=0x8fe7 if source=='cross-descriptor'else 0x7da0
            selector={'null':3,'bounds':0x20,'hidden-RPL3':0x1b,'conforming-RPL3':0x1b,'LDT-good':0x1c,'LDT-absent':0x1c,'LDT-bounds':0x24}.get(kind,0x18)
            access={'code':0x9a,'conforming-RPL3':0x9e,'hidden-RPL3':0x92,'not-present':0x12,'invalid-type':0x80,'TSS32':0x89,'gate-closed':0x86}.get(kind,0x92)
            if kind.startswith('extra-type-'):access=0x80|int(kind.rsplit('-',1)[1])
            fault=kind in('DS-limit','SS-limit');absent=kind=='source-absent-frontier';provider=kind.startswith('provider-')
            good=kind not in('hidden-RPL3','null','bounds','invalid-type','LDT-absent','LDT-bounds');closed=kind=='gate-closed'and not a.gate_query_admitted
            if kind.startswith('extra-type-')and access&15 in(8,10,13):good=False
            if a.operation=='lsl'and not access&16 and access&15 in(4,5,6,7,12,14,15):good=False;closed=False
            start_flags=0x897 if good and not closed else 0x8d7
            descriptor=bytes.fromhex('cdab000000')+bytes([access,0x45 if kind=='byte-granular'else 0xc5,0])
            code_desc=bytes.fromhex('ffff0000009a')+bytes([0xcf if bits==32 else 0,0])
            data_desc=bytes.fromhex('0020000000924000')if kind.endswith('limit')else bytes.fromhex('ffff00000092cf00')
            gdt=bytes(8)+code_desc+data_desc+descriptor
            ldt=kind.startswith('LDT-');loaded_ldt=ldt and kind!='LDT-absent'
            if ldt:gdt+=bytes.fromhex('1f00003000820000')
            prep=['cli']
            at=0x2fff if source=='cross-source'else 0x2000
            if table!=0x7da0:prep +=[f'mov dword [{table+i}],{int.from_bytes(gdt[i:i+4],"little")}'for i in range(0,32,4)]
            if source!='reg':prep +=[f'mov word [{at}],{selector}']
            if provider:prep+=['mov word [3000h],0a55ah','mov word [4000h],0ccddh']
            if loaded_ldt:prep +=[f'mov dword [{0x3018+i}],{int.from_bytes(descriptor[i:i+4],"little")}'for i in(0,4)]
            if pg:
                prep+=['mov dword [9000h],0a003h']+[f'mov dword [{0xa000+i*4}],{0 if i==2 and absent else i*4096+3}'for i in(2,3,6,7)]+['mov eax,9000h','mov cr3,eax']
            prep+=['lgdt [7d80h]',f'mov eax,{0x80000011 if pg else 0x11}','mov cr0,eax','jmp 8:entry']
            sp=0x1000 if kind.endswith('limit')else 0x7000
            regs=[0xaabbccdd,0xa5a50000|selector,0x55667788,0x99aabbcc,sp,0x12345678,0xabcdef01,0x88776655]
            if source=='BP-source':regs[5]=at-0x34
            enter=['mov ax,10h','mov ds,ax','mov es,ax','mov ss,ax']+[f'mov {n},{v}'for n,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]+[f'push dword {start_flags}','popfd']
            if loaded_ldt:enter[4:4]=['mov ax,20h','lldt ax']
            src='cx'if width==2 else'ecx'
            if source!='reg':src=f'[{"ss:" if kind=="SS-limit" else ""}{at}]'
            if source=='BP-source':src='[ebp+34h]'
            dest=1 if kind=='extra-dest-alias'else 6 if source=='BP-source'else 7
            dst=('cx'if width==2 else'ecx')if dest==1 else'esi'if dest==6 else'di'if width==2 else'edi'
            text='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(prep)+f'\ntimes 100h-($-$$)db 0\nbits {bits}\nentry:\n'+'\n'.join(enter)+f'\ntested:{a.operation} {dst},{src}\nhlt\nfinish:\ntimes 180h-($-$$)db 0\ndw {len(gdt)-1}\ndd {table}\ndb "LAR38601"\ndw tested,finish\ntimes 1a0h-($-$$)db 0\n'
            text+=('db '+','.join(str(v)for v in gdt)+'\n')if table==0x7da0 else''
            text+='times 510-($-$$)db 0\ndw 0aa55h\n'
            asm=a.out/(name+'.asm');binary=a.out/(name+'.sector');asm.write_text(text,encoding='utf-8');build(asm,binary);sector=binary.read_bytes();tag=sector.index(b'LAR38601');tested,end=struct.unpack_from('<HH',sector,tag+8)
            cold=bytearray(owned_removable_firmware(initial(sector,a.rom.read_bytes(),9)))
            cold[table:table+len(gdt)]=gdt
            if source!='reg':cold[at:at+2]=struct.pack('<H',selector)
            flags=0x8d7 if good else 0x897
            if good and not closed and not fault and not absent and not provider:
                if a.operation == 'lar':
                    rights = descriptor[6] & 0xf0 if a.legacy_lar_zero_limit else descriptor[6]
                    result = (access << 8) | (rights << 16)
                else:
                    result = 0x5abcd if kind == 'byte-granular' else 0x5abcdfff
                regs[dest]=(regs[dest]&0xffff0000)|(result&65535)if width==2 else result
            want=literal(regs,flags=start_flags if closed or fault or absent or provider else flags,ip=tested if closed or fault or absent or provider else end,retired=len(prep)+len(enter)+(0 if closed or fault or absent or provider else 2))
            want.update(cr0=0x80000011 if pg else 0x11,cr3=0x9000 if pg else 0,segments=[16,8,16,16,0,0],limits=[0xffffffff,0xffffffff if bits==32 else 65535,0xffffffff,0xffffffff,65535,65535],attributes=[0xc1,0xc1 if bits==32 else 1,0xc1,0xc1,1,1],tables=[[len(gdt)-1,table],[1023,0]])
            nested_page_fault = absent and a.checked_source_page_fault
            if nested_page_fault:
                want['cr2'] = 8 * 8  # The IDT page is absent even for the final #DF gate.
            if kind.endswith('limit'):
                for i in(0,2,3):want['limits'][i]=0x2000;want['attributes'][i]=0x41
            expected=bytearray(cold);expected[table+13]=0x9b;expected[table+21]=0x93;expected[sp-4:sp]=struct.pack('<I',start_flags)
            if a.firmware_debug_vector and kind in ('DS-limit', 'SS-limit'):
                expected[0x1a0:0x1a4] = bytes.fromhex('80ff00f0')
            if provider:expected[0x3000:0x3002]=bytes.fromhex('5aa5');expected[0x4000:0x4002]=bytes.fromhex('ddcc')
            if loaded_ldt:expected[0x3018:0x3020]=descriptor
            if pg:
                expected[0x9000:0x9004]=struct.pack('<I',0xa023)
                for i in(2,3,6,7):expected[0xa000+i*4:0xa004+i*4]=struct.pack('<I',0 if i==2 and absent else i*4096+(0x63 if i in(6,7)else 3 if absent else 0x23))
            row=dict(name=name,complete=False,expected=want,expected_RAM_SHA256=H(expected));r['cases'].append(row);save()
            (a.out/(name+'-expected.gz')).write_bytes(gzip.compress(expected,mtime=0))
            failure=dict(operation='read',position=0x2000,partial=10,error=5 if kind=='provider-error'else None)
            g=run(a.exe.read_bytes(),sector+bytes(737280-512),initial_RAM=bytes(cold),host_clock=lambda:0,seconds=10,native_guard=32000000,**(dict(fail=failure,outer_frame_paragraphs=1024)if provider else{}))
            row['actual']={k:g[k]for k in('state','system','stop','exit_code','native_completed','pending','ISR','shadow','protected_diagnostic')}
            for k in('effective_RAM','scratch','screen'):
                if g[k]is not None:(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            save();assert g['state']==want,(name,g['state'],want)
            assert g['effective_RAM']==expected,(name,'fullRAM',[(hex(i),x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],expected))if x!=y][:20])
            assert g['screen']==cold[0xb8000:0xbc000]
            if provider:
                row['provider_failures']=g['provider_failures'];row['scratch_SHA256']=H(g['scratch']);save()
                assert len(g['provider_failures'])==1 and all(g['provider_failures'][0][k]==v for k,v in dict(operation='read',position=0x2000,actual_partial_bytes=10,error=failure['error']).items())
                assert g['native_error']==(5 if kind=='provider-error'else 0xff01)
                for page in(2,3,4):assert g['scratch'][page*4096:(page+1)*4096]==expected[page*4096:(page+1)*4096],('completed prior spill',page)
            else:assert g['scratch']==bytes(8388608)
            assert g['native_completed']and g['stop']==(3 if provider else 2 if kind=='SS-limit' else 5 if fault or nested_page_fault else 2 if closed or absent else 1)and g['exit_code']==(1 if provider else 2 if closed or fault or absent else 0)
            if fault:assert g['protected_diagnostic']==dict(vector=12 if kind=='SS-limit'else 13,error=0,reason=0)
            if nested_page_fault:assert g['protected_diagnostic']==dict(vector=14,error=0,reason=0)
            assert g['system']==dict(TR=[0]*6,LDTR=[32,0x3000,31,0x82,0,1]if loaded_ldt else[0]*6)
            assert not g['pending']and not g['ISR']and not g['shadow']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['outer_DTA_restored']
            row['complete']=True;save();print('PASS',name,flush=True)
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==h for q,h in pins.items()));save()


if __name__=='__main__':main()
