"""Cold MZ BSF/BSR literal family.

Zero preserves destination as declared policy;ZF follows the original operation
not its contradictory prose. Other arithmetic flags follow the retained K
policy. This is not a claim about undefined silicon results or modern opcodes.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import scan_cases,literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def context_cases(out):
    rows=[]
    def build(src,dst):subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    for mode in(16,32):
        for op in('bsf','bsr'):
            for width in(2,4):
                for kind in('register','memory','readonly-DS','DS-limit','SS-limit'):
                    for value in((0,1,1<<(width*8-1))if kind in('register','memory')else(0x8001,)):
                        bad=kind.endswith('limit');ro=kind=='readonly-DS';regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x17000,0x12345678,0xabcdef01,0x88776655]
                        if kind=='register':regs[1]=(0xa5a50000|value)if width==2 else value
                        prep=['cli','push word 8d7h','popf','lgdt [gdt_ptr]','mov eax,11h','mov cr0,eax','jmp dword 8:entry']
                        enter=['mov ax,10h','mov ss,ax','mov es,ax','mov ax,'+('18h'if ro else'10h'),'mov ds,ax']+[f'mov {r},{v}'for r,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]
                        dst='edi'if width==4 else'di';src='ecx'if width==4 else'cx';at=0xfff if width==2 else 0xffd;seed=0x1000-width if bad else 0xfff
                        body=[]
                        if kind!='register':
                            body=[f'mov '+('dword'if width==4 else'word')+f' [ss:{seed}],{value}'];src=('dword'if width==4 else'word')+f' ['+('ss:'if kind=='SS-limit'else'')+f'{at if bad else seed}]'
                        text='bits16\norg 7c00h\n'.replace('bits16','bits 16')+'\n'.join(prep)+f'\nbits {mode}\nentry:\n'+'\n'.join(enter+body)+f'\ntested:{op} {dst},{src}\nhlt\nend:\nalign 8\ngdt:dq 0\ndb 0ffh,0ffh,0,0,0,09ah,'+('0cfh'if mode==32 else'0')+',0\ndb 0ffh,'+('0fh'if bad else'0ffh')+',0,0,0,092h,'+('40h'if bad else'0cfh')+',0\n'
                        if ro:text+='db 0ffh,0ffh,0,0,0,090h,0cfh,0\n'
                        text+=f'gdt_ptr:dw {31 if ro else 23}\ndd gdt\ndb "SCANCTX1"\ndw tested,end,gdt\ntimes 510-($-$$)db 0\ndw 0aa55h\n'
                        name=f'PM{mode}-{op}-{width*8}-{kind}-{value:x}';asm=out/(name+'.asm');binary=out/(name+'.sector');asm.write_text(text);build(asm,binary);raw=binary.read_bytes();tested,end,gdt=struct.unpack_from('<3H',raw,raw.index(b'SCANCTX1')+8)
                        if not bad and value:
                            index=(value&-value).bit_length()-1 if op=='bsf'else value.bit_length()-1;mask=(1<<(width*8))-1;regs[7]=(regs[7]&~mask)|index
                        e=literal(regs,flags=0x8d7 if bad or not value else 0x897,ip=tested if bad else end,retired=len(prep)+len(enter)+len(body)+(0 if bad else 2))
                        limit=0xfff if bad else 0xffffffff
                        e.update(cr0=0x11,segments=[16,8,16,24 if ro else 16,0,0],limits=[limit,0xffffffff if mode==32 else 65535,limit,limit,65535,65535],access=[147,155,147,145 if ro else 147,147,147],attributes=[0x41 if bad else 0xc1,0xc1 if mode==32 else 1,0x41 if bad else 0xc1,0xc1 if ro or not bad else 0x41,1,1],tables=[[31 if ro else 23,gdt],[1023,0]])
                        changes={0x7bfe:bytes.fromhex('d708'),gdt+13:b'\x9b',gdt+21:b'\x93'}
                        if ro:changes[gdt+29]=b'\x91'
                        if body:changes[seed]=value.to_bytes(width,'little')
                        rows.append((name,raw,e,changes,dict(stop=5 if bad else 1,diag=(12 if kind=='SS-limit'else 13,0,0)if bad else None)))
    from v2_v86_execution_cases import make as vm_make,BASE
    for op in('bsf','bsr'):
        for width in(2,4):
            for pg,value in((False,0),(False,1),(True,0),(True,1<<(width*8-1))):
                regs=BASE.copy();mask=(1<<(width*8))-1
                if value:regs[7]=(regs[7]&~mask)|((value&-value).bit_length()-1 if op=='bsf'else value.bit_length()-1)
                flags=0x23002|(64 if not value else 0);source=('dword'if width==4 else'word')+' [2000h]';dest='edi'if width==4 else'di'
                n,code,e,ch,extra,m=vm_make(f'{op}-{width*8}-{pg}-{value:x}',[f'{op} {dest},{source}'],regs,flags,literal,build,out,pg=pg,changes={0x32000 if pg else 0x2000:value.to_bytes(width,'little')},touches=((2,False),)if pg else(),terminal='db 0fh,0ach',deny=(0xa008,0x32005)if pg else None)
                rows.append((n,bytes.fromhex(code)+b'\x55\xaa',e,ch,dict(stop=2)))
    return rows


def provider_cases():
    # Three real far frames:code7/data2/data3;data4 evicts7,code refill
    # evicts2,and the BSF source miss flushes3 before its failed read2.
    regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x17000,0x12345678,0xabcdef01,0x88776655]
    prefix=b'\xfa\x68\xd7\x08\x9d'+b''.join(bytes((0x66,0xb8+n))+struct.pack('<I',v)for n,v in enumerate(regs))
    seed=bytes.fromhex('c6060020a5c60600305ac6060040cc');tested=0x7c00+len(prefix)+len(seed)
    raw=(prefix+seed+bytes.fromhex('660fbc3e0020f4')).ljust(510,b'\0')+b'\x55\xaa'
    want=literal(regs,flags=0x8d7,ip=tested,retired=14);changes={0x7bfe:bytes.fromhex('d708'),0x2000:b'\xa5',0x3000:b'\x5a',0x4000:b'\xcc'}
    return [('scan-provider-'+('error'if error else'short'),raw,want,changes,dict(stop=3,fail=dict(operation='read',position=0x2000,partial=10,error=error),native_error=error if error else 0xff01))for error in(5,None)]


def alias_cases():
    rows=[(n,bytes.fromhex(code).ljust(510,b'\0')+b'\x55\xaa',w,c,dict(stop=1))for n,code,w,c in scan_cases()if 'mem7c10-'in n]
    for op in('bsf','bsr'):
        for width in(2,4):
            regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x17000,0x12345678,0xabcdef01,0x88776655]
            prefix=b'\xfa\x68\xd7\x08\x9d'+b''.join(bytes((0x66,0xb8+n))+struct.pack('<I',v)for n,v in enumerate(regs));value=1<<(width*8-1)
            code=prefix+b'\x26'+(b'\x66'if width==4 else b'')+b'\xc7\x06\0\0'+value.to_bytes(width,'little')+bytes.fromhex('b8ffff8ed8b000e692')+(b'\x66'if width==4 else b'')+bytes((15,0xbc+(op=='bsr'),0x3e))+b'\x10\0\xf4'
            regs[0]=0xaabbff00;regs[7]=(regs[7]&~((1<<(width*8))-1))|(width*8-1)
            e=literal(regs,flags=0x897,ip=0x7c00+len(code),retired=18);e['A20']=0;e['segments'][3]=65535;e['bases'][3]=0xffff0
            rows.append((f'{op}-{width*8}-A20-source-alias',(code.ljust(510,b'\0')+b'\x55\xaa'),e,{0:value.to_bytes(width,'little'),0x7bfe:bytes.fromhex('d708')},dict(stop=1)))
    regs=[0x1122a5a5,0x99aa0000,0xccdd0080,0x55660080,0x17000,0x12345678,0xabcdef01,0x88776655]
    prefix=b'\xfa\x68\xd7\x08\x9d'+b''.join(bytes((0x66,0xb8+n))+struct.pack('<I',v)for n,v in enumerate(regs))
    code=prefix+bytes.fromhex('0fbcc30fb3c20fbdc20fabc10fbcd90fbbdaf4');regs[:4]=[0x11220007,0x99aa0080,0xccdd0080,0x55660007]
    rows.append(('scan-bit-string-encoding-lifetime',code.ljust(510,b'\0')+b'\x55\xaa',literal(regs,flags=0x896,ip=0x7c00+len(code),retired=18),{0x7bfe:bytes.fromhex('d708')},dict(stop=1)))
    return rows


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--first-only',action='store_true');p.add_argument('--contexts-only',action='store_true');p.add_argument('--provider-only',action='store_true');p.add_argument('--aliases-only',action='store_true');a=p.parse_args();a.out.mkdir(exist_ok=False)
    rows=[];d=dict(complete=False,EXE=hashlib.sha256(a.exe.read_bytes()).hexdigest(),cases=rows,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    cases=alias_cases()if a.aliases_only else provider_cases()if a.provider_only else context_cases(a.out)if a.contexts_only else [(n,bytes.fromhex(code).ljust(510,b'\0')+b'\x55\xaa',w,c,dict(stop=1))for n,code,w,c in(scan_cases()[:1]if a.first_only else scan_cases())]
    try:
        for name,sector,want,changes,meta in cases:
            assert time.monotonic()-START<180
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),18));ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            (a.out/(name+'.sector')).write_bytes(sector)
            g=run(a.exe.read_bytes(),sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=10000000,**(dict(fail=meta['fail'],outer_frame_paragraphs=1024)if 'fail'in meta else{}))
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,report=g['report']);rows.append(row);save()
            assert g['state']==want and row['RAM_equal'],(name,want,g['state'],row['RAM_equal'])
            if 'fail'in meta:
                row['provider_failures']=g['provider_failures'];save()
                assert g['native_error']==meta['native_error']and len(g['provider_failures'])==1
                failure=g['provider_failures'][0]
                assert all(failure[k]==v for k,v in dict(operation='read',position=0x2000,actual_partial_bytes=10,error=meta['fail']['error']).items())
                backing=bytearray(8388608);backing[0x7000:0x8000]=ram[0x7000:0x8000];backing[0x2000]=0xa5;backing[0x3000]=0x5a
                assert g['scratch']==backing,'Exact prior completed spills,not atomic RAM-provider fiction'
            else:assert g['scratch']==bytes(8388608),'No data page was evicted in this ample-frame literal'
            if meta.get('diag'):assert g['protected_diagnostic']==dict(zip(('vector','error','reason'),meta['diag']))
            assert g['native_completed']and g['exit_code']==(0 if meta['stop']==1 else 2)and g['stop']==meta['stop']and not g['handles']and not g['allocations']and not g['scratch_exists']and not g['pending']and not g['ISR']and not g['shadow']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
        d['complete']=True;print('PASS',len(rows),'cold BSF/BSR literal fullCPU/full8MiB questions',flush=True)
    except BaseException as error:d['error']=repr(error);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
