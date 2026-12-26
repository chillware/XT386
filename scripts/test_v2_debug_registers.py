"""Literal disabled-debug-profile MOV DR family,before the Windows fix.

Original386 MOVRS/12.2/Fig12-1/10.1. Undefined initial values use a declared
zero post-BIOS profile;this is not a modern/silicon reset-value oracle.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess,gzip
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def make(c,build,out):
    mode=c['mode'];bits=32 if mode=='PM32'else 16;pm=mode!='real';dr=c['dr'];gpr=c.get('gpr',0);value=c.get('value',0xE00F if dr==6 else 0x300 if dr==7 else 0xDEAD0000+dr*0x1111)
    write=c.get('write',True);closed=c.get('closed',False);regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x17000 if pm else 0x7000,0x12345678,0xabcdef01,0x88776655]
    prep=['cli','push word 8d7h','popf']
    if pm:prep+=['lgdt [gdt_ptr]','mov eax,11h','mov cr0,eax','jmp dword 8:entry']
    entry=(['mov ax,10h','mov ss,ax','mov ds,ax','mov es,ax']if pm else[])+[f'mov {r},{v}'for r,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]
    regname=('eax','ecx','edx','ebx','esp','ebp','esi','edi')[gpr]
    if write:entry.append(f'mov {regname},{value}');regs[gpr]=value
    prefix='o32 'if c.get('prefix')and bits==16 else'o16 'if c.get('prefix')else''
    body=([prefix+f'mov dr{dr},{regname}',f'mov {regname},0']if write else[])+[prefix+f'mov {regname},dr{dr}']
    text='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(prep)+f'\nbits {bits}\nentry:\n'+'\n'.join(entry)+'\ntested:\n'+'\n'.join(body)+'\nhlt\nend:\n'
    if pm:text+='align 8\ngdt:dq 0\ndb 0ffh,0ffh,0,0,0,09ah,'+('0cfh'if bits==32 else'0')+',0\ndb 0ffh,0ffh,0,0,0,092h,0cfh,0\ngdt_ptr:dw 23\ndd gdt\n'
    text+='db "DEBUG386"\ndw tested,end'+(',gdt'if pm else'')+'\ntimes 510-($-$$)db 0\ndw 0aa55h\n'
    name=f'{mode}-DR{dr}-gpr{gpr}-'+('write'if write else'reset-read')+('-prefix'if c.get('prefix')else'')+('-closed'+str(value)if closed else'')
    asm=out/(name+'.asm');binary=out/(name+'.sector');asm.write_text(text);build(asm,binary);raw=binary.read_bytes();tested,end=struct.unpack_from('<HH',raw,raw.index(b'DEBUG386')+8)
    if not closed:regs[gpr]=value if write else 0
    e=literal(regs,flags=0x8d7,ip=tested if closed else end,retired=len(prep)+len(entry)+(0 if closed else len(body)+1))
    changes={0x7bfe:bytes.fromhex('d708')};debug={str(n):0 for n in(0,1,2,3,6,7)}
    if write and not closed:debug[str(dr)]=value
    if pm:
        gdt=struct.unpack_from('<H',raw,raw.index(b'DEBUG386')+12)[0];changes[gdt+13]=b'\x9b';changes[gdt+21]=b'\x93'
        e.update(cr0=0x11,segments=[16,8,16,16,0,0],limits=[0xffffffff,0xffffffff if bits==32 else 65535,0xffffffff,0xffffffff,65535,65535],attributes=[0xc1,0xc1 if bits==32 else 1,0xc1,0xc1,1,1],tables=[[23,gdt],[1023,0]])
    return name,raw,e,changes,debug


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--first-only',action='store_true');a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    rows=[];d=dict(complete=False,EXE=hashlib.sha256(a.exe.read_bytes()).hexdigest(),cases=rows,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    def build(src,dst):subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    cases=[dict(mode='real',dr=n,write=False)for n in(0,1,2,3,6,7)]
    cases +=[dict(mode=m,dr=n,gpr=g,prefix=bool(g&1))for m in('real','PM16','PM32')for n in(0,1,2,3,6,7)for g in range(8)]
    cases +=[dict(mode=m,dr=n,value=v,closed=True)for m in('real','PM16','PM32')for n,v in((6,0x10000),(7,1),(7,0x2000))]
    cases +=[dict(mode=m,dr=7,value=0xffff0300)for m in('real','PM16','PM32')]
    try:
        for c in(cases[:1]if a.first_only else cases):
            assert time.monotonic()-START<180
            name,raw,want,changes,debug=make(c,build,a.out);cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18));ram=bytearray(cold)
            for at,v in changes.items():ram[at:at+len(v)]=v
            g=run(a.exe.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=10000000)
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,expected_debug=debug,actual_debug=g.get('debug_registers'),report=g['report']);rows.append(row);save()
            if g['state']!=want:(a.out/(name+'-RAM.gz')).write_bytes(gzip.compress(g['effective_RAM'],mtime=0))
            assert g['state']==want and row['RAM_equal'],(name,want,g['state'])
            assert g.get('debug_registers')==debug,(name,'complete declared debug state')
            assert g['native_completed']and g['stop']==(2 if c.get('closed')else 1)and not g['handles']and not g['allocations']and not g['scratch_exists']and not g['pending']and not g['ISR']and not g['shadow']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
        d['complete']=True;print('PASS',len(rows),'literal MOV DR controls',flush=True)
    except BaseException as error:d['error']=repr(error);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
