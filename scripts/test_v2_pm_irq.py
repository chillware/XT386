"""Cold literal CPL0 external IRQ frames and real guest EOI/IRET,not guest patches.

A single outer BIOS clock advance creates the PIC edge. No guest pending bit,
CPU state or frame is injected. Original386 INT9.5 and retained IRQ/RF contract.
"""
import time
START=time.monotonic()
import argparse,json,struct,hashlib,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--uart',action='store_true',help='Original8250 creates IRQ4;literal IRQ0 controls remain unchanged')
    p.add_argument('--no-eoi',action='store_true');p.add_argument('--closed-pagefault',action='store_true',help='Explicit existing paging frontier,NOT architecturalPF delivery PASS');p.add_argument('--pagefault',action='store_true');p.add_argument('--providers',action='store_true');p.add_argument('--paging',action='store_true');p.add_argument('--negative',action='store_true');p.add_argument('--first-only',action='store_true');a=p.parse_args();a.out.mkdir(exist_ok=False)
    pins={str(q):hashlib.sha256(q.read_bytes()).hexdigest()for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py')}
    d=dict(complete=False,cases=[],source_pins=pins,scope=__doc__,bound_seconds=120)
    if a.uart:d.update(source='Guest INS8250 THRE/OUT2 creates IRQ4;host BIOS clock remains0. No injected edge,CPU or frame.',UART=True)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    configs=[(bits,big,gate,sp)for bits in(16,32)for big in(False,True)for gate in(16,32)for sp in((0x17000,0x17002)if big else(0x12347000,))]
    if a.no_eoi:configs=[(32,True,32,0x17002,'noEOI')]
    if a.pagefault or a.closed_pagefault:configs=[(32,True,32,0x17002,'PTE-NP')]
    if a.providers:configs=[(32,True,32,0x17000,k)for k in('provider-error','provider-short')]
    if a.paging:configs=[(bits,True,gate,0x17002,k)for bits in(16,32)for gate in(16,32)for k in('PG',)]+[(32,True,32,0x17002,'RO')]
    if a.negative:configs=[(32,True,32,0x17000,k)for k in('IDTlimit','NP','invalid-type','task-gate','null-CS','data-CS','NP-CS','DPL-CS','target-limit','frame-alias','trap','DPL3gate')]
    if a.first_only:configs=configs[:1]
    try:
        for config in configs:
            bits,big,gate,sp=config[:4];fault=config[4]if len(config)>4 else''
            provider=fault.startswith('provider-')
            pg=fault in('PG','RO','PTE-NP')
            bad=bool(fault and fault not in('trap','DPL3gate','PG','RO','noEOI'))
            if fault=='frame-alias':sp=0x7d74
            limit=0x27f if fault=='IDTlimit'else 0x287
            attr=0x8e00 if gate==32 else 0x8600
            attr={'NP':0x0e00,'invalid-type':0x8900,'task-gate':0x8500,'trap':0x8f00,'DPL3gate':0xee00}.get(fault,attr)
            selector=0 if fault=='null-CS'else 0x18
            assert time.monotonic()-START<115
            name=f'PM{bits}-SS{32 if big else 16}-gate{gate}-{sp:x}'+('-'+fault if fault else'')+('-closed'if a.closed_pagefault else'')
            asm=a.out/(name+'.asm');sector=a.out/(name+'.sector')
            before=['cli','lgdt [7d40h]','lidt [7d46h]','mov word [6280h],handler',f'mov word [6282h],{selector}',f'mov word [6284h],{attr}','mov word [6286h],0','mov al,13h','out 20h,al','mov al,50h','out 21h,al','mov al,1','out 21h,al','mov al,0feh','out 21h,al','mov eax,11h','mov cr0,eax','jmp 8:entry']
            if a.uart:
                # IRQ4 at vector54h,not IRQ0/vector50h. These constants and
                # expected frame bytes precede CPU delivery admission.
                limit=0x29f if fault=='IDTlimit'else 0x2a7
                before=[s.replace('628','62a').replace('0feh','0efh')for s in before]
                before[-3:-3]=['mov dx,3f9h','mov al,2','out dx,al','mov dx,3fch','mov al,8','out dx,al']
            pgextra=0
            if pg:
                pt=['mov di,0a000h','mov cx,256','mov eax,3','ptfill:mov [di],eax','add eax,4096','add di,4','loop ptfill','mov dword [9000h],0a003h','mov dword [0a058h],31003h','mov dword [0a05ch],50003h','mov eax,9000h','mov cr3,eax']
                if fault=='RO':pt[-2:-2]=['mov dword [0a058h],31001h','mov dword [0a05ch],50001h']
                at=before.index('mov eax,11h');before[at:at]=pt;before[before.index('mov eax,11h')]='mov eax,80000011h';pgextra=4*255
            regs=[0x12345678,0,0x55667788,0x99aabbcc,sp,0x11223344,0xaabbccdd,0x88776655]
            entry=['mov ax,10h','mov ss,ax','mov ds,ax','mov es,ax']+[f'mov {n},{v}'for n,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]+['push dword 2','popfd','mov cx,400']
            if fault=='PTE-NP':entry[-1:-1]=['mov dword [0a05ch],0','mov eax,9000h','mov cr3,eax',f'mov eax,{regs[0]}']
            if provider:entry[-1:-1]=[f'mov byte [{at}],5ah'for at in(0x20000,0x21000,0x22000,0x23000)]
            body=['again:loop again','sti','nop','stop:cli','hlt','done:']
            handler=['inc dword [2000h]','push eax','mov al,20h','out 20h,al','pop eax','iretd'if gate==32 else'iretw']
            if a.uart:handler[2:2]=['mov dx,3f9h','mov al,0','out dx,al','mov dx,7788h']
            if a.no_eoi:handler=[handler[0],handler[-1]]
            code='bits 16\norg 7c00h\n'+'\n'.join(before)+'\nentry:\nbits '+str(bits)+'\n'+'\n'.join(entry+body)+'\ntimes 140h-($-$$) db 0\ndw 1fh\ndd 7d50h\ndw 287h\ndd 6000h\ntimes 150h-($-$$) db 0\ndq 0\n'
            cs=f'db 0ffh,0ffh,0,0,0,9ah,{0xcf if bits==32 else 0},0\n'
            ds=f'db 0ffh,0ffh,0,0,0,92h,{0xcf if big else 0},0\n'
            target_cs=cs
            if fault=='data-CS':target_cs=cs.replace('9ah','92h')
            if fault=='NP-CS':target_cs=cs.replace('9ah','1ah')
            if fault=='DPL-CS':target_cs=cs.replace('9ah','0fah')
            if fault=='target-limit':target_cs='db 0,1,0,0,0,9ah,40h,0\n'
            code=code.replace('dw 287h',f'dw {limit}')
            code+=cs+ds+target_cs+'times 180h-($-$$) db 0\nhandler:\n'+'\n'.join(handler)+'\ndb "PMIRQ001"\ndw stop,done,handler\ntimes 510-($-$$) db 0\ndw 0aa55h\n'
            asm.write_text(code);r=subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(asm),'-o',str(sector)],capture_output=True,timeout=10)
            assert r.returncode==0,(name,r.stderr.decode());raw=sector.read_bytes();stop,end,target=struct.unpack_from('<3H',raw,raw.index(b'PMIRQ001')+8)
            cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18));ram=bytearray(cold)
            ram[0x6280:0x6288]=struct.pack('<HHHH',target,selector,attr,0)
            if a.uart:
                ram[0x6280:0x6288]=cold[0x6280:0x6288]
                ram[0x62a0:0x62a8]=struct.pack('<HHHH',target,selector,attr,0)
                struct.pack_into('<H',ram,0x400,0x3f8)
                eq=struct.unpack_from('<H',ram,0x410)[0];struct.pack_into('<H',ram,0x410,(eq&~0xe00)|0x200)
            ram[0x7d5d]=0x9b
            if not bad:ram[0x7d6d]=0x9b;ram[0x2000:0x2004]=struct.pack('<I',1)
            ram[0x7d65]=0x93
            if provider:
                for at in(0x20000,0x21000,0x22000,0x23000):ram[at]=0x5a
            pointer=sp if big else sp&65535;width=gate//8;frame=struct.pack('<3I'if gate==32 else'<3H',stop,8,0x202)
            if bad:ram[pointer-4:pointer]=struct.pack('<I',2)
            else:
                ram[pointer-width*3:pointer]=frame
                if not a.no_eoi:ram[pointer-width*3-4:pointer-width*3]=struct.pack('<I',regs[0])
            want=literal(regs,2,end,len(before)+len(entry)+400+4+len(handler)+pgextra)
            if bad:want.update(EFLAGS=0x202,EIP=stop,retired=len(before)+len(entry)+400+2+pgextra)
            want.update(segments=[0x10,8,0x10,0x10,0,0],bases=[0]*6,limits=[0xffffffff if big else 65535,0xffffffff if bits==32 else 65535,0xffffffff if big else 65535,0xffffffff if big else 65535,65535,65535],access=[0x93,0x9b,0x93,0x93,0x93,0x93],attributes=[0xc1 if big else 1,0xc1 if bits==32 else 1,0xc1 if big else 1,0xc1 if big else 1,1,1],tables=[[0x1f,0x7d50],[limit,0x6000]],cr0=0x11)
            calls=[0]
            def clock():calls[0]+=1;return 0 if a.uart else int(calls[0]>=3)
            if pg:
                for page in range(256):
                    pa={0x16:0x31000,0x17:0x50000}.get(page,page*4096)
                    val=pa|(1 if fault=='RO'and page in(0x16,0x17)else 3)
                    if page in((7,0xa,0x16)if fault=='PTE-NP'else(2,7,0x16,0x17)):val|=0x60
                    if fault=='PTE-NP'and page==0x17:val=0
                    if page==6:val|=0x20
                    ram[0xa000+page*4:0xa004+page*4]=struct.pack('<I',val)
                ram[0x9000:0x9004]=struct.pack('<I',0xa023)
                for va in range(pointer-width*3-4,pointer):
                    pa=({0x16:0x31000,0x17:0x50000}[va>>12])+(va&4095);ram[pa]=ram[va];ram[va]=cold[va]
                want.update(cr0=0x80000011,cr3=0x9000)
                if fault=='PTE-NP':want['cr2']=0 if a.closed_pagefault else 0x17000
            g=run(a.exe.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,host_clock=clock,seconds=15,native_guard=32000000,**(dict(extra_files={'XT386.CFG':b'RAM_MB=8\r\nCOM1=UART\r\n'})if a.uart else{}),**(dict(outer_frame_paragraphs=1024,fail=dict(operation='read',position=0x6000,partial=4,error=5 if fault=='provider-error'else None))if provider else{}))
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,report=g['report'],pending=g['pending'],ISR=g['ISR'],shadow=g['shadow'],paging=g['paging'],protected_diagnostic=g['protected_diagnostic']);d['cases'].append(row);save()
            assert g['state']==want,(name,want,g['state'])
            assert row['RAM_equal'],[(hex(i),ram[i],g['effective_RAM'][i])for i in range(len(ram))if ram[i]!=g['effective_RAM'][i]][:24]
            assert g['pending']==(0 if a.uart else int(bad))and g['ISR']==(16 if a.uart and a.no_eoi else int(a.no_eoi))and g['shadow']==0
            if not provider:assert g['scratch']==bytes(8388608)
            else:
                assert len(g['provider_failures'])==1
                fail=g['provider_failures'][0]
                assert all(fail[k]==v for k,v in dict(operation='read',position=0x6000,actual_partial_bytes=4,error=5 if fault=='provider-error'else None).items()),fail
                at=0x62a0 if a.uart else 0x6280
                assert g['scratch'][at:at+8]==struct.pack('<HHHH',target,selector,attr,0)
                assert g['scratch'][0x16ffc:0x17000]==struct.pack('<I',2)
                for at in(0x20000,0x21000,0x22000):assert g['scratch'][at]==0x5a
                row['provider_failure']=fail
            assert ('IRQCOUNT=00000000\r\n'if bad or a.uart else'IRQCOUNT=00000001\r\n')in g['report']and g['GP_delivery']['count']==0
            if a.uart:assert g['PIC8259']['extra_IRR']==(16 if bad else 0)and g['extra_files']=={'XT386.CFG':b'RAM_MB=8\r\nCOM1=UART\r\n'}
            if bad:
                want_diag={'PTE-NP':(65535,0)if a.closed_pagefault else(14,2),'IDTlimit':(13,0x283),'NP':(11,0x283),'invalid-type':(13,0x283),'null-CS':(13,0),'data-CS':(13,0x18),'NP-CS':(11,0x18),'DPL-CS':(13,0x18),'target-limit':(13,0)}.get(fault,(65535,0))
                if a.uart and want_diag[1]==0x283:want_diag=(want_diag[0],0x2a3)
                assert (g['protected_diagnostic']['vector'],g['protected_diagnostic']['error'])==want_diag,(fault,g['protected_diagnostic'])
            assert g['native_completed']and g['exit_code']==(1 if provider else 2 if bad else 0)and g['stop']==(3 if provider else 4 if bad else 1) and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
            row['PASS']=True;save()
        d['complete']=True;d['closed_nonpresent_scope']=a.closed_pagefault;print('PASS',len(d['cases']),'literal protected IRQ/handler/EOI/IRET fullCPU/fullRAM controls')
    except BaseException as e:d['error']=repr(e);raise
    finally:d.update(seconds=time.monotonic()-START,source_bookends=all(hashlib.sha256(Path(k).read_bytes()).hexdigest()==v for k,v in pins.items()));save()


if __name__=='__main__':main()
