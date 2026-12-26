"""Cold UART-generated IRQ4 literal frames,not serial-mouse or timing proof.

Original INS8250 THRE interrupt with board OUT2,8259 edge acknowledgement,
and original386 external INT/IRET rules. Guest code creates every edge; no
observer changes CPU,device state or RAM. EOI and UART acknowledgements are
independent. Full CPU/effective8MiB RAM/scratch and cleanup are checked.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct,subprocess
from pathlib import Path
from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from v2_cold_abi import ColdLinkABI
from v2_v86_interrupt_cases import make
from v2_v86_execution_cases import BASE


def vm_cases(a,rows,save):
    """Guest-created IRQ4 at V86 entry,actual guest IDT/TSS and IRETD."""
    def build(src,dst):
        subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    prep=['mov dx,3f9h','mov al,2','out dx,al','mov dx,3fch','mov al,8','out dx,al']
    # Disable the UART source separately from EOI;restore DX without affecting
    # guest FLAGS. Source acknowledgement must not consume a pending timer.
    handler=['push eax','mov eax,12345678h','mov [ss:1100h],eax',
             'mov dx,3f9h','mov al,0','out dx,al','mov dx,7788h',
             'mov al,20h','out 20h,al','pop eax','iretd']
    configs=[('entry',{}),('PG-roundtrip',dict(pg=True,roundtrip=True,handler=handler)),
             ('gate-NP',dict(gate=0x0e,fault=True,stop=4,diag=(11,0x63,0)))]
    for name,settings in configs:
        config=dict(vector=12,gate=0x8e,flags=0x23202,insn='90',prep_extra=prep)|settings
        item=make('UART-'+name,build,a.out,literal,**config)
        n,code,want,changes,extra,meta=item
        raw=bytes.fromhex(code)+b'\x55\xaa';cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18));ram=bytearray(cold)
        if not settings.get('fault'):
            frame=struct.pack('<9I',0x500,0,0x23202,BASE[4],0x2000,0x1111,0x3000,0x4000,0x5000)
            start=0x30000+0xfdc if settings.get('pg')else 0x6fdc
            for i,v in enumerate(frame):changes[start+i]=bytes([v])
            if not settings.get('roundtrip'):want['retired']-=1
            if settings.get('pg')and not settings.get('roundtrip'):changes[0xa000]=struct.pack('<I',7)
        for at,v in changes.items():ram[at:at+len(v)]=v
        struct.pack_into('<H',ram,0x400,0x3f8);eq=struct.unpack_from('<H',ram,0x410)[0];struct.pack_into('<H',ram,0x410,(eq&~0xe00)|0x200)
        cfg=b'RAM_MB=8\r\nCOM1=UART\r\n'
        abi=ColdLinkABI(a.exe.read_bytes(),a.exe.with_name('native.map').read_text(),True)
        g=run(a.exe.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,
              extra_files={'XT386.CFG':cfg},seconds=20,native_guard=16000000,observer=abi.observe)
        expected_stop=4 if settings.get('fault')else 5 if settings.get('roundtrip')else 1
        row=dict(name='VM-'+name,PASS=False,expected=want,actual=g['state'],report=g['report'],PIC=g['PIC8259'],protected_diagnostic=g['protected_diagnostic'],native_completed=g['native_completed'],exit_code=g['exit_code'],expected_stop=expected_stop,stop=g['stop']);rows.append(row);save()
        for k in ('effective_RAM','scratch','screen'):
            if g[k]is not None:(a.out/('VM-'+name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
        assert g['state']==want,(name,g['state'],want)
        diffs=[(hex(i),v,g['effective_RAM'][i])for i,v in enumerate(ram)if v!=g['effective_RAM'][i]]
        assert not diffs,diffs[:24]
        assert g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
        assert g['pending']==0 and g['shadow']==0
        assert g['system']['TR']==meta['TR']
        assert g['ISR']==(0 if settings.get('roundtrip')or settings.get('fault')else 16)
        assert g['PIC8259']['extra_IRR']==(16 if settings.get('fault')else 0)
        # The fixture's explicit terminal0F0B is undefined on the declared
        # later386: after returned NOP it detects #UD at501h,not an old generic
        # unsupported-opcode stop. CPU/frame/RAM expectations are unchanged.
        if settings.get('roundtrip'):assert g['protected_diagnostic']['vector']==6
        if settings.get('fault'):assert (g['protected_diagnostic']['vector'],g['protected_diagnostic']['error'])==(11,0x63)
        assert g['native_completed']and g['exit_code']==(0 if name=='entry'else 2)and g['stop']==expected_stop
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
        assert 'IRQCOUNT=00000000\r\n'in g['report']
        row['PASS']=True;save();print('PASS cold UART IRQ4 fullCPU/RAM VM',name,flush=True)
        row['cold_link_ABI']=abi.report();save()


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only',nargs='+');a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    rows=[];files=[a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py']
    H=lambda v:hashlib.sha256(v).hexdigest();pins={str(f):H(f.read_bytes())for f in files}
    r=dict(complete=False,cases=rows,source_pins=pins,scope=__doc__,bound_seconds=120)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    cases=['EOI-return','no-EOI','masked','IF0','OUT2-off','STI-shadow']
    if a.only==['VM']:cases=[]
    if a.only and a.only!=['VM']:assert all(n in cases for n in a.only);cases=a.only
    try:
        for name in cases:
            assert time.monotonic()-START<115
            active=name in ('EOI-return','no-EOI','STI-shadow');flags=0x47 if name in ('IF0','STI-shadow')else 0x247
            setup=['cli','mov word [30h],handler','mov word [32h],0',
                   'mov dx,3f9h','mov al,2','out dx,al','mov dx,3fch',
                   f'mov al,{0 if name=="OUT2-off"else 8}','out dx,al']
            if name=='masked':setup+=['mov al,10h','out 21h,al']
            setup+=['mov eax,0aabbccddh','mov edx,55667788h',f'push word {flags}','popf']
            if name=='STI-shadow':setup+=['sti']
            handler=['push ax','push dx','mov dx,3fah','in al,dx','mov [500h],al']
            if name!='no-EOI':handler+=['mov al,20h','out 20h,al']
            handler+=['pop dx','pop ax','iret']
            source='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(setup)+ '\nresume:nop\ncli\nhlt\ndone:\ntimes 180h-($-$$) db 0\nhandler:\n'+'\n'.join(handler)+'\ndb "UARTIRQ1"\ndw resume,done,handler\ntimes 510-($-$$) db 0\ndw 0aa55h\n'
            src=a.out/(name+'.asm');dst=a.out/(name+'.sector');src.write_text(source)
            subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
            raw=dst.read_bytes();ip,end,target=struct.unpack_from('<3H',raw,raw.index(b'UARTIRQ1')+8)
            cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),9));ram=bytearray(cold)
            struct.pack_into('<HH',ram,0x30,target,0);struct.pack_into('<H',ram,0x400,0x3f8)
            equipment=struct.unpack_from('<H',ram,0x410)[0];struct.pack_into('<H',ram,0x410,(equipment&~0xe00)|0x200)
            struct.pack_into('<H',ram,0x7bfe,flags)
            if active:
                struct.pack_into('<5H',ram,0x7bf6,0x7788,0xccdd,ip+int(name=='STI-shadow'),0,0x247);ram[0x500]=2
            want=literal([0xaabbccdd,0,0x55667788,0,0x7c00,0,0,0],flags=0x47,ip=end,
                         retired=len(setup)+3+(len(handler)if active else 0))
            cfg=b'RAM_MB=8\r\nCOM1=UART\r\n'
            abi=ColdLinkABI(a.exe.read_bytes(),a.exe.with_name('native.map').read_text(),True)
            g=run(a.exe.read_bytes(),raw+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,
                  extra_files={'XT386.CFG':cfg},seconds=15,native_guard=8000000,observer=abi.observe)
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],report=g['report'],PIC=g['PIC8259'],stop=g['stop']);rows.append(row);save()
            for n in ('effective_RAM','scratch','screen'):
                if g[n]is not None:(a.out/(name+'-'+n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
            assert g['state']==want,(name,g['state'],want)
            assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
            assert g['pending']==0 and g['ISR']==(16 if name=='no-EOI'else 0)and g['shadow']==0
            assert g['PIC8259']['extra_IRR']==(16 if name in ('masked','IF0')else 0)
            assert g['native_completed']and g['stop']==1 and g['exit_code']==0
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
            assert g['extra_files']=={'XT386.CFG':cfg}and 'IRQCOUNT=00000000\r\n'in g['report']
            row['cold_link_ABI']=abi.report();row['PASS']=True;save();print('PASS cold UART IRQ4 fullCPU/RAM',name,flush=True)
        if not a.only or a.only==['VM']:vm_cases(a,rows,save)
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()));save()


if __name__=='__main__':main()
