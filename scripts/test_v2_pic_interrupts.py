"""Cold real and V86 IRQ0 remapping with literal fullCPU/fullRAM frames.

Only ordinary outer clock replies produce the pending IRQ. No pending bit,
guest frame,IRQ acknowledgement or guest state is injected by this script.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess,importlib.util
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_v86_interrupt_cases import make as vm_make
from v2_v86_execution_cases import BASE
from v2_harness import run


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--pit',action='store_true',help='Program virtual PIT0,then produce its real IRQ edge from declared outer clock pins')
    p.add_argument('--firmware-debug-vector', action='store_true', help='Expect the owned INT 68h firmware vector')
    p.add_argument('--diagnostic-harness',type=Path,help='Explicit existing outer-harness sparse overlay,not a guest CPU implementation')
    a=p.parse_args();a.out.mkdir(exist_ok=False);rows=[];d=dict(complete=False,EXE=hashlib.sha256(a.exe.read_bytes()).hexdigest(),cases=rows,scope=__doc__)
    runner=run
    if a.diagnostic_harness:
        h=a.diagnostic_harness.resolve();assert h.is_relative_to(ROOT)
        spec=importlib.util.spec_from_file_location('pic_pit_outer',h);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);runner=module.run
        d['diagnostic_harness_SHA256']=hashlib.sha256(h.read_bytes()).hexdigest()
    pit_ops=['mov al,34h','out 43h,al','mov al,0','out 40h,al','mov al,0','out 40h,al']if a.pit else[]
    d['PIT_programming']=bool(a.pit)
    d['firmware_debug_vector'] = a.firmware_debug_vector
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    def build(src,dst):subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    configs=[]
    prep=['cli','mov word [140h],handler','mov word [142h],0','mov al,13h','out 20h,al','mov al,50h','out 21h,al','mov al,1','out 21h,al','mov al,0feh','out 21h,al','sti','mov cx,600']
    prep[-2:-2]=pit_ops
    src=a.out/'real-remap.asm';dst=a.out/'real-remap.sector';src.write_text('bits16\norg 7c00h\n'.replace('bits16','bits 16')+'\n'.join(prep)+'\nagain:nop\nloop again\ncli\nhlt\nend:\nhandler:inc word [2000h]\nmov al,20h\nout 20h,al\niret\ndb "IRQREMAP"\ndw again,end,handler\ntimes 510-($-$$)db 0\ndw 0aa55h\n');build(src,dst);raw=dst.read_bytes();again,end,target=struct.unpack_from('<3H',raw,raw.index(b'IRQREMAP')+8)
    want=literal([0x20,0,0,0,0x7c00,0,0,0],flags=2,ip=end,retired=1219+len(pit_ops))
    changes={0x140:struct.pack('<HH',target,0),0x2000:b'\x01\0',0x7bfa:struct.pack('<3H',again+1,0,0x202)}
    configs.append(('real-IRQ50-return',raw,want,changes,1))
    for pg in(False,True):
        handler=['push eax','mov eax,12345678h','mov [ss:1100h],eax','mov al,20h','out 20h,al','pop eax','iretd']
        n,code,e,ch,extra,m=vm_make('remapped-clock-'+str(pg),build,a.out,literal,vector=0x50,idt_limit=0x287,gate=0x8e,flags=0x23202,insn='b95802e2fe0fac',roundtrip=True,handler=handler,pg=pg,prep_extra=['mov al,13h','out 20h,al','mov al,50h','out 21h,al','mov al,1','out 21h,al']+pit_ops)
        e['registers'][1]&=0xffff0000;e['EIP']=0x505;e['retired']=m['entry_retired']+1+600+7
        frame=struct.pack('<9I',0x503,0,0x23202,BASE[4],0x2000,0x1111,0x3000,0x4000,0x5000)
        for i,v in enumerate(frame):
            at=0x6fdc+i;pa=(0x30000|(at&4095))if pg else at;ch[pa]=bytes([v])
        configs.append((n,bytes.fromhex(code)+b'\x55\xaa',e,ch,2))
    try:
        for name,raw,want,changes,stop in configs:
            assert time.monotonic()-START<120
            cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18));ram=bytearray(cold)
            if a.firmware_debug_vector:
                ram[0x1a0:0x1a4] = bytes.fromhex('80ff00f0')
            for at,v in changes.items():ram[at:at+len(v)]=v
            calls=[0]
            def clock():calls[0]+=1;return int(calls[0]>=3)
            def pit_clock(u,md):
                count=int.from_bytes(u.mem_read(0x10100+md['data_file_offset']+md['arch']+136,4),'little')
                return 65537 if count>=256 else 0
            g=runner(a.exe.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,host_clock=clock,seconds=15,native_guard=32000000,**(dict(host_pit_clock=pit_clock)if a.pit else{}))
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,report=g['report'],PIC=g['PIC8259'],clock_reads=calls[0]);rows.append(row);save()
            assert g['state']==want,(name,want,g['state'])
            assert row['RAM_equal'],(name,[(hex(i),ram[i],g['effective_RAM'][i])for i in range(len(ram))if ram[i]!=g['effective_RAM'][i]][:24])
            assert g['scratch']==bytes(8388608),'All accessed pages fit;no completed raw backing spill'
            assert 'IRQCOUNT=00000001\r\n'in g['report']and g['pending']==g['ISR']==g['shadow']==0
            assert g['PIC8259']['vector0']==0x50
            assert g['native_completed']and g['exit_code']==(0 if stop==1 else 2)and g['stop']==stop and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
        d['complete']=True;print('PASS3 cold remapped IRQ0/handler/EOI/IRET fullCPU/full8MiB RAM controls',flush=True)
    except BaseException as error:d['error']=repr(error);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
