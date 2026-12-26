"""Literal stored debug state across a confirmed host-menu guest reset.

The cold guest checks all six admitted DRs before seeding them each boot.
The existing write-through disk counter proves two boots. A read-only native
observer records initial state. Public keyboard inputs request the menu reset.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess,importlib.util
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_bios_post import initial
from test_v2_guest_reset import confirm_menu_reset


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--pic',action='store_true',help='Check post-reset PIC defaults then reprogram both banks each boot')
    p.add_argument('--pit',action='store_true',help='Leave a real partial PIT programming sequence before CAD and verify fresh timer state in both boots')
    p.add_argument('--diagnostic-harness',type=Path,help='Explicit sparse existing outer-harness overlay for new clock pins')
    a=p.parse_args();a.out.mkdir(exist_ok=False)
    runner=run
    if a.diagnostic_harness:
        h=a.diagnostic_harness.resolve();assert h.is_relative_to(ROOT)
        spec=importlib.util.spec_from_file_location('reset_pit_outer',h);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);runner=module.run
    values={n:0xe00f if n==6 else 0x300 if n==7 else 0xdead0000+n for n in(0,1,2,3,6,7)}
    prefix=['cli']+[s for n in values for s in(f'mov eax,dr{n}','test eax,eax','jnz bad')]+[s for n,v in values.items()for s in(f'mov eax,{v}',f'mov dr{n},eax')]+['push word 2','popf']
    if a.pic:
        pic=['in al,21h','cmp al,0','jnz bad','in al,0a1h','cmp al,0ffh','jnz bad']
        pic +=[s for port,value in((0x20,0x11),(0x21,0x50),(0x21,4),(0x21,1),(0xa0,0x11),(0xa1,0x58),(0xa1,2),(0xa1,1))for s in(f'mov al,{value}',f'out {port},al')]
        prefix=prefix[:-2]+pic+prefix[-2:]
    if a.pit:prefix=prefix[:-2]+['mov al,34h','out 43h,al','mov al,4','out 40h,al']+prefix[-2:]
    old=bytes.fromhex('fab80102b90100ba8000bb0090cd13ff060090b80103cd13833e0090027403fbebfdf4')
    src=a.out/'reset.asm';dst=a.out/'reset.sector'
    src.write_text('bits 16\norg 7c00h\n'+'\n'.join(prefix)+'\nbody:db '+','.join(str(n)for n in old)+'\nbad:mov eax,0bad0001h\nhlt\ndb "DRRESET1"\ndw body\ntimes 510-($-$$)db 0\ndw 0aa55h\n')
    subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    raw=dst.read_bytes();body=struct.unpack_from('<H',raw,raw.index(b'DRRESET1')+8)[0];image=raw+bytes(737280-512);disk=bytes(1048576)
    cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),9));cold[0x475]=1;ram=bytearray(cold);ram[0x9000:0x9002]=b'\x02\0'
    ram[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')  # reset firmware INT 68h
    struct.pack_into('<6H',ram,0x7bf4,2,1,0,body+0x18,0,2)
    want=literal([1,1,128,0x9000,0x7c00,0,0,0],flags=0x46,ip=body+len(old),retired=36+len(prefix))
    cfg=b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n';exe=a.exe.read_bytes();payload=exe[32:];at=struct.unpack_from('<H',payload,payload.index(b'V2DB0001')+8)[0]
    epochs=[]
    timer_epochs=[]
    def observe(u,pc,size,m):
        data=0x10100+m['data_file_offset'];b=bytes(u.mem_read(data+m['arch'],142))
        if pc!=m['step']or struct.unpack_from('<I',b,128)[0]!=0x7c00 or struct.unpack_from('<I',b,136)[0]:return
        epochs.append({str(n):int.from_bytes(u.mem_read(data+at+n*4,4),'little')for n in values})
        if a.pit:
            ns=('mode','reload','phase','OUT','enabled','load_wait','reload_pending','next_reload','access','write_phase','read_phase','latched','latch_phase','latch_value','active','source_valid','source_reason','source_ambiguities','last_edges','source_tick','source_phase')
            widths=(1,2,2,1,1,1,1,2,1,1,1,1,1,2,1,1,1,2,4,4,2)
            ats=struct.unpack_from('<21H',payload,payload.index(b'V2PT0001')+8)
            timer_epochs.append({n:int.from_bytes(u.mem_read(data+off,w),'little')for n,off,w in zip(ns,ats,widths)})
    d=dict(complete=False,EXE=hashlib.sha256(exe).hexdigest(),expected=want,initial_debug_epochs=epochs,initial_timer_epochs=timer_epochs)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    try:
        g=runner(exe,image,initial_RAM=cold,host_clock=lambda:0,seconds=20,native_guard=16000000,extra_files={'XT386.CFG':cfg,'FIXED.IMG':disk},writable_files=('FIXED.IMG',),outer_irq9_packets=((1,1,12),),keyboard_policy=confirm_menu_reset,observer=observe,observer_points=('step',),**(dict(host_pit_clock=lambda u,m:100*65536)if a.pit else{}))
        d.update(actual=g['state'],RAM_equal=g['effective_RAM']==ram,final_debug=g['debug_registers'],report=g['report']);save()
        assert len(epochs)==2 and all(r=={str(n):0 for n in values}for r in epochs),epochs
        if a.pit:
            zero={n:0 for n in timer_epochs[0]};zero.update(mode=3,OUT=1,enabled=1,access=3)
            assert len(timer_epochs)==2 and timer_epochs==[zero,zero],timer_epochs
            assert all(g['PIT8253'][k]==v for k,v in dict(mode=2,enabled=0,write_phase=1,active=1,source_valid=1).items())
            assert g['postBIOS_control']['PIT0_low']==4
        assert g['state']==want and d['RAM_equal'],(want,g['state'],[(hex(i),ram[i],g['effective_RAM'][i])for i in range(len(ram))if ram[i]!=g['effective_RAM'][i]][:20])
        assert g['debug_registers']=={str(n):v for n,v in values.items()}
        if a.pic:
            assert all(g['PIC8259'][k]==v for k,v in dict(vector0=0x50,vector1=0x58,phase0=0,phase1=0,mask0=0,mask1=0).items())
        assert g['extra_files']=={'XT386.CFG':cfg,'FIXED.IMG':b'\x02\0'+disk[2:]}
        assert g['native_completed']and g['exit_code']==0 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
        assert len(g['outer_IRQ09_events'])==1 and not g['outer_IRQ09_remaining']and g['outer_IRQ09_active']is None
        d['complete']=True;print('PASS two actual guest-reset debug epochs/fullCPU/fullRAM/disk/cleanup',flush=True)
    except BaseException as e:d['error']=repr(e);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
