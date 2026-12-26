"""Cold synthetic outer INT33 -> native callback -> UART guest-port proof.

No physical mouse or Windows-driver claim. The opaque outer state spans two
frames and must survive the actual guest frame allocator until normal cleanup.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,struct,subprocess
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import initial
from test_v2_uart_registers import owned_removable_firmware


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--diagnose',action='store_true')
    p.add_argument('--multi',action='store_true')
    p.add_argument('--policy',action='store_true',help='Offer the same sample through the hosted input policy')
    p.add_argument('--snapshot',action='store_true',help='Check the same delivery after an owned snapshot restore')
    p.add_argument('--hundred-frames',action='store_true',help='Exercise the relocated outer driver with 100 guest frames')
    p.add_argument('--legacy-queue',action='store_true',help='Former edge-queue oracle for pinned old builds')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    assert not a.policy or not a.multi
    assert not a.hundred_frames or not (a.snapshot or a.diagnose)
    result=dict(complete=False,scope=__doc__,bound_seconds=30)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    try:
        src=a.out/'frontend.asm';binary=a.out/'frontend.sector'
        assembly='''bits 16
org 7c00h
cli
xor ax,ax
mov ds,ax
mov es,ax
mov ss,ax
mov sp,7000h
mov dx,3fbh
mov al,80h
out dx,al
mov dx,3f8h
mov al,96
out dx,al
inc dx
xor al,al
out dx,al
mov dx,3fbh
mov al,2
out dx,al
mov dx,3fch
mov al,0bh
out dx,al
mov di,2000h
mov cx,4
again:
mov dx,3fdh
in al,dx
test al,1
jz again
mov dx,3f8h
in al,dx
stosb
loop again
hlt
times 510-($-$$) db 0
dw 0aa55h
'''
        if a.multi and a.legacy_queue:assembly=assembly.replace('mov cx,4','mov cx,10')
        if a.multi and not a.legacy_queue:
            # All three host changes arrive before the guest drains RBR.
            # The new pending tuple keeps motion and the latest buttons.
            assembly=assembly.replace('mov di,2000h','mov bx,4\nhold_again: mov cx,65535\nwait_host: nop\nloop wait_host\ndec bx\njnz hold_again\nmov di,2000h')
        src.write_text(assembly)
        subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(binary)],check=True,timeout=10)
        exe=a.exe.read_bytes();sector=binary.read_bytes();image=sector+bytes(737280-512)
        rom=(ROOT/'tools/roms/machines/glabios/GLABIOS_0.4.0_8X.ROM').read_bytes()
        cold=owned_removable_firmware(initial(sector,rom,9));clock=[0]
        def pit(machine,mapping):clock[0]+=128;return clock[0]
        cfg=b'RAM_MB=8\r\nCOM1=MOUSE\r\nMOUSE_HOST=INT33\r\n'
        debug={}
        if a.diagnose:
            from collections import deque
            from v2_code_map import code_symbols
            from build_v2 import layout
            from unicorn.x86_const import UC_X86_REG_AX,UC_X86_REG_DX,UC_X86_REG_SS,UC_X86_REG_SP
            mapping=code_symbols(a.exe.with_name('native.map').read_text(),layout(exe[32:]))
            faults={v['PC']for n,v in mapping.items()if n.endswith('pm_fault')}
            trail=deque(maxlen=48)
            def observe(u,pc,size,md):
                trail.append(pc)
                if pc in faults:
                    nearest=lambda q:max((v['PC'],n)for n,v in mapping.items()if v['PC']<=q)
                    result.setdefault('faults',[]).append(dict(AX=u.reg_read(UC_X86_REG_AX),DX=u.reg_read(UC_X86_REG_DX),
                        stack=bytes(u.mem_read(u.reg_read(UC_X86_REG_SS)*16+u.reg_read(UC_X86_REG_SP),24)).hex(),
                        trail=[(q,nearest(q))for q in trail]))
            debug['observer']=observe
        events=[(256,5,3,0)]+([(256,0,0,1),(256,0,0,0)]if a.multi else[])
        policy_counts=[]
        def policy(_machine,count):
            if count<256 or policy_counts:return None
            policy_counts.append(count)
            return 5,3,0
        expected=bytes([0x4d,0x40,5,3])+ (bytes([0x60,0,0,0x40,0,0])if a.multi and a.legacy_queue else b'')
        def execute(resume=None):
            clock[0]=0
            policy_counts.clear()
            options=debug.copy()
            if a.hundred_frames:
                def check_driver(machine,*_):
                    offset,segment = struct.unpack('<HH',machine.mem_read(0xcc,4))
                    assert offset == 0 and 0x90000 < segment*16 <= 0xa0000-512
                    result['driver_segment'] = segment
                options.update(compact_outer_layout=True,outer_frame_paragraphs=103*256,
                               profile_budget=True,observer=check_driver,observer_points=('start',))
            if a.snapshot:
                from v2_hosted_snapshot import HostedSnapshots
                def save_driver():
                    return dict(clock=clock[:], policy_counts=policy_counts[:])
                def load_driver(state):
                    clock[:]=state["clock"]
                    policy_counts[:]=state["policy_counts"]
                options.update(debug_snapshots=HostedSnapshots(a.out, resume=resume, save_driver=save_driver,
                                                               load_driver=load_driver),
                               snapshot_retired=257 if resume is None else None)
            return run(exe,image,initial_RAM=cold,host_pit_clock=pit,host_mouse_events=policy if a.policy else events,
                       extra_files={'XT386.CFG':cfg},seconds=max(.1,30-(time.monotonic()-START)),
                       native_guard=32000000,**options)
        got=execute()
        if a.snapshot:
            saved=a.out/'retired-257.xtstate'
            resumed=execute(saved)
            domains=("state","effective_RAM","scratch","screen","outer_mouse","stop","exit_code",
                     "handles","allocations","scratch_exists","INT24_restored","INT09_restored")
            result["snapshot_domains"]={key: got[key]==resumed[key] for key in domains}
            assert all(result["snapshot_domains"].values()),result["snapshot_domains"]
        result.update(EXE_SHA256=hashlib.sha256(exe).hexdigest(),image_SHA256=hashlib.sha256(image).hexdigest(),
                      actual={k:v for k,v in got.items()if k not in('effective_RAM','scratch','screen','foreign_file','extra_files')},
                      received=list(got['effective_RAM'][0x2000:0x2000+len(expected)]),
                      policy_counts=policy_counts)
        save()
        assert got['native_completed'] and got['stop']==1 and got['exit_code']==0
        assert got['effective_RAM'][0x2000:0x2000+len(expected)]==expected,result['received']
        mouse=got['outer_mouse']
        assert len(mouse['events'])==len(events) and not mouse['remaining'] and mouse['state_saved'] and mouse['state_restored']
        if a.policy:
            assert len(policy_counts)==1 and mouse['events'][0]['offered_at']==policy_counts[0]>=256
        assert not mouse['callback_active'] and not mouse['callback_registered']
        assert mouse['calls']==[0x15,0x16,0,2,0xb,3,0x14,0x14,0x17]
        assert not got['handles'] and not got['allocations'] and not got['scratch_exists']
        assert got['INT24_restored'] and got['INT09_restored'] and got['input_unchanged']
        assert got['readonly_files_unchanged']=={'XT386.CFG':True}
        result['complete']=True;print('PASS cold INT33 callback/serial bytes/opaque-state restore/cleanup',flush=True)
    except BaseException as e:result['error']=repr(e);raise
    finally:result['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
