"""Literal owned-firmware to ORIGINAL adapter-ROM handoff,not a VGA BIOS model.

The tiny synthetic ROM checks the routing/stack/ROM map only. Windows and the
manufacturer BIOS must execute separately; this fixture cannot prove them.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,gzip
from pathlib import Path
from v2_harness import run
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from test_v2_core import literal


def main():
    p=argparse.ArgumentParser()
    for name in('exe','rom','out'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--mode-family',action='store_true',help='Adapter decides nonlegacy BIOS00 modes;not an emulated mode-validity table')
    p.add_argument('--graphics-routing',action='store_true',help='Real guest GC6 write then mode3 call must reach the adapter too')
    p.add_argument('--adapter-continuation',action='store_true',help='A ROM handoff binds following BIOS calls even without a hardware graphics write')
    p.add_argument('--palette-entry',action='store_true',help='Exercise first-call BIOS 0Bh through the validated adapter entry')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir(parents=True)
    rows=[];record=dict(complete=False,cases=rows,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    try:
        calls=[(0x12,False),(0x1130,False),(0x1130,True)]
        if a.mode_family:calls=[(n,False)for n in(0x10,0,1,2,4,5,6,7,0xd,0xe,0xf,0x11,0x13,0x83,0x90,0xff)]+calls
        if a.graphics_routing or a.adapter_continuation:calls=[(0x10,False)]
        if a.palette_entry:calls=[(0x0b40,False)]
        (a.out/'executing-test.py').write_bytes(Path(__file__).read_bytes())
        for call,wrapper in calls:
            # A literal CS store must be ignored,not write the real card ROM
            # or a RAM shadow. Real guest IRET consumes the original INT10
            # frame;no handler or frame is injected into guest state.
            adapter=bytearray(4096);adapter[:3]=bytes.fromhex('55aa08')
            handler=bytes.fromhex('2ec606100090c7060030efbecf')
            if a.graphics_routing:handler=bytes.fromhex('5052bace03b006ee42b001ee5a58')+handler
            adapter[16:16+len(handler)]=handler
            if wrapper:
                adapter[16:19]=bytes.fromhex('cd6dcf')
                adapter[32:32+len(handler)]=handler
            adapter[-1]=(-sum(adapter))&255
            code=b'\xfa\xb8'+call.to_bytes(2,'little')+b'\xcd\x10\xf4'
            if a.graphics_routing or a.adapter_continuation:code=bytes.fromhex('fab81000cd10b80300cd10f4')
            sector=code.ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),18))
            want=literal([call,0,0,0,0x7c00,0,0,0],ip=0x7c07,retired=11 if wrapper else 9)
            ram=bytearray(cold);ram[0xc0000:0xc1000]=adapter;ram[0x3000:0x3002]=b'\xef\xbe';ram[0x7bfa:0x7c00]=bytes.fromhex('067c00000200')
            # Cold firmware installs the default debug interrupt entry.
            ram[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')
            extra={}
            if a.adapter_continuation:
                want=literal([3,0,0,0,0x7c00,0,0,0],ip=0x7c0c,retired=16)
                ram[0x7bfa:0x7c00]=bytes.fromhex('0b7c00000200')
            if a.graphics_routing:
                want=literal([3,0,0,0,0x7c00,0,0,0],ip=0x7c0c,retired=36)
                ram[0x7bf6:0x7c00]=bytes.fromhex('000003000b7c00000200')
                index=[0];events=[]
                def video_in(port,size):
                    assert(port,size)==(0x3ce,1);events.append(['IN',port,index[0]]);return index[0]
                def video_out(port,size,value):
                    assert size==1 and port in(0x3ce,0x3cf);events.append(['OUT',port,value])
                    if port==0x3ce:index[0]=value
                    else:assert index[0]==6 and value==1
                extra.update(host_video_input=video_in,host_video_output=video_out)
            if wrapper:
                extra['host_video_vectors']={0x6d:(0xc000,32)}
                ram[0x1b4:0x1b8]=bytes.fromhex('200000c0')
                ram[0x7bf4:0x7bfa]=bytes.fromhex('120000c00202')
            g=run(a.exe.read_bytes(),sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,host_video_rom=bytes(adapter),host_video_entry=(0xc000,16),seconds=10,native_guard=8000000,**extra)
            row=dict(name=f'ROM-handoff-{call:04X}-wrapper{wrapper}',PASS=False,expected=want,actual=g['state'],report=g['report']);rows.append(row);save()
            for label,value in(('expected',ram),('effective',g['effective_RAM']),('backing',g['scratch']),('screen',g['screen'])):
                if value is not None:(a.out/(row['name']+'-'+label+'.gz')).write_bytes(gzip.compress(value,mtime=0))
            assert g['state']==want,(want,g['state'])
            assert g['effective_RAM']==ram,'ROM,frame,marker or other RAM differs'
            if a.graphics_routing:assert events==[['OUT',0x3ce,6],['OUT',0x3cf,1],['IN',0x3ce,6]]*2,events
            assert g['native_completed']and g['stop']==1 and not g['pending']and not g['ISR']and not g['shadow']
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
        for kind in ('bad-checksum','entry-outside','no-ROM'):
            adapter=bytearray(4096);adapter[:3]=bytes.fromhex('55aa08');adapter[-1]=(-sum(adapter))&255
            if kind=='bad-checksum':adapter[32]^=1
            code=bytes.fromhex('fab81200cd10f4');sector=code.ljust(510,b'\0')+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),18));ram=bytearray(cold)
            ram[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')
            kw={}if kind=='no-ROM'else dict(host_video_rom=bytes(adapter),host_video_entry=(0xc800,16)if kind=='entry-outside'else(0xc000,16))
            if kw:ram[0xc0000:0xc1000]=adapter
            ram[0x7bfa:0x7c00]=bytes.fromhex('067c00000200')
            want=literal([0x12,0,0,0,0x7bfa,0,0,0],flags=0x202,ip=0xfe21,retired=4)
            want['segments'][1]=0xf000;want['bases'][1]=0xf0000
            g=run(a.exe.read_bytes(),sector+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=8000000,**kw)
            row=dict(name=kind,PASS=False,expected=want,actual=g['state'],report=g['report']);rows.append(row);save()
            assert g['state']==want,(kind,want,g['state'])
            assert g['effective_RAM']==ram and g['stop']==2 and g['native_completed']
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
        record['complete']=True;print('PASS literal original-ROM handoff/CS-write-ignore/frame/IRET controls',flush=True)
    except BaseException as error:record['error']=repr(error);raise
    finally:record['seconds']=time.monotonic()-START;record['EXE_SHA256']=hashlib.sha256(a.exe.read_bytes()).hexdigest();save()


if __name__=='__main__':main()
