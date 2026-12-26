"""Cold literal guest reset through the native host IRQ9 or guest firmware.

Public outer keyboard pins request a confirmed menu reset; no guest CPU/RAM/input variable is
patched. The guest increments a write-through disk sector on each boot and
halts only on boot2. Full post-reset CPU/RAM and exact disk bytes are literals.
This is a hosted integration,not a physical or86Box keyboard witness.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,gzip,re
from contextlib import ExitStack
from mmap import mmap
from pathlib import Path
from v2_harness import run
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_bios_post import initial

def confirm_menu_reset(machine, _layout):
    text=bytes(machine.mem_read(0xb8000,4000))[::2]
    if b'Reset the guest?' in text:
        return (0x1579,)
    if b'3 Reset guest' in text:
        return (0x0433,)
    return ()

def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    variant=p.add_mutually_exclusive_group()
    variant.add_argument('--video-binding',action='store_true',help='Actual adapter service on boot1;read-only check of backend binding across guestCAD reset')
    variant.add_argument('--cmos-memory',action='store_true',help='Write CMOS expansion configuration on boot1 and read it after guest reset')
    variant.add_argument('--cmos-diagnostic',action='store_true',help='Write CMOS diagnostic RAM on boot1 and read it after guest reset')
    variant.add_argument('--warm-firmware',action='store_true',help='Enter the owned BIOS reset vector with the IBM warm-boot flag')
    variant.add_argument('--warm-firmware-invalid-marker',action='store_true',help='Verify a different BDA word cannot request a warm reset')
    variant.add_argument('--cold-firmware',action='store_true',help='Boot through the owned ROM reset vector with an explicit zero boot word')
    variant.add_argument('--cold-firmware-altered-entry',action='store_true',help='A zero boot word cannot select the owned cold reset if the ROM entry differs')
    variant.add_argument('--debug-vector-reset',action='store_true',help='Clear INT 68h on boot 1, then verify its firmware default after a cold reset')
    p.add_argument('--mapped-disk',action='store_true',help='Use a disposable file-backed hosted disk for the same exact writes')
    a=p.parse_args();a.out.mkdir(exist_ok=False)
    cold_firmware=a.cold_firmware or a.cold_firmware_altered_entry or a.debug_vector_reset
    invalid_firmware=a.warm_firmware_invalid_marker or a.cold_firmware_altered_entry
    firmware=a.warm_firmware or cold_firmware or invalid_firmware
    code=bytes.fromhex('fab80102b90100ba8000bb0090cd13ff060090b80103cd13833e0090027403fbebfdf4')
    if a.video_binding:code=code.replace(bytes.fromhex('7403fbebfd'),bytes.fromhex('7408b83011cd10fbebfd'))
    cmos_index=0x17 if a.cmos_memory else 0x0e if a.cmos_diagnostic else None
    if cmos_index is not None:
        code=code.replace(bytes.fromhex('7403fbebfdf4'),
                          bytes.fromhex(f'740bb0{cmos_index|0x80:02x}e670b055e671fbebfdb0{cmos_index:02x}e670e471f4'))
    if firmware:
        marker='0000' if cold_firmware else '3312' if invalid_firmware else '3412'
        alter_entry='1eb800f08ed8c6065ce0901f' if a.cold_firmware_altered_entry else ''
        # Stop on boot 1 if the just-cleared vector is not actually zero.
        clear_debug_vector='66c706a0010000000066833ea001007401f4' if a.debug_vector_reset else ''
        setup=alter_entry+clear_debug_vector
        skip=11+len(setup)//2
        code=code.replace(bytes.fromhex('7403fbebfdf4'),
                          bytes.fromhex(f'74{skip:02x}{setup}c7067204{marker}ea0000ffffa17204f4'))
    sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512);disk=bytes(1048576)
    cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));cold[0x475]=1
    expected_ram=bytearray(cold);expected_ram[0x9000:0x9002]=b'\x02\0'
    struct.pack_into('<6H',expected_ram,0x7bf4,2,1,0,0x7c18,0,2)
    expected=literal([1,1,128,0x9000,0x7c00,0,0,0],flags=0x46,ip=0x7c00+len(code),retired=36)
    if cmos_index is not None:
        expected['registers'][0]=0x55
        expected['retired']=39
    if firmware and not invalid_firmware:
        expected['registers'][0]=0
        expected['retired']=37
    # Every actual firmware restart reinstalls the default real-mode INT 68h vector.
    if not invalid_firmware:
        expected_ram[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')
    cfg=b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n';wanted_disk=b'\x02\0'+disk[2:]
    if invalid_firmware:
        expected=literal([0x99,0,0xf000,0x21,0,0,0,0],flags=0x46,
                         ip=0xe0aa,retired=91)
        expected['segments'][1:3]=[0xf000,0xf000]
        expected['bases'][1:3]=[0xf0000,0xf0000]
        expected_ram[0x472:0x474]=bytes.fromhex(marker)
        expected_ram[0x9000]=1
        wanted_disk=b'\x01\0'+disk[2:]
        struct.pack_into('<6H',expected_ram,0x7bf4,2,1,0,0x7c18,0,2)
        if a.cold_firmware_altered_entry:
            # The public guest writes NOP over CLD with DF already clear.
            expected_ram[0xfe05c]=0x90
            expected_ram[0x7bfe:0x7c00]=b'\0\0'
            expected['retired']=96
    r=dict(complete=False,binary_SHA256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),expected=expected,scope=__doc__,original_bound=60)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    extra={};seen=[False,False]
    if firmware:
        from v2_vga_ports_fixture import VgaPorts
        extra=dict(host_video_device=VgaPorts(),host_pit_clock=lambda u,m:100*65536)
    if a.video_binding:
        adapter=bytearray(4096);adapter[:3]=bytes.fromhex('55aa08');adapter[16:23]=bytes.fromhex('c7060030efbecf');adapter[-1]=(-sum(adapter))&255
        cold[0xc0000:0xc1000]=adapter;expected_ram[0xc0000:0xc1000]=adapter
        text=(a.exe.parent/'native.map').read_text()
        offsets=re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+v2_vga_rom_bound\s*$',text,re.M)
        assert len(offsets)==1,'One actual NASM BSS backend symbol'
        offset=int(offsets[0],16)
        def observe(u,pc,size,m):
            assert m['bss_start']<=offset<m['stack_bottom']
            data=0x10100+m['data_file_offset'];flag=u.mem_read(data+offset,1)[0]
            count=int.from_bytes(u.mem_read(data+m['arch']+136,4),'little')
            assert flag in(0,1)
            if flag:seen[0]=True
            elif seen[0]and count==0:seen[1]=True
        extra=dict(host_video_rom=bytes(adapter),host_video_entry=(0xc000,16),observer=observe,observer_points=('step','retire'))
        r['binding_symbol_offset']=offset
        (a.out/'executing-test.py').write_bytes(Path(__file__).read_bytes())
    save()
    try:
        packets=() if firmware else ((1,1,12),)
        if not firmware:
            extra['keyboard_policy']=confirm_menu_reset
        with ExitStack() as resources:
            disk_fixture=disk
            if a.mapped_disk:
                file=resources.enter_context((a.out/'fixed.img').open('x+b'))
                file.write(disk)
                file.flush()
                disk_fixture=resources.enter_context(mmap(file.fileno(),0))
                extra.update(full_install=True,profile_budget=True,
                             observer=lambda *_: None,observer_points=('start',))
            g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=20,native_guard=16000000,extra_files={'XT386.CFG':cfg,'FIXED.IMG':disk_fixture},writable_files=('FIXED.IMG',),outer_irq9_packets=packets,**extra)
        r['actual']={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file','extra_files')}
        for n in('effective_RAM','scratch','screen'):(a.out/(n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
        save();assert g['state']==expected,(g['state'],expected)
        diff=[i for i,(x,y)in enumerate(zip(expected_ram,g['effective_RAM']))if x!=y];r['RAM_differences']=diff[:64];save()
        assert g['effective_RAM']==expected_ram and g['screen']==expected_ram[0xb8000:0xbc000],diff[:64]
        assert g['extra_files']=={'XT386.CFG':cfg,'FIXED.IMG':wanted_disk}
        if a.mapped_disk:
            assert (a.out/'fixed.img').read_bytes()==wanted_disk
        writes=1 if invalid_firmware else 2
        assert g['file_io']['FIXED.IMG']['write']==512*writes and g['file_io']['FIXED.IMG']['commit']==writes
        assert g['native_completed']and g['exit_code']==(2 if invalid_firmware else 0)
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
        if firmware:
            assert not g['outer_IRQ09_events']
        else:
            assert g['outer_IRQ09_events']==[dict(poll=1,scan=1,modifiers=12,vector=g['outer_IRQ09_events'][0]['vector'],writes=[[0x61,0xa1],[0x61,0x21],[0x20,0x20]])]
        assert not g['outer_IRQ09_remaining']and g['outer_IRQ09_active']is None
        if a.video_binding:r['binding_seen_then_reset']=seen;save();assert seen==[True,True],seen
        if cmos_index is not None:
            assert g['NMI_control_raw']==cmos_index
        r['complete']=True;print('PASS cold guest reset/fullCPU/RAM/disk/cleanup',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
