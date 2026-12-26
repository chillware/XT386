"""Original VGA mode12 entry/readback and exit while still in graphics.

Public guest self-check;no Windows/media patch or native timing claim.
The functional card fixture does not prove real-card cleanup:confirm natively.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct,subprocess
from pathlib import Path
from common import ROOT
from v2_harness import run
from v2_vga_ports_fixture import VgaPorts,ibm_vga_options
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from test_v2_core import literal,architecture


def main():
    p=argparse.ArgumentParser()
    for n in('exe','reference','rom','vga','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--latch-check',action='store_true');p.add_argument('--menu',action='store_true')
    p.add_argument('--menu-shutdown',action='store_true')
    p.add_argument('--menu-refusal',choices=('latch','disk'))
    p.add_argument('--stale-snapshot',action='store_true')
    p.add_argument('--pointer-read',action='store_true')
    a=p.parse_args()
    assert not (a.menu_shutdown or a.stale_snapshot) or a.menu
    assert not (a.menu_refusal and (a.menu or a.pointer_read))
    assert not a.out.exists();a.out.mkdir()
    H=lambda b:hashlib.sha256(b).hexdigest()
    files=[a.exe,a.reference,a.rom,a.vga,Path(__file__),ROOT/'src/guest/vga_graphics_exit.asm']
    r=dict(complete=False,PID=__import__('os').getpid(),pins={str(q):H(q.read_bytes())for q in files},scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    save()
    try:
        sector=a.out/'graphics-exit.sector';source=ROOT/'src/guest/vga_graphics_exit.asm'
        if a.menu or a.menu_refusal or a.pointer_read:
            source=a.out/'graphics-menu-public.asm'
            program=(ROOT/'src/guest/vga_graphics_exit.asm').read_text()
            additions=''
            if a.pointer_read:additions+='    mov dword [es:0],12345678h\n    mov word [es:4],0\n    les eax,[es:0]\n    cmp eax,12345678h\n    jne bad\n'
            if a.menu or a.menu_refusal:
                additions+='    mov cx,2000h\nmenu_wait:\n    nop\n    loop menu_wait\n'
            boundary = '    cmp word [es:0],55aah' if a.menu_refusal=='latch' else '    xor eax,eax'
            source.write_text(program.replace(boundary,additions+boundary,1))
        with(a.out/'build.stdout').open('xb')as stdout,(a.out/'build.stderr').open('xb')as stderr:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(source),'-o',str(sector)],stdout=stdout,stderr=stderr)
            r['build']=dict(PID=child.pid);save();wait=child.wait(timeout=10)
            r['build'].update(numeric_wait=wait,forced=False,EOF=True);save();assert wait==0
        raw=sector.read_bytes();assert len(raw)==512 and raw[-2:]==b'\x55\xaa'
        ip=struct.unpack_from('<H',raw,raw.index(b'VGAGEXIT')+8)[0]
        want=literal([0xbeef,0,0,0,0x7000,0,0,0],ip=ip);want.pop('retired')
        results=[]
        for name,path in(('candidate',a.exe),('reference',a.reference)):
            assert time.monotonic()-START<90
            cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18))
            device=VgaPorts(planar=True,clock_ns=lambda:256*device.retired()*1000000000//1193182)
            options=ibm_vga_options(a.vga.read_bytes());options['host_video_device']=device
            def pit(u,m):return 100*65536+256*int.from_bytes(u.mem_read(0x10100+m['data_file_offset']+m['arch']+136,4),'little')
            capture={};extra={}
            if (a.latch_check or a.menu or a.menu_refusal) and path==a.exe:
                import re
                from build_v2 import layout
                from v2_code_map import code_symbols
                native=layout(path.read_bytes()[32:]);map_text=path.with_name('native.map').read_text();code=code_symbols(map_text,native)
                sy={q[2]:int(q[1],16)for line in map_text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
                def observe(u,pc,size,md):
                    data=0x10100+md['data_file_offset']
                    if a.menu_shutdown and pc==code['v2_ui_service']['PC'] and u.mem_read(data+sy['v2_ui_requested'],1)[0]==1:
                        r['before_shutdown']=architecture(bytes(u.mem_read(data+md['arch'],142)))
                    if pc==code['v2_cleanup']['PC'] and not capture:
                        capture.update(valid=u.mem_read(data+sy['v2_graphics_latches_valid'],1)[0],
                                       shadow=bytes(u.mem_read(data+sy['v2_graphics_latches'],4)).hex(),hardware=bytes(device.latch).hex())
                        if a.menu_refusal:
                            capture.update(refusals=int.from_bytes(u.mem_read(data+sy['v2_ui_refused'],2),'little'),
                                           error=int.from_bytes(u.mem_read(data+sy['v2_ui_last_error'],2),'little'))
                extra['observer']=observe
                if a.menu:
                    offered=[]
                    def key(u,md):
                        if not offered and u.mem_read(0x10100+md['data_file_offset']+sy['v2_graphics_menu_active'],1)[0]:
                            offered.append('Actual native graphics-menu key');return [0x0534 if a.menu_shutdown else 0x011b]
                        return []
                    extra.update(keyboard_policy=key,outer_irq9_packets=((40,1,12),),creatable_files=('XT386.UI$',))
                if a.menu_refusal:
                    extra.update(outer_irq9_packets=((40,1,12),),creatable_files=('XT386.UI$',))
                    if a.menu_refusal=='disk':
                        extra['file_fail']=dict(name='XT386.UI$',operation='write',call=1,error=None,partial=3)
            if a.menu or a.menu_refusal:
                extra.update(extra_files={},host_video_snapshot=True)
            if a.stale_snapshot and path==a.exe:
                extra.update(extra_files={'XT386.UI$':b'Abandoned display snapshot'})
            g=run(path.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,host_pit_clock=pit,seconds=30,native_guard=100000000,**extra,**options)
            actual=dict(g['state']);retired=actual.pop('retired')
            row=dict(name=name,PASS=False,actual=g['state'],report=g['report'],latch_capture=capture);r.setdefault('cases',[]).append(row);save()
            if a.latch_check and not a.menu_shutdown and path==a.exe:
                bits='00000000'if a.pointer_read else'55555555'
                assert capture==dict(valid=1,shadow=bits,hardware=bits),capture
            if a.menu and path==a.exe:
                assert offered and len(g['outer_IRQ09_events'])==1 and not g['outer_IRQ09_remaining']
                expected={'XT386.UI$':b'Abandoned display snapshot'} if a.stale_snapshot else {}
                assert g['extra_files']==expected
                scratch='XT387.UI$' if a.stale_snapshot else 'XT386.UI$'
                assert g['file_io'][scratch]['write']==g['file_io'][scratch]['read']==262144
                if a.stale_snapshot:
                    assert g['readonly_files_unchanged']['XT386.UI$'] and g['file_io']['XT386.UI$']['write']==0
                assert [c[0]for c in g['outer_menu_video_calls']]==[0x1c00,0x1c01,3,0x1c02]+([3]if a.menu_shutdown else[])
            if a.menu_refusal and path==a.exe:
                assert len(g['outer_IRQ09_events'])==1 and not g['outer_IRQ09_remaining']
                assert capture['refusals']==1
                assert capture['error']==(0xfe12 if a.menu_refusal=='latch' else 0xff01)
                assert 'UI_REFUSED=0001\r\n' in g['report']
                assert f"UI_LAST_ERROR={capture['error']:04X}\r\n" in g['report']
                expected_video=[] if a.menu_refusal=='latch' else [0x1c00]
                expected_video.append(0x0e07)
                assert [call[0] for call in g['outer_menu_video_calls']]==expected_video
                assert len(g['extra_files'].get('XT386.UI$',b''))==(3 if a.menu_refusal=='disk' else 0)
            if a.menu_shutdown:
                assert g['state']==r['before_shutdown'] and g['stop']==20 and g['exit_code']==0 and g['native_completed']
                assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
                assert device.gc[6]==0x0e and device.seq[4]==2
                row['PASS']=True;r.update(complete=True,qualification='Cold owned IRQ9 graphics-menu clean shutdown;guest architecture equals observed pre-menu boundary,not an independent literal CPU oracle. Native physical witness remains due.');save()
                print('PASS cold graphics-menu shutdown/outer text/cleanup',g['state']['retired'],flush=True);return
            assert actual==want,(want,actual)
            assert g['native_completed']and g['stop']==1 and g['exit_code']==0
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            assert retired>35
            # The selected fixture interleaves four plane bytes per offset.
            for plane in range(4):assert bytes((device.vram[plane],device.vram[4+plane]))==(b'\x78\x56'if a.pointer_read else b'\xaa\x55')
            for key in('effective_RAM','scratch','screen'):(a.out/(name+'-'+key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
            results.append((g,bytes(device.vram)));row['PASS']=True;save()
        if a.menu:
            differences=[i for i,(x,y)in enumerate(zip(results[0][0]['effective_RAM'],results[1][0]['effective_RAM']))if x!=y]
            r['RAM_difference_diagnostic']=dict(count=len(differences),first=differences[:32],last=differences[-32:],
                outside_video=[i for i in differences if not 0xa0000<=i<0xc0000][:32],VRAM_equal=results[0][1]==results[1][1])
            save()
        for key in('state','system','effective_RAM','scratch','screen','PIC8259','pending','ISR','shadow'):assert results[0][0][key]==results[1][0][key],key
        assert results[0][1]==results[1][1]
        r.update(complete=True,image_SHA256=H(raw+bytes(1474560-512)),expected_EIP=ip,
            qualification='Both builds match complete CPU/system/logical8MiB/backing/text/planarVRAM. Literal finalCPU excludes ROM-dependent retirement count;retirements match reference separately. Native mode12 cleanup remains unproved until its own run.')
    finally:
        r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(k).read_bytes())==v for k,v in r['pins'].items()));save()
    print('PASS graphics-active exit',[(x['name'],x['actual']['retired'])for x in r['cases']],flush=True)


if __name__=='__main__':main()
