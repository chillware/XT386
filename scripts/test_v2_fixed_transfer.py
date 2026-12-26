"""Independent cold fixed-disk transfer literals; outer DOS is only a file API."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware as owned_firmware
from test_bios_post import initial

def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--case',choices=('roundtrip','cross-page','read128','code-alias','native'),default='roundtrip');p.add_argument('--pending',action='store_true');p.add_argument('--batched',action=argparse.BooleanOptionalAction,default=True);a=p.parse_args()
    assert not a.out.exists();a.out.mkdir();exe=a.exe.read_bytes();rom=a.rom.read_bytes()
    # Three sectors starting at C0/H0/S31 cross a head boundary. The verify
    # ignores ES:BX,while read/write retain the complete segment-range check.
    parts=['fa','b80302','b90200','ba0000','bb0090','cd13','b80303','b91f00','ba8000','bb0090','cd13','b80304','cd13','b80302','bb00a0','cd13','f4']
    code=bytes.fromhex(''.join(parts));sector=code.ljust(510,b'\0')+b'\x55\xaa'
    source=bytes((i*37+11)&255 for i in range(1536));image=sector+source+bytes(737280-2048)
    cold=owned_firmware(initial(sector,rom,9));cold[0x475]=1
    # The guest itself loads its source from the public floppy. initial_RAM
    # is only the readback baseline,not a mechanism to seed product frames.
    expected_ram=bytearray(cold);expected_ram[0x9000:0x9600]=source;expected_ram[0xa000:0xa600]=source
    expected_ram[0x7bf4:0x7c00]=struct.pack('<6H',2,3,0,0x7c00+len(code)-1,0,2)
    expected=literal([3,31,128,0xa000,0x7c00,0,0,0],ip=0x7c00+len(code),retired=65)
    disk=bytes(1048576);expected_disk=bytearray(disk);expected_disk[15360:16896]=source
    cfg=b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n';pins={str(p):hashlib.sha256(p.read_bytes()).hexdigest()for p in (a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py')}
    commits=1 if a.batched else 3
    if a.case=='native':
        # Independent guest checksum of all768 readback words,then first/last
        # DWORDs in the report. Sum8000h,last addition993Fh+E6C1h=18000h.
        code=code[:-1]+bytes.fromhex('be00a0b9000331d2ad01c2e2fb66a100a0668b1efca5f4')
        sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+source+bytes(737280-2048);cold=owned_firmware(initial(sector,rom,9));cold[0x475]=1
        expected_ram=bytearray(cold);expected_ram[0x9000:0x9600]=source;expected_ram[0xa000:0xa600]=source
        expected_ram[0x7bf4:0x7c00]=struct.pack('<6H',2,3,0,0x7c2a,0,2)
        expected=literal([0x7a55300b,0,0x8000,0xe6c19c77,0x7c00,0,0xa600,0],flags=0x97,ip=0x7c00+len(code),retired=2374)
    elif a.case=='cross-page':
        code=code.replace(bytes.fromhex('bb0090'),bytes.fromhex('bbf39f')).replace(bytes.fromhex('bb00a0'),bytes.fromhex('bbf3af'))
        sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+source+bytes(737280-2048);cold=owned_firmware(initial(sector,rom,9));cold[0x475]=1
        expected_ram=bytearray(cold);expected_ram[0x9ff3:0xa5f3]=source;expected_ram[0xaff3:0xb5f3]=source
        expected_ram[0x7bf4:0x7c00]=struct.pack('<6H',2,3,0,0x7c00+len(code)-1,0,2);expected['registers'][3]=0xaff3
    elif a.case in('read128','code-alias'):
        commits=0
        if a.case=='read128':
            code=bytes.fromhex('fab800208ec0b88002b90100ba8000bb0000cd13f4');data=bytes((i*17+3)&255 for i in range(65536));disk=data+bytes(1048576-len(data))
            expected=literal([128,1,128,0,0x7c00,0,0,0],ip=0x7c00+len(code),retired=21);expected['segments'][0]=0x2000;expected['bases'][0]=0x20000;destination=0x20000
        else:
            code=bytes.fromhex('fab80102b90100ba8000bb007ccd13f4');data=bytearray(b'\x90'*512);data[15]=0xf4;data=bytes(data);disk=data+bytes(1048576-512)
            expected=literal([1,1,128,0x7c00,0x7c00,0,0,0],ip=0x7c10,retired=19);destination=0x7c00
        sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512);cold=owned_firmware(initial(sector,rom,9));cold[0x475]=1;expected_ram=bytearray(cold);expected_ram[destination:destination+len(data)]=data
        expected_ram[0x7bf4:0x7c00]=struct.pack('<6H',2,expected['registers'][0],0,0x7c00+len(code)-1,0,2);expected_disk=disk
    options=dict(host_clock=lambda:0)
    if a.pending:
        assert a.case=='roundtrip'
        code=bytes.fromhex('fab9800090e2fd')+code[1:];sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+source+bytes(737280-2048)
        cold=owned_firmware(initial(sector,rom,9));cold[0x475]=1;expected_ram=bytearray(cold);expected_ram[0x9000:0x9600]=source;expected_ram[0xa000:0xa600]=source
        expected_ram[0x7bf4:0x7c00]=struct.pack('<6H',2,3,0,0x7c00+len(code)-1,0,2);expected['retired']+=257;expected['EIP']+=6
        retired=[0]
        def observe(u,pc,size,m):retired[0]=int.from_bytes(u.mem_read(0x10100+m['data_file_offset']+m['arch']+136,4),'little')
        options=dict(observer=observe,host_clock=lambda:int(retired[0]>=256))
    (a.out/'memory.img').write_bytes(image)
    result=dict(complete=False,case=a.case,pending=a.pending,expected=expected,pins=pins,original_bound=60)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    save()
    try:
        g=run(exe,image,initial_RAM=cold,seconds=30,native_guard=32000000,extra_files={'XT386.CFG':cfg,'FIXED.IMG':disk},writable_files=('FIXED.IMG',),**options)
        result['actual']={k:g[k]for k in('state','stop','exit_code','native_error','pending','ISR','shadow','handles','allocations','INT24_restored','file_io','report')}
        for n in('effective_RAM','scratch','screen'):(a.out/(n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
        (a.out/'fixed.img.gz').write_bytes(gzip.compress(g['extra_files']['FIXED.IMG'],mtime=0));save()
        assert g['state']==expected,(g['state'],expected)
        assert g['effective_RAM']==expected_ram and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        assert g['extra_files']=={'XT386.CFG':cfg,'FIXED.IMG':bytes(expected_disk)}
        assert g['native_completed']and g['exit_code']==0 and g['stop']==1
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['input_unchanged']and g['INT24_restored']
        assert g['pending']==int(a.pending)and g['ISR']==g['shadow']==0 and g['file_io']['FIXED.IMG']['commit']==commits
        if a.batched:
            io=g['file_io']['FIXED.IMG']
            assert io['seek']==(3 if commits else 2),io
            assert io['read']==({'read128':65536,'code-alias':512}.get(a.case,1536)),io
        result['complete']=True;print('PASS cold fixed write/verify/read,head crossing,fullCPU8MiBRAM and full disk',flush=True)
    except BaseException as e:result['error']=repr(e);raise
    finally:result.update(seconds=time.monotonic()-START,bookends=all(hashlib.sha256(Path(p).read_bytes()).hexdigest()==v for p,v in pins.items()));save()

if __name__=='__main__':main()
