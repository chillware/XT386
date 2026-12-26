"""Cold BIOS media-inventory literals through guest INT13/stub/IRET.

One removable file-backed drive, not an FDC/DMA model. No host hook changes
guest state. Full CPU and effective RAM literals include the returned frame.
"""
import time
START=time.monotonic()
import argparse,json,struct,hashlib,gzip
from itertools import islice
from pathlib import Path
from v2_harness import run
from test_v2_core import literal,owned_firmware
from test_bios_post import initial

def removable_firmware(cold):
    """Explicit W1 firmware inventory delta,not candidate-derived RAM repair."""
    e=bytearray(cold)
    table=bytes(cold[0xfefc7:0xfefd2])
    for i,sectors in enumerate((9,15,9,18)):
        at=0xfff40+i*16;e[at:at+11]=table;e[at+4]=sectors
    # Original interrupt vectors that hit a newly owned table remain stopped.
    for at in range(0,31*4,4):
        off,seg=struct.unpack_from('<HH',e,at)
        if seg==0xf000 and 0xff40<=off<0xff80:struct.pack_into('<H',e,at,0xffd0)
    return e

def owned_removable_firmware(cold):
    return removable_firmware(owned_firmware(cold))

def expected_removable_ram(cold, cold_int68):
    expected = bytearray(cold)
    if cold_int68:
        expected[0x1a0:0x1a4] = bytes.fromhex('80ff00f0')
    return expected

def verify_cases(exe, rom, rows, save, extent_only=False, cold_int68=False):
    for name, request, chs, status, reads, failure in (
        ('verify-one',0x0401,0x0101,0,512,None),
        ('verify-track-tail',0x0402,0x0111,0,1024,None),
        ('verify-past-track',0x0402,0x0112,4,0,None),
        ('verify-zero-count',0x0400,0x0101,1,0,None),
        ('verify-late-short',0x0402,0x0111,0,1023,(None,511,0xff02)),
        ('verify-late-error',0x0402,0x0111,0,512,(5,0,5)),
    ):
        injected=(dict(name='VERIFY.IMG',operation='read',call=3,error=failure[0],
                       partial=failure[1]) if failure else None)
        if extent_only:reads=0;failure=None
        assert time.monotonic()-START<60
        # A non-addressable ES:BX: verify has no guest buffer at all.
        code=bytes.fromhex('fac606410406b8ffff8ec0b8')+struct.pack('<H',request)
        code+=b'\xb9'+struct.pack('<H',chs)+bytes.fromhex('ba0001bbffffcd13f4')
        sector=code.ljust(510,b'\0')+b'\x55\xaa'
        image=sector+bytes(range(256))*5758
        cold=owned_removable_firmware(initial(sector,rom,18))
        ram=expected_removable_ram(cold, cold_int68)
        end=0x7c00+len(code)
        ax=request if failure else status*256+(request&255)
        flags=3 if status else 2
        expected=literal([ax,chs,0x100,0xffff,0x7bfa if failure else 0x7c00,0,0,0],
                         flags=flags,ip=0xfe00 if failure else end,
                         retired=9 if failure else 22)
        expected['segments'][0]=0xffff
        expected['bases'][0]=0xffff0
        if failure:
            ram[0x441]=6
            expected['segments'][1]=0xf000
            expected['bases'][1]=0xf0000
            struct.pack_into('<3H',ram,0x7bfa,end-1,0,2)
        else:
            ram[0x441]=status
            struct.pack_into('<6H',ram,0x7bf4,flags,ax,0,end-1,0,flags)
        g=run(exe,image,initial_RAM=cold,host_clock=lambda:0,seconds=10,
              native_guard=4000000,command_tail=b' VERIFY.IMG',
              extra_files={'VERIFY.IMG':image},file_fail=injected)
        row=dict(name=name,PASS=False,expected=expected,actual=g['state'],
                 report=g['report'],file_io=g['file_io'],file_failures=g['file_failures'])
        rows.append(row)
        save()
        assert g['state']==expected and g['stop']==(3 if failure else 1),row
        if g['effective_RAM']!=ram:
            row['RAM_differences']=list(islice(((i,old,new) for i,(old,new) in
                enumerate(zip(ram,g['effective_RAM'])) if old!=new),16))
            save()
        assert g['effective_RAM']==ram and g['scratch']==bytes(8388608),row.get('RAM_differences')
        assert g['screen']==ram[0xb8000:0xbc000]
        assert g['file_io']['VERIFY.IMG']['read']==512+reads,row
        assert g['file_io']['VERIFY.IMG']['write']==0 and g['readonly_files_unchanged']['VERIFY.IMG']
        assert g['native_completed'] and not g['handles'] and not g['allocations'] and not g['scratch_exists']
        assert g['INT24_restored'] and g['INT09_restored'] and g['input_unchanged']
        assert g['pending']==g['ISR']==g['shadow']==0
        assert g['file_failures']==([injected] if failure else [])
        if failure:
            assert g['exit_code']==2 and g['native_error']==failure[2]
        else:
            assert g['exit_code']==0
        row['PASS']=True
        save()
        print('PASS cold removable BIOS',name,flush=True)

def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--extent-verify',action='store_true',help='Raw extent verification makes no DOS read, including with unused injected read errors')
    p.add_argument('--cold-int68',action='store_true',help='Require the current firmware INT 68h vector in the RAM oracle')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    rows=[];r=dict(complete=False,cases=rows,binary_SHA256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),bound=60)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    save()
    try:
        for name,request,drive,result,flags in (
            ('change-capable',0x15a5,0,0x02a5,2),
            ('unchanged-media',0x16a5,0,0x00a5,2),
            ('missing-drive-type',0x15a5,1,0x01a5,3),
            ('missing-drive-change',0x16a5,1,0x01a5,3),
            ('write-protected',0x03a5,0,0x03a5,3)):
            assert time.monotonic()-START<60
            code=b'\xfa\xb8'+struct.pack('<H',request)+b'\xb9\x5a\xa5\xba'+struct.pack('<H',drive)+bytes.fromhex('bb3412cd13f4')
            sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));expected_ram=expected_removable_ram(cold,a.cold_int68)
            # The owned stub explicitly merges CF into the caller FLAGS slot.
            struct.pack_into('<6H',expected_ram,0x7bf4,flags,result,0,0x7c00+len(code)-1,0,flags)
            if flags&1:expected_ram[0x441]=result>>8
            expected=literal([result,0xa55a,drive,0x1234,0x7c00,0,0,0],flags=flags,ip=0x7c00+len(code),retired=19)
            g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=4000000)
            row=dict(name=name,PASS=False,expected=expected,actual=g['state'],report=g['report']);rows.append(row);save()
            assert g['state']==expected,(name,g['state'],expected)
            row['RAM_differences']=[(i,old,new)for i,(old,new)in enumerate(zip(expected_ram,g['effective_RAM']))if old!=new][:64]
            save()
            assert g['effective_RAM']==expected_ram and g['scratch']==bytes(8388608)and g['screen']==expected_ram[0xb8000:0xbc000],row['RAM_differences']
            assert g['native_completed']and g['exit_code']==0 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            assert g['pending']==g['ISR']==g['shadow']==0
            row['PASS']=True;save();print('PASS cold removable BIOS',name,flush=True)
        for size,sectors in ((368640,9),(737280,9),(1228800,15),(1474560,18),(1720320,21)):
            for operation in ('parameters','head-track-read'):
                assert time.monotonic()-START<60
                request=0x0800 if operation=='parameters'else 0x0201
                cx=0xa55a if operation=='parameters'else 0x0101
                dx=0 if operation=='parameters'else 0x0100
                bx=0x1234 if operation=='parameters'else 0x9000
                code=b'\xfa\xb8'+struct.pack('<H',request)+b'\xb9'+struct.pack('<H',cx)+b'\xba'+struct.pack('<H',dx)+b'\xbb'+struct.pack('<H',bx)+bytes.fromhex('cd13f4')
                sector=code.ljust(510,b'\0')+b'\x55\xaa';image=bytearray(sector+bytes(size-512));payload=bytes((i*19+5)&255 for i in range(512));at=3*sectors*512;image[at:at+512]=payload;image=bytes(image)
                cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),sectors));expected_ram=expected_removable_ram(cold,a.cold_int68)
                # AH08 describes the installed drive's maximum capability,
                # not a different physical drive every time media is swapped.
                regs=[0,0x4f12,0x0101,4,0x7c00,0,0,0xff70]if operation=='parameters'else[1,cx,dx,bx,0x7c00,0,0,0]
                expected=literal(regs,ip=0x7c00+len(code),retired=19)
                if operation=='parameters':expected['segments'][0]=0xf000;expected['bases'][0]=0xf0000
                else:expected_ram[0x9000:0x9200]=payload
                struct.pack_into('<6H',expected_ram,0x7bf4,2,regs[0],0,0x7c00+len(code)-1,0,2)
                g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=4000000)
                row=dict(name=f'{size}-{operation}',PASS=False,expected=expected,actual=g['state'],report=g['report']);rows.append(row);save()
                assert g['state']==expected,(row['name'],g['state'],expected)
                assert g['effective_RAM']==expected_ram and g['scratch']==bytes(8388608)and g['screen']==expected_ram[0xb8000:0xbc000]
                assert g['native_completed']and g['exit_code']==0 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
                row['PASS']=True;save();print('PASS cold removable BIOS',row['name'],flush=True)
        verify_cases(a.exe.read_bytes(),a.rom.read_bytes(),rows,save,a.extent_verify,a.cold_int68)
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
