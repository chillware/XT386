"""Cold public fixed-disk BIOS literals through actual guest INT/stub/IRET.

The Python layer answers outer DOS file calls only. It never implements INT13
or writes guest registers/RAM to make a disk operation succeed. Fixed images
are explicit public byte strings, not private DOS media.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware as owned_firmware
from test_bios_post import initial

def cases():
    # 1MiB,16cylinders x4heads x32sectors. Maximum CHS is15/3/32.
    for name,request,ax,cx,dx in(
        ('geometry',0x0800,0,0x0f20,0x0301),
        ('type',0x1500,0x0300,0,0x0800),
        ('reset',0x00fe,0x00fe,0xa55a,0x0080),
        ('ready',0x10a5,0x00a5,0xa55a,0x0080)):
        for high in(False,True):
            regs=[request,0xa55a,0x80,0x1234,0x7c00,0,0,0]
            if high:
                for i,v in enumerate((0xaabb0000,0x11220000,0x33440000,0x55660000)):regs[i]|=v
            code=b'\xfa'+b''.join(bytes((0x66,0xb8+i))+struct.pack('<I',v)if high else bytes((0xb8+i,))+struct.pack('<H',v)for i,v in enumerate(regs[:4]))+bytes.fromhex('cd13f4')
            final=regs.copy();final[:3]=[(regs[0]&0xffff0000)|ax,(regs[1]&0xffff0000)|cx,(regs[2]&0xffff0000)|dx]
            expected=literal(final,ip=0x7c00+len(code),retired=19)
            yield 'fixed-'+name+('-high'if high else''),code,expected,{0x7bf4:struct.pack('<6H',2,ax,0,0x7c00+len(code)-1,0,2)},1048576
    # Independent literal boundary geometry. CH=low8 cylinder bits,CL6..7=high2.
    for name,size,request,ax,cx,dx in(
        ('40MiB-geometry',41943040,0x0800,0,0x7fa0,0x0301),
        ('40MiB-type',41943040,0x1500,0x0300,1,0x4000),
        ('64MiB-geometry',67108864,0x0800,0,0xffe0,0x0301),
        ('64MiB-type',67108864,0x1500,0x0300,2,0)):
        code=bytes.fromhex('fa')+b'\xb8'+struct.pack('<H',request)+bytes.fromhex('b95aa5ba8000bb3412cd13f4')
        expected=literal([ax,cx,dx,0x1234,0x7c00,0,0,0],ip=0x7c00+len(code),retired=19)
        yield name,code,expected,{0x7bf4:struct.pack('<6H',2,ax,0,0x7c00+len(code)-1,0,2)},size

def split_read_fixture():
    # Read one sector across 5FFFh/6000h, then read 144 other RAM pages
    # to evict both destination frames before checking either fragment.
    read = bytes.fromhex('fa 31c0 8ec0 b80102 b90100 ba8000 bb905f cd13')
    sweep = bytes.fromhex('b80010 8ed8 8a160000 050001 3d00a0 75f2')
    verify = bytes.fromhex('31c0 8ed8 a1905f 8b0e0060 8b36fe5f 8b3e8e61 f4')
    code = read + bytes((0x72, len(sweep)+len(verify))) + sweep + verify + b'\xf4'
    payload = bytes(range(256))*2
    return code, payload

def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--firmware-debug-vector',action='store_true');a=p.parse_args()
    assert not a.out.exists();a.out.mkdir();h=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    paths=(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_core.py')
    pins={str(p):h(p)for p in paths};r=dict(complete=False,scope=__doc__,pins=pins,cases=[],original_bound=60)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    save()
    try:
        split, payload = split_read_fixture()
        split_expected = literal([0x0100,0x7170,0,0x5f90,0x7c00,0,0x6f6e,0xfffe],
                                 ip=0x7c00+len(split)-1, flags=0x46, retired=749)
        split_changes = {0x5f90:payload, 0x7bf4:struct.pack('<6H',0x46,1,0,0x7c13,0,0x46)}
        split_case = ('fixed-split-read-after-eviction',split,split_expected,split_changes,1048576)
        for name,code,expected,changes,size in (*cases(), split_case):
            assert time.monotonic()-START<60
            sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
            cold=owned_firmware(initial(sector,a.rom.read_bytes(),9));cold[0x475]=1
            if a.firmware_debug_vector:
                cold[0x1a0:0x1a4] = bytes.fromhex('80ff00f0')
            ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            cfg=b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n';disk=bytes(size)
            expected_scratch = bytes(8388608)
            if name == split_case[0]:
                disk = payload + disk[len(payload):]
                scratch = bytearray(expected_scratch)
                scratch[0x5f90:0x6190] = payload
                scratch[0x7000:0x8000] = ram[0x7000:0x8000]
                expected_scratch = bytes(scratch)
            g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=min(30,max(.1,60-(time.monotonic()-START))),native_guard=16000000,extra_files={'XT386.CFG':cfg,'FIXED.IMG':disk},writable_files=('FIXED.IMG',))
            row=dict(name=name,PASS=False,expected=expected,actual={k:g[k]for k in('state','stop','exit_code','pending','ISR','shadow','handles','allocations','scratch_exists','INT24_restored','input_unchanged','readonly_files_unchanged','file_io')});r['cases'].append(row)
            for n in('effective_RAM','scratch','screen'):(a.out/(name+'-'+n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
            row['fixed_image_SHA256']=hashlib.sha256(g['extra_files']['FIXED.IMG']).hexdigest();save()
            assert g['state']==expected,(name,g['state'],expected)
            assert g['effective_RAM']==ram and g['scratch']==expected_scratch and g['screen']==cold[0xb8000:0xbc000]
            assert g['extra_files']=={'XT386.CFG':cfg,'FIXED.IMG':disk}
            assert g['file_io']['XT386.CFG']['read']>0 and g['file_io']['FIXED.IMG']['seek']>0
            assert g['native_completed']and g['exit_code']==0 and g['stop']==1
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            assert g['pending']==g['ISR']==g['shadow']==0 and all(g['readonly_files_unchanged'].values())
            row['PASS']=True;save();print('PASS cold fixed disk',name,flush=True)
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,bookends=all(h(Path(p))==v for p,v in pins.items()));save()

if __name__=='__main__':main()
