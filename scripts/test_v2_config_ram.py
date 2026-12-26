"""Configured RAM-size BIOS literals;default8MiB remains the prior profile."""
import time
START=time.monotonic()
import argparse,gzip,json,struct,hashlib
from pathlib import Path
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_bios_post import initial
from v2_harness import run

def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    code=bytes.fromhex('fa66b80088bbaacd15f4');sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512);cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9))
    r=dict(complete=False,binary_SHA256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),cases=[],original_bound=60)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    save()
    try:
        for mb in(1,2,4,8):
            extended=(mb-1)*1024;expected=literal([0xaabb0000|extended,0,0,0,0x7c00,0,0,0],ip=0x7c00+len(code),retired=16);ram=bytearray(cold);ram[0x7bf4:0x7c00]=struct.pack('<6H',2,extended,0,0x7c00+len(code)-1,0,2)
            cfg=f'RAM_MB={mb}\r\nFLOPPY_DIR=FLOPPY\r\n'.encode();g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=15,native_guard=4000000,extra_files={'XT386.CFG':cfg})
            row=dict(MiB=mb,PASS=False,expected=expected,actual=g['state'],report=g['report']);r['cases'].append(row);save()
            for n in('effective_RAM','scratch'):
                if g[n]is not None:(a.out/(str(mb)+'-'+n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
            assert g['native_completed']and g['state']==expected
            assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
            assert g['exit_code']==0 and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']and g['extra_files']=={'XT386.CFG':cfg}
            row['PASS']=True;save();print('PASS configured RAM',mb,'MiB/BIOS88/fullCPU8MiBRAM',flush=True)
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
