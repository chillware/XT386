"""Cold public host-overlay correctness; never a DIR performance claim."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from v2_harness import run
from test_v2_core import expect_real_fault,literal
from test_v2_floppy_media import owned_removable_firmware as owned_firmware
from test_bios_post import initial

def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    a.out.mkdir(exist_ok=False,parents=True)
    # Two actual65536-retirement boundaries. Read the covered guest cell, write
    # it, then finish after a second draw. Neither display may leak into RAM.
    ins=['fa','b90000','e2fe','b800b8','8ec0','26a17400','89c3','26c7067400411e','e2fe']
    code=bytes.fromhex(''.join(ins));sector=code+b'\0'*(510-len(code))+b'\x55\xaa';image=sector+bytes(737280-512)
    (a.out/'memory.img').write_bytes(image)
    # UD2 pushes a real-mode fault frame and reaches the default vector.
    sector=bytearray(sector);sector[len(code):len(code)+2]=b'\x0f\x0b';image=bytes(sector)+bytes(737280-512);(a.out/'memory.img').write_bytes(image)
    cold=owned_firmware(initial(bytes(sector),a.rom.read_bytes(),9));expected=literal([0x720,0,0,0x720,0x7c00,0,0,0],ip=0x7c00+len(code),flags=2,retired=131079)
    expected['segments'][0]=0xb800;expected['bases'][0]=0xb8000
    wanted=bytearray(cold);wanted[0xb8074:0xb8076]=b'\x41\x1e'
    expect_real_fault(expected,wanted)
    g=run(a.exe.read_bytes(),image,initial_RAM=cold,seconds=30,native_guard=128000000)
    d=dict(complete=False,EXE=hashlib.sha256(a.exe.read_bytes()).hexdigest(),expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')},seconds=time.monotonic()-START,qualification=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    save()
    for key in('effective_RAM','scratch','screen'):(a.out/(key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
    assert g['state']==expected,(g['state'],expected)
    assert g['effective_RAM']==wanted,'Exact full8MiB canonical RAM after overlay restore'
    assert g['screen']==wanted[0xb8000:0xbc000] and g['scratch']==bytes(8388608)
    assert g['stop']==2 and g['native_error']==0 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
    fields=dict(line.split('=',1)for line in g['report'].splitlines()if'='in line)
    assert int(fields['HEARTBEATS'],16)==2 and int(fields['HEARTBEAT_RETIRED'],16)==131072
    assert g['pending']==1 and g['ISR']==g['shadow']==0,'IF0 retains pending edge'
    d.update(complete=True,seconds=time.monotonic()-START);save();print('PASS two heartbeat updates, actual covered-cell read/write, fullCPU/full8MiB and cleanup')

if __name__=='__main__':main()
