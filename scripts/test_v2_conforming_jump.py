"""Literal CPL0 conforming JMP controls.

Original Intel386 JMP CONFORMING-CODE-SEGMENT tests DPL<=CPL,presence and
target limit;the RPL predicate belongs to NONCONFORMING-CODE-SEGMENT.
Section6.3.3 preserves CPL. CS.RPL normalization is the existing selected
cache-publication contract;these are not silicon/stepping measurements.
https://www.scs.stanford.edu/05au-cs240c/lab/i386/JMP.htm
https://www.scs.stanford.edu/05au-cs240c/lab/i386/s06_03.htm
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess,gzip
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    p=argparse.ArgumentParser()
    for name in('exe','rom','out'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    H=lambda b:hashlib.sha256(b).hexdigest()
    inputs=[Path(__file__),a.exe,a.rom,ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_core.py']
    pins={str(f):H(f.read_bytes())for f in inputs};record=dict(complete=False,scope=__doc__,seconds_bound=60,source_pins=pins,cases=[])
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    save()
    try:
        for rpl in range(4):
            assert time.monotonic()-START<45
            source=a.out/('rpl'+str(rpl)+'.asm');sector=source.with_suffix('.sector')
            source.write_text('cpu 386\nbits 16\norg 7c00h\ncli\nlgdt [gdtr]\nmov ax,1\nlmsw ax\njmp '+str(8+rpl)+':target\ntarget:mov ax,1234h\nhlt\nend:\ndb "CFRPL001"\ndw end,gdt\ngdtr:dw 15\ndd gdt\ngdt:dq 0\ndb 255,255,0,0,0,09eh,0,0\ntimes 510-($-$$)db 0\ndw 0aa55h\n')
            child=subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(sector),str(source)],capture_output=True,timeout=10)
            row=dict(RPL=rpl,PASS=False,assembly_wait=child.returncode,assembly_stdout_bytes=len(child.stdout),assembly_stderr=child.stderr.decode(errors='replace'));record['cases'].append(row);save();assert child.returncode==0
            raw=sector.read_bytes();end,gdt=struct.unpack_from('<2H',raw,raw.index(b'CFRPL001')+8)
            cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),9));want=bytearray(cold);want[gdt+13]=0x9f
            expected=literal([0x1234,0,0,0,0x7c00,0,0,0],ip=end,retired=7)
            expected['segments'][1]=8;expected['access'][1]=0x9f;expected['cr0']=0x11;expected['tables'][0]=[15,gdt]
            g=run(a.exe.read_bytes(),raw+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=min(10,max(.1,60-(time.monotonic()-START))),native_guard=8000000)
            row.update(expected=expected,actual=g['state'],report=g['report'],effective_RAM_SHA256=H(g['effective_RAM']),expected_RAM_SHA256=H(want),input_SHA256=H(raw),native_completed=g['native_completed'],exit_code=g['exit_code'],pending=g['pending'],ISR=g['ISR'],shadow=g['shadow']);save()
            for domain in('effective_RAM','scratch','screen'):(a.out/('rpl'+str(rpl)+'-'+domain+'.gz')).write_bytes(gzip.compress(g[domain],mtime=0))
            assert g['state']==expected,(rpl,g['state'],expected)
            assert g['effective_RAM']==want and g['screen']==want[0xb8000:0xbc000]and g['scratch']==bytes(8388608)
            assert g['native_completed']and g['exit_code']==0 and g['stop']==1
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
            assert g['pending']==g['ISR']==g['shadow']==0
            row['PASS']=True;save()
        record['complete']=True
    finally:record.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(f).read_bytes())==v for f,v in pins.items()));save()
    assert record['source_bookends']and record['seconds']<60
    print('PASS4 literal conforming-CPL0/RPL0..3 fullCPU/full8MiB/screen/cleanup;no CPU code changed')


if __name__=='__main__':main()
