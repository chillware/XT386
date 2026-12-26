"""Affected retained SS16/real and protected stack/event literals on a real MZ.

Expected CPU/RAM comes from existing public equations,not a new reference run.
Historical closed-SS32 fixtures remain frozen and are not relabelled PASS.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,subprocess,gzip,fnmatch
from pathlib import Path
from common import ROOT
import test_v2_core as controls
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--devices',action='store_true',help='Affected existing byte OUT latch and DMA register literals only')
    p.add_argument('--loader-forms',action='store_true',help='Independent equations for the newly authorized measured loader forms,before replacement')
    p.add_argument('--only',help='Explicit named subset for diagnosing a failed historical literal;not the full retained suite')
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    rows=[];d=dict(complete=False,EXE_SHA256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),cases=rows)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    def build(src,dst):subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
    cases=[]
    if a.loader_forms:
        cases=controls.multiply_cases()+controls.shift_cases()+controls.stack_cases()+controls.indirect_cases()+controls.flags_cases()
        cases +=[c for c in controls.data_cases()if c[0].startswith(('MOVSX','MOVZX'))]
        cases +=controls.ea32_cases()
    elif a.devices:
        from v2_dma_cases import cases as dma_cases
        cases=controls.port_cases()+controls.pic_cases()+controls.nmi_cases()+dma_cases(controls.literal)
    else:
        for factory in(controls.stack_cases,controls.flags_cases,controls.pop_rm_cases,controls.indirect_cases,controls.far_call_cases,controls.far_return_cases,controls.event_cases,controls.return_cases,controls.stack_group_cases):cases+=factory()
        cases+=controls.protected_call_cases(build,a.out)
        from v2_v86_entry_cases import cases as vm_cases
        cases+=vm_cases(build,a.out,controls.literal)
    try:
        for item in cases:
            assert time.monotonic()-START<180
            name,code,want,changes,*other=item;raw=bytes.fromhex(code);sector=bytearray(512);sector[:len(raw)]=raw;sector[510:]=b'\x55\xaa'
            if a.only and not fnmatch.fnmatchcase(name,a.only):continue
            # Preserve the IF-setting operation, then make HLT terminal.
            if want['EFLAGS'] & 0x200 and want['cr0'] & 1 == 0:
                at=want['bases'][1]+want['EIP']-0x7c01
                if 0<=at<509 and sector[at]==0xf4:
                    sector[at:at+2]=b'\xfa\xf4'
                    want=dict(want,EFLAGS=want['EFLAGS'] & ~0x200,EIP=want['EIP']+1,retired=want['retired']+1)
            # Explicit current W1 diskette-table/vector inventory;do not mutate
            # the retained pre-W1 case or infer this delta from candidate RAM.
            image=bytes(sector)+bytes(737280-512);cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=10000000)
            stop=(other[1].get('expected_stop',other[1].get('stop',1))if len(other)>1 and isinstance(other[1],dict)else 1)
            if name.startswith('VM-entry-'):
                # These historical positives end on the then-unsupported UD2.
                # The saved entry CPU/RAM remains literal;later #UD detection
                # now reports5. Original old-stop2 records remain unchanged.
                # PG fixtures deliberately do not map the IDT's page0:
                # The last missing translation is the #DF gate at offset 64.
                stop=5
                if other[1].get('paging'):want=dict(want,cr2=8*8)
            # Original VM-entry positives intentionally stop at the next opcode.
            row=dict(name=name,PASS=False,actual=g['state'],expected=want,stop=g['stop'],expected_stop=stop,RAM_equal=g['effective_RAM']==ram,report=g['report']);rows.append(row);save()
            if g['state']!=want or g['effective_RAM']!=ram:(a.out/(name+'-RAM.gz')).write_bytes(gzip.compress(g['effective_RAM'],mtime=0))
            assert g['state']==want,(name,'CPU',want,g['state'])
            assert row['RAM_equal'],(name,'full8MiB RAM')
            if name.startswith('DMA-'):assert g['DMA']==other[1]
            if name.startswith('VM-entry-'):assert g['GP_delivery']['primary_vector']==6
            assert g['native_completed']and g['stop']==stop and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save()
        d['complete']=True;print('PASS',len(rows),'retained '+('loader-form'if a.loader_forms else'device'if a.devices else'stack/frame/V86')+' literals',flush=True)
    except BaseException as e:d['error']=repr(e);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
