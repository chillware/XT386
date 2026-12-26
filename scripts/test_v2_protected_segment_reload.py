"""Cold literal protected DS reloads:actual GDT reads/accessed effects and RAM.

Same selector/same descriptor may retain its proof. Rewriting that descriptor
to a different base MUST change the actual final read. No utility/state patch.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,re,struct
from pathlib import Path
from common import ROOT
from build_v2 import layout
from v2_code_map import code_symbols,tight_bias_offset,tight_cursor_ip
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from unicorn import UC_HOOK_CODE


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--expect-miss',action='store_true',help='Characterize the old same-descriptor invalidation')
    p.add_argument('--cache-sequence',action='store_true',help='Warm an accessed descriptor,then reload twice;the changed case rewrites it after warming')
    p.add_argument('--expect-descriptor-hits',action='store_true',help='Require actual cached validation hits as well as the independent CPU/fullRAM oracle')
    p.add_argument('--unrelated-write',action='store_true',help='Guest writes outside the warmed descriptor but on the same physical/code page')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    exe=a.exe.read_bytes();m=layout(exe[32:]);text=a.exe.with_name('native.map').read_text();symbols=code_symbols(text,m);bias=tight_bias_offset(exe)
    names={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',text,re.M)}
    rows=[];record=dict(complete=False,EXE=hashlib.sha256(exe).hexdigest(),cases=rows,bound=60,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    save()
    for changed in(False,True):
        assert time.monotonic()-START<60
        prefix=bytes.fromhex('fa0f0116b87d66b8110000000f22c0ea807c0800')
        body=bytes.fromhex('b810008ed8c706004034128b1e0040')+(bytes.fromhex('8ed8')if a.cache_sequence else b'')+(bytes.fromhex('c606e07da5')if a.unrelated_write else b'')+(bytes.fromhex('c706d27d0010')if changed else b'')+bytes.fromhex('8ed8')+(bytes.fromhex('8ed8')if a.cache_sequence else b'')+bytes.fromhex('8b0e0040f4')
        boot=bytearray(512);boot[:len(prefix)]=prefix;boot[0x80:0x80+len(body)]=body
        boot[0x1b8:0x1be]=struct.pack('<HI',23,0x7dc0)
        boot[0x1c8:0x1d8]=bytes.fromhex('ffff0000009a0000ffff000000920000');boot[510:]=b'\x55\xaa'
        cold=owned_removable_firmware(initial(boot,a.rom.read_bytes(),9));want_ram=bytearray(cold)
        want_ram[0x4000:0x4002]=b'\x34\x12';want_ram[0x7dcd]=0x9b;want_ram[0x7dd5]=0x93
        if changed:want_ram[0x7dd2:0x7dd4]=b'\0\x10'
        if a.unrelated_write:want_ram[0x7de0]=0xa5
        ip=0x7c80+len(body);target=ip-5;want=literal([0x10,0 if changed else 0x1234,0,0x1234,0x7c00,0,0,0],flags=2,ip=ip,retired=(13 if changed else 12)+(2 if a.cache_sequence else 0)+int(a.unrelated_write))
        want['segments'][1]=8;want['segments'][3]=0x10;want['bases'][3]=0x1000 if changed else 0
        want.update(cr0=0x11,tables=[[23,0x7dc0],[0x3ff,0]])
        misses=[];installed=[False];reads=[];hits=[]
        def observe(u,pc,size,unused):
            if installed[0]:return
            installed[0]=True
            def missed(machine,address,length,unused):
                consumed=machine.mem_read(0x10100+m['data_file_offset']+names['v2_tight_memory_length'],1)[0]
                if tight_cursor_ip(machine,m,bias,consumed)==target:misses.append(target)
            at=0x10100+symbols['v2_tight_memory_miss']['PC'];u.hook_add(UC_HOOK_CODE,missed,begin=at,end=at)
            def descriptor_read(machine,address,length,unused):
                if machine.mem_read(0x10100+m['data_file_offset']+names['v2_operand_width'],1)==b'\x08'and machine.mem_read(0x10100+m['data_file_offset']+names['v2_page_system'],1)==b'\x01':reads.append(address)
            for n,site in symbols.items():
                if n.endswith('_operand_ready.linear_ready')and site['section']=='.cold':
                    at=0x10100+site['PC'];u.hook_add(UC_HOOK_CODE,descriptor_read,begin=at,end=at)
            if 'v2_descriptor_cache_hit'in symbols:
                at=0x10100+symbols['v2_descriptor_cache_hit']['PC']
                u.hook_add(UC_HOOK_CODE,lambda machine,address,length,unused:hits.append(address),begin=at,end=at)
        g=run(exe,bytes(boot)+bytes(737280-512),initial_RAM=cold,observer=observe,observer_points=('step',),host_clock=lambda:0,seconds=20,native_guard=4000000)
        row=dict(changed_descriptor=changed,expected=want,actual=g['state'],misses=misses,descriptor_read_calls=len(reads),descriptor_cache_hits=len(hits),report=g['report'],PASS=False);rows.append(row);save()
        assert g['state']==want and g['effective_RAM']==want_ram,(changed,g['state'],want)
        assert g['scratch']==bytes(8388608)and g['native_completed']and g['exit_code']==0 and g['stop']==1
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
        assert g['pending']==g['ISR']==g['shadow']==0
        assert misses==([target]if changed or a.expect_miss else[]),(changed,misses,target)
        if a.cache_sequence:
            assert len(hits)==((1 if changed else 2)if a.expect_descriptor_hits else 0),(changed,hits)
            assert len(reads)==((4 if changed else 3)if a.expect_descriptor_hits else 5),(changed,reads)
        row['PASS']=True;save()
    record.update(complete=True,seconds=time.monotonic()-START);save();print('PASS two cold protected reload CPU/fullRAM/accessed/SMC/lifetime literals')


if __name__=='__main__':main()
