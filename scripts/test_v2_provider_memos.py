"""Cold public scalar-memo lifetime across an unrelated provider fill.

Full architectural/RAM expectations are literal. Native read-only probes
separately test the internal performance contract: a still-resident, unchanged
ES page retains its explicit read proof when DS fills a different page.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,re,struct
from pathlib import Path
from common import ROOT
from build_v2 import layout
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_bios_post import initial
from v2_harness import run
from v2_code_map import code_symbols,tight_bias_offset,tight_cursor_ip
from v2_price_trace import price_trace
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_CX


def public_case(v86,valid_endpoint=False,working_set=False,reload_segment=None):
    assert not(working_set and reload_segment)
    reload_code=(b'\xb8'+struct.pack('<H',0x800 if reload_segment=='same'else 0x900)+bytes.fromhex('8ec0b80000'))if reload_segment else b''
    if working_set and not v86:
        # Four DS pages,then two rotations through four ES read pages and
        # a final read of page0. All memory/register/FLAGS results are literal.
        code=bytes.fromhex('fab800108ed88ec0bf0004b90400c705341281c70010e2f6bf0004b90800268b1d81c7001081e7ff3fe2f3268b1df4')
        want=literal([0x1000,0,0,0x1234,0x7c00,0,0,0x400],flags=6,ip=0x7c00+len(code),retired=54)
        want['segments']=[0x1000,0,0,0x1000,0,0];want['bases']=[0x10000,0,0,0x10000,0,0]
        return code,want,{0x10400+i*4096:b'\x34\x12'for i in range(4)},0x7c00+len(code)-4,1
    prefix=bytes.fromhex('fab800088ec0b800098ed826c7060000341226a10000a10000')
    prefix+=reload_code
    final_ip=0x7c00+len(prefix)
    code=prefix+bytes.fromhex('268b1e0000f4')
    expected=literal([0,0,0,0 if reload_segment=='changed'else 0x1234,0x7c00,0,0,0],flags=2,ip=0x7c00+len(code),retired=10+(3 if reload_segment else 0))
    expected['segments']=[0x900 if reload_segment=='changed'else 0x800,0,0,0x900,0,0]
    expected['bases']=[0x9000 if reload_segment=='changed'else 0x8000,0,0,0x9000,0,0]
    if not v86:return code,expected,{0x8000:b'\x34\x12'},final_ip,1
    # Independent present-user page equations. Table walks are physical;
    # supervisor frame5 contains the actual nine-dword IRETD frame.
    endpoint=bytes.fromhex('0facc000'if valid_endpoint else'0f0b')
    payload=bytes.fromhex('26c7060000341226a10000a10000')+reload_code+bytes.fromhex('268b1e0000')+endpoint
    frame=[0x500,0,0x23002,0x9000,0,0x800,0x900,0,0]
    if working_set:
        payload=bytes.fromhex('bf0004b90400c705341281c70010e2f6bf0004b90800268b1d81c7001081e7ff3fe2f3268b1d')+endpoint
        frame[5]=frame[6]=0x1000 # original IRETD order:ES,DS,FS,GS
    prep=[b'\xfa']
    prep += [bytes.fromhex('66c706')+struct.pack('<HI',0x5000+i*4,v)for i,v in enumerate(frame)]
    prep += [bytes.fromhex('be807dbf0005'),b'\xb9'+struct.pack('<H',len(payload)),bytes.fromhex('f3a4')]
    # The first prep byte string above encodes two MOV instructions.
    extra_prep=1
    prep += [bytes.fromhex('b800308ec02666c706000007100300')]
    extra_prep+=2              # MOV AX,3000 / MOV ES,AX / MOV DWORD ES:[0]
    prep += [bytes.fromhex('b800318ec0')];extra_prep+=1
    ptes={0:7,5:0x5003,7:0x7007,8:0x8007,9:0x9007}
    if working_set:ptes={0:7,5:0x5003,7:0x7007,**{0x10+i:(0x40+i*2)*4096+7 for i in range(4)}}
    prep += [bytes.fromhex('2666c706')+struct.pack('<HI',i*4,v)for i,v in ptes.items()]
    prep += [bytes.fromhex('66b800000300'),bytes.fromhex('0f22d8'),
             bytes.fromhex('0f0116d87d'),bytes.fromhex('66b811000080'),
             bytes.fromhex('0f22c0'),bytes.fromhex('ea007d0800')]
    regs=[0xaabb0000,0x11221000,0x55667788,0x99aa0001,
          0x5000,0x12345678,0xabcdef01,0x88776655]
    entry=[bytes.fromhex('b81000'),bytes.fromhex('8ed0')]
    entry += [bytes((0x66,0xb8+i))+struct.pack('<I',v)for i,v in enumerate(regs)]
    entry += [bytes.fromhex('66cf')]
    b=bytearray(b''.join(prep));assert len(b)<=0x100
    b+=bytes(0x100-len(b))+b''.join(entry);assert len(b)<=0x180
    b+=bytes(0x180-len(b))+payload;assert len(b)<=0x1d8
    b+=bytes(0x1d8-len(b))+struct.pack('<HI',0x17,0x7de0)+bytes(2)
    b+=bytes(8)+bytes.fromhex('ffff0000009a0000ffff000000920000')
    regs[0]=0xaabb0000;regs[3]=0x99aa1234;regs[4]=0x9000
    if reload_segment=='changed':regs[3]=0x99aa0000
    if working_set:regs[1]=0x11220000;regs[7]=0x88770400
    expected=literal(regs,flags=0x23006 if working_set else 0x23002,ip=0x500+len(payload)-len(endpoint),
                     retired=len(prep)+extra_prep+len(entry)+(49 if working_set else 4)+(3 if reload_segment else 0))
    expected.update(segments=[0x1000,0,0,0x1000,0,0]if working_set else[0x800,0,0,0x900,0,0],bases=[0x10000,0,0,0x10000,0,0]if working_set else[0x8000,0,0,0x9000,0,0],
                    cr0=0x80000011,cr3=0x30000,CPL=3,tables=[[0x17,0x7de0],[0x3ff,0]])
    if reload_segment=='changed':expected['segments'][0]=0x900;expected['bases'][0]=0x9000
    changes={0x500:payload,0x5000:struct.pack('<9I',*frame),0x8000:b'\x34\x12',
             0x7ded:b'\x9b',0x7df5:b'\x93',0x30000:struct.pack('<I',0x31027)}
    if working_set:
        changes.pop(0x8000)
        changes.update({(0x40+i*2)*4096+0x400:b'\x34\x12'for i in range(4)})
    for i,v in ptes.items():changes[0x31000+i*4]=struct.pack('<I',v|(0x60 if(i==7 or(i>=0x10 if working_set else i==8))else 0x20))
    return bytes(b),expected,changes,0x500+len(payload)-len(endpoint)-(3 if working_set else 5),2


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--expect-clear',action='store_true',help='Characterize the old conservative behavior,not a retained-memo PASS')
    p.add_argument('--v86',action='store_true',help='Actual protected IRETD into paged CPL3 V86;literal frames,permissions and A/D effects')
    p.add_argument('--valid-endpoint',action='store_true',help='New public valid-unimplemented SHRD terminator;the historical UD2/STOP2 oracle remains unchanged by default')
    p.add_argument('--working-set',action='store_true',help='Literal four-page rotation;fullCPU/RAM plus final read hit/miss,using discontiguous user frames in V86')
    p.add_argument('--reload-segment',choices=('same','changed'),help='Original guest MOV ES reload before final read;complete CPU/RAM oracle unchanged except explicit instructions/selector')
    p.add_argument('--expect-reload-miss',action='store_true',help='Characterize the old same-selector invalidation;not a successful retained-proof check')
    a=p.parse_args();assert not a.out.exists()
    paths=[a.exe,a.exe.with_name('native.map'),a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/v2_code_map.py',ROOT/'scripts/v2_price_trace.py',ROOT/'scripts/cycles8088.py']
    H=lambda b:hashlib.sha256(b).hexdigest()
    pins={str(p):H(p.read_bytes())for p in paths}
    # CLI;ES=0800;DS=0900;ES:[0]=1234;read ES;fill DS;read ES again;HLT.
    code,expected,changes,final_ip,stop=public_case(a.v86,a.valid_endpoint,a.working_set,a.reload_segment)
    sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
    cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9))
    ram=bytearray(cold)
    for at,value in changes.items():ram[at:at+len(value)]=value
    raw=a.exe.read_bytes();m=layout(raw[32:]);data=0x10100+m['data_file_offset']
    syms={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',a.exe.with_name('native.map').read_text(),re.M)}
    syms.update({n:r['PC']for n,r in code_symbols(a.exe.with_name('native.map').read_text(),m).items()})
    bias=tight_bias_offset(raw)
    seen=[];misses=[];installed=[False];trace=[];trace_cx=[];tracing=[False];trace_end=[None]
    def install(u,pc,size,unused):
        if installed[0]:return
        installed[0]=True
        def observe(machine,address,size,unused):
            word=lambda at:int.from_bytes(machine.mem_read(at,2),'little')
            if address==0x10100+syms['v2_read_page']and word(data+syms['v2_request_page'])==9:
                es_record=syms['v2_scalar_memos']+(0 if'scalar_saved_memos'in m else(8&(m.get('scalar_pages',1)-1))*m.get('scalar_entry_bytes',26))
                seen.append(dict(ES_read_memo_frame=word(data+es_record),
                                 physical_page8_frame=word(data+m['physical']+16)))
            consumed=word(data+syms['v2_tight_memory_length'])&255
            if address==0x10100+syms['v2_tight_memory_miss']and tight_cursor_ip(machine,m,bias,consumed)==final_ip:
                misses.append(final_ip)
        for n in ('v2_read_page','v2_tight_memory_miss'):
            u.hook_add(UC_HOOK_CODE,observe,begin=0x10100+syms[n],end=0x10100+syms[n])
        ends={0x10100+syms[n]for n in ('v2_tight_commit','v2_complex_retire_publish')}
        ends.update(0x10100+pc for n,pc in syms.items()if re.fullmatch(r'v2_tight_retire_\d+',n))
        def operation(machine,address,size,unused):
            if address==0x10100+syms['v2_tight_prefix_memory']and tight_cursor_ip(machine,m,bias,1)==final_ip:
                assert not trace
                tracing[0]=True
            if not tracing[0]:return
            if address in ends:
                tracing[0]=False;trace_end[0]=address;return
            trace.append((address,bytes(machine.mem_read(address,size))))
            trace_cx.append(machine.reg_read(UC_X86_REG_CX))
            assert len(trace)<4096,'Bounded one-operation cost trace'
        u.hook_add(UC_HOOK_CODE,operation,begin=0x10100,end=0x10100+m['data_file_offset']-1)
    a.out.mkdir();record=dict(complete=False,qualification=__doc__,source_pins=pins,
                            old_behavior_expected=a.expect_clear,V86=a.v86,expected=expected,final_read_IP=final_ip,bound_seconds=30,segment_reload=a.reload_segment,expected_reload_miss=a.expect_reload_miss)
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    save()
    try:
        g=run(raw,image,initial_RAM=cold,observer=install,observer_points=('step',),
              host_clock=lambda:0,seconds=max(.1,30-(time.monotonic()-START)),native_guard=4000000)
        record.update(actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')},
                      provider_observations=seen,final_read_fast_misses=misses)
        save()
        for n in('effective_RAM','scratch','screen'):(a.out/(n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
        assert g['native_completed']and g['state']==expected,(g['state'],expected)
        assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        assert g['exit_code']==(2 if a.v86 else 0) and g['stop']==stop and not g['handles']and not g['allocations']and not g['scratch_exists']
        assert g['INT24_restored']and g['input_unchanged']and g['pending']==g['ISR']==g['shadow']==0
        if a.working_set:
            assert not seen
            expected_misses=[final_ip]if m.get('scalar_pages',1)==1 or('scalar_saved_memos'in m and not a.v86 and not m.get('scalar_recent_on_miss'))else[]
            assert misses==expected_misses,(misses,expected_misses)
            record['working_set_final_read_hit']=not misses
        elif a.expect_clear:
            assert len(seen)==1 and seen[0]['physical_page8_frame']!=0
            assert seen[0]['ES_read_memo_frame']==0 and misses==[final_ip]
        else:
            assert len(seen)==1 and seen[0]['physical_page8_frame']!=0
            assert seen[0]['ES_read_memo_frame']==seen[0]['physical_page8_frame']
            assert misses==([final_ip]if a.expect_reload_miss or a.reload_segment=='changed'else[])
        assert trace and trace_end[0]is not None
        record.update(complete=True,architectural_literal_PASS=True,memo_retention_PASS=not a.expect_clear,
                      segment_reload_hit=(not misses)if a.reload_segment else None,
                      hit_operation_estimated_clocks=price_trace(trace,trace_end[0],trace_cx),
                      hit_operation_native_bytes=[raw.hex()for pc,raw in trace],
                      hit_operation_scope='All loaded native code domains from prefix fetch/EA/preflight through operation until retirement;not retirement,top-level dispatch or native timing. Earlier main-CS-only traces omitted cold callees on a miss.')
    except BaseException as e:record['error']=repr(e);raise
    finally:
        record.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(p).read_bytes())==h for p,h in pins.items()));save()
    print('PASS literal CPU/RAM;'+('working-set final hit '+str(record['working_set_final_read_hit'])if a.working_set else'memo retention '+str(record['memo_retention_PASS'])),flush=True)


if __name__=='__main__':main()
