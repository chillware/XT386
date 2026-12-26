"""Actual standalone v2 MZ cold loading/ownership/public execution controls."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,re,struct
from pathlib import Path
from common import ROOT
from v2_harness import run,outer_allocation_layout
from test_v2_core import literal,shift_cases,pointer_cases,bios_disk_cases,multiply_cases,divide_cases,pop_rm_cases,bios_memory_cases,far_return_cases,bios_video_cases,far_jump_memory_cases,bios_unavailable_cases,rom_serial_cases,far_call_cases,status_transfer_cases,bios_keyboard_cases
from test_bios_post import initial
from test_v2_core import owned_firmware
from test_v2_core import paced_repeat_case,port_cases,unassigned_port_cases,memory_bios_cases,msw_cases,real_string_fault_cases,pic_interrupt_case,table_cases,nmi_cases,segment_cases

SHA=lambda b:hashlib.sha256(b).hexdigest()


def main():
    from test_v2_core import owned_firmware as legacy_firmware
    from test_v2_floppy_media import owned_removable_firmware
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--removable-firmware',action='store_true',help='Explicit W1 removable-drive ROM parameter-table inventory')
    p.add_argument('--shifts',action='store_true')
    p.add_argument('--allocator',action='store_true',help='Independent outer-DOS allocation boundary literals and one unchanged cold public MZ')
    p.add_argument('--memory-counters',action='store_true',help='Literal cold zero/backing/spill/distinct-page counters with complete CPU/RAM and provider failure')
    p.add_argument('--memory-windows',action='store_true',help='Literal resident/evicted RAM working sets sampled at existing cold boundaries;no new event cadence')
    p.add_argument('--scalar-memo',action='store_true',help='Literal cache-width/high-offset/segment-reload boundaries, also run on frozen pre-cache MZ')
    p.add_argument('--cache-provider',action='store_true',help='Cold actual late page-provider error/short with earlier stores and real pending clock edge retained')
    p.add_argument('--string-provider',action='store_true',help='Use warmed ordinary STOS and a later checked store/load miss for the provider controls')
    p.add_argument('--expect-string-fast',action='store_true',help='Require two observed completed ordinary-string memo hits in each provider case')
    p.add_argument('--far-provider',action='store_true',help='Literal completed far frame/context retained when the target fetch fails')
    p.add_argument('--expect-far-provider-fast',action='store_true',help='Require the actual completed resident far-call frame before the provider failure')
    p.add_argument('--scalar-address16-limit',action='store_true',help='Public large-limit/nonaligned segment: address16 wraps between instructions, not within a word')
    p.add_argument('--tight-segment-registers',action='store_true',help='Cold literal segment loads and 16-bit readback with preserved high halves')
    p.add_argument('--v86-disk-checked-case',type=Path,help='Integrate completed literal public disk cases into the standalone cold MZ; never restore CPU state')
    p.add_argument('--decimal-checked-case',type=Path,help='Cold MZ paged V86 DAA/DAS literal integration')
    p.add_argument('--v86-key-events-checked-case',type=Path,help='Cold MZ actual source-word/IRQ09/reflection/make-break integration')
    p.add_argument('--v86-keyboard-checked-case',type=Path,help='Cold MZ integration of reflected BIOS16 ring fixtures,not physical input')
    p.add_argument('--v86-video-checked-case',type=Path,help='Cold MZ integration of checked reflected text-video public oracles')
    p.add_argument('--v86-memory-query-checked-case',type=Path,help='Cold MZ integration of the checked reflected register-query public oracle')
    p.add_argument('--v86-irq-clock-case',type=Path,help='Cold standalone integration of the literal retirement-clock IRQ/handler/EOI/IRETD case')
    p.add_argument('--v86-irq-rf-clock',action='store_true',help='Select the independently checked RF1 actual-clock fixture instead of RF0')
    p.add_argument('--require-v86-quiescent',action='store_true',help='Existing IRQ clock oracle plus exactly124 V86 fast retirements after its handler returns;no clock/IRQ state changes')
    p.add_argument('--tight-memory',action='store_true',help='Literal mixed ModRM memory operations, DS/SS, FLAGS/high halves and crossed word')
    p.add_argument('--tight-prefix-alu',action='store_true',help='Independent warm segment-override and accumulator-immediate ALU literals')
    p.add_argument('--tight-memory-alu',action='store_true',help='Independent warm-page byte/word ALU edge vectors in both directions')
    p.add_argument('--prefix-code-write',action='store_true',help='Single literal CS-prefixed write invalidates the currently executing offset0 page')
    p.add_argument('--zero-code-window',action='store_true',help='Literal offset0 code-write invalidation and short protectedCS fetch limit')
    p.add_argument('--heartbeat-video',action='store_true',help='Actual65536 heartbeat followed by guest aperture reads/write and retained IRQ')
    p.add_argument('--handoff-window',action='store_true',help='Literal indirect branch into a short new code-page tail')
    p.add_argument('--warm-lods',action='store_true',help='Literal byte/word LODS page change, warm reuse, DF and unused-ES control')
    p.add_argument('--warm-lods-limit',action='store_true',help='Cached LODSB atFFFF followed by nonretiring LODSW limit frontier')
    p.add_argument('--warm-lods-byte',action='store_true',help='Repeated same-page byte LODS in both DF directions')
    p.add_argument('--branch-clock-page',action='store_true',help='Literal cross-page near jump on the exact256th retirement with clock work due')
    p.add_argument('--multiply',action='store_true')
    p.add_argument('--divide',action='store_true')
    p.add_argument('--pop-memory',action='store_true')
    p.add_argument('--pointers',action='store_true')
    p.add_argument('--bios-disk',action='store_true')
    p.add_argument('--bios-memory',action='store_true')
    p.add_argument('--bios-video',action='store_true')
    p.add_argument('--bios-unavailable',action='store_true')
    p.add_argument('--rom-execution',action='store_true')
    p.add_argument('--far-return',action='store_true')
    p.add_argument('--far-call',action='store_true')
    p.add_argument('--status-transfer',action='store_true')
    p.add_argument('--bios-keyboard',action='store_true')
    p.add_argument('--incomplete-export',action='store_true')
    p.add_argument('--paced-repeat',action='store_true')
    p.add_argument('--ports',action='store_true')
    p.add_argument('--memory-bios',action='store_true')
    p.add_argument('--msw',action='store_true')
    p.add_argument('--real-string-faults',action='store_true')
    p.add_argument('--pic',action='store_true')
    p.add_argument('--tables',action='store_true')
    p.add_argument('--ss-control',action='store_true')
    p.add_argument('--unassigned-ports',action='store_true')
    p.add_argument('--far-jump',action='store_true')
    p.add_argument('--disk-geometry',action='store_true')
    p.add_argument('--bulk',action='store_true');p.add_argument('--repeat',action='store_true');p.add_argument('--strings',action='store_true');p.add_argument('--memory',action='store_true');p.add_argument('--core',action='store_true');p.add_argument('--ea32',action='store_true');p.add_argument('--flow',action='store_true');p.add_argument('--window',action='store_true');p.add_argument('--data',action='store_true');p.add_argument('--segments',action='store_true');p.add_argument('--indirect',action='store_true');p.add_argument('--events',action='store_true');p.add_argument('--timer',action='store_true');p.add_argument('--outer-midnight',action='store_true');p.add_argument('--rom',type=Path);a=p.parse_args()
    assert not a.outer_midnight or a.timer
    owned_firmware=owned_removable_firmware if a.removable_firmware else legacy_firmware
    assert not a.string_provider or a.cache_provider
    assert not a.far_provider or(a.cache_provider and not a.string_provider)
    assert not a.expect_far_provider_fast or a.far_provider
    assert not a.expect_string_fast or a.string_provider
    assert not a.require_v86_quiescent or a.v86_irq_clock_case
    a.out.mkdir(parents=True,exist_ok=False);exe=a.exe.read_bytes()
    inputs=[a.exe,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_core.py']
    if a.multiply or a.divide:inputs.append(ROOT/'scripts/test_muldiv.py')
    pins={str(p.resolve()):SHA(p.read_bytes())for p in inputs};rows=[]
    def save(complete=False):
        (a.out/'result.json').write_text(json.dumps(dict(complete=complete,EXE=SHA(exe),cases=rows,source_pins=pins,source_bookends=all(SHA(Path(k).read_bytes())==v for k,v in pins.items()),seconds=time.monotonic()-START,qualification=__doc__),indent=2)+'\n')
    if a.far_provider:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        site=None
        if a.expect_far_provider_fast:
            from build_v2 import layout
            from v2_code_map import code_symbols
            from unicorn import UC_HOOK_CODE
            from unicorn.x86_const import UC_X86_REG_DS,UC_X86_REG_SS,UC_X86_REG_EFLAGS
            mapfile=a.exe.with_name('native.map')
            for f in(mapfile,ROOT/'scripts/build_v2.py',ROOT/'scripts/v2_code_map.py'):pins[str(f.resolve())]=SHA(f.read_bytes())
            site=0x10100+code_symbols(mapfile.read_text(),layout(exe[32:]))['v2_tight_far_call_frame_ready']['PC']
        # Three-frame clock:target3 is spilled while code7 is refetched after
        # the data2 store. CALL writes cached SS1. Fetch3 then spills SS1;
        # write failure preserves the frame,read failure follows its full spill.
        code=bytes.fromhex('fac6060030f4bc00205058c6060020a59a00300000f4')
        sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
        for operation,position in(('write',0x1000),('read',0x3000)):
            for error in(5,None):
                remaining=START+120-time.monotonic();assert remaining>0
                cold=owned_firmware(initial(sector,rom,9));expected=bytearray(cold)
                expected[0x3000]=0xf4;expected[0x2000]=0xa5
                expected[0x1ffc:0x2000]=bytes.fromhex('157c0000')
                backing=bytearray(8388608);backing[0x3000]=0xf4
                if operation=='read':backing[0x1000:0x2000]=expected[0x1000:0x2000]
                wanted=literal([0,0,0,0,0x1ffc,0,0,0],ip=0x3000,retired=7)
                hits=[];installed=[False]
                def observe(u,pc,size,m):
                    if installed[0]:return
                    installed[0]=True
                    def completed(machine,address,size,unused):
                        assert machine.reg_read(UC_X86_REG_DS)==machine.reg_read(UC_X86_REG_SS)
                        assert not machine.reg_read(UC_X86_REG_EFLAGS)&0x400
                        hits.append(address)
                    u.hook_add(UC_HOOK_CODE,completed,begin=site,end=site)
                g=run(exe,image,initial_RAM=cold,host_clock=lambda:0,
                    fail=dict(operation=operation,position=position,partial=10,error=error),
                    outer_frame_paragraphs=1024,observer=observe if site is not None else None,
                    observer_points=('step',),seconds=min(15,remaining),native_guard=64000000)
                name='far-target-'+operation+('-error'if error else'-short')
                row=dict(name=name,PASS=False,code_hex=code.hex(),expected=wanted,
                    actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')},
                    fast_frames=hits,RAM_equal=g['effective_RAM']==expected,backing_equal=g['scratch']==backing,
                    qualification='Completed CALL retires before target-fetch native fatal;no PIC event scheduled,pending1 controls separate.')
                rows.append(row);save()
                if not row['RAM_equal']or not row['backing_equal']:
                    for k in('effective_RAM','scratch','screen'):(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
                assert g['state']==wanted and row['RAM_equal']and row['backing_equal'],row
                assert g['screen']==cold[0xb8000:0xbc000]and g['stop']==3 and g['exit_code']==2 and g['native_completed']
                native_error=re.search(r'^NATIVEERR=([0-9A-F]{4})\r?$',g['report'],re.M)
                assert native_error and int(native_error.group(1),16)==(error if error is not None else 0xff01)
                assert g['protected_diagnostic']==dict(vector=65535,error=0,reason=0)
                assert g['diagnostic']['bytes_read']==0 # target instruction was not fetched
                assert g['pending']==g['ISR']==g['shadow']==0
                assert len(g['provider_failures'])==1
                f=g['provider_failures'][0];assert f['operation']==operation and f['position']==position and f['actual_partial_bytes']==10 and f['error']==error
                if a.expect_far_provider_fast:assert len(hits)==1,hits
                assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
                row['PASS']=True;save();print('PASS completed far CALL survives',name,flush=True)
        save(True);return
    if a.cache_provider:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        for operation in('write','read'):
            for error in(5,None):
                assert time.monotonic()<START+120
                prefix=bytes.fromhex('fab9800090e2fdb83412a30010b87856a30020b8bc9aa30030')
                code=prefix+(bytes.fromhex('a10010')if operation=='read'else b'')+b'\xf4'
                if a.string_provider:
                    prefix=bytes.fromhex('fab9800090e2fdb83412bf0010aaaa'+'bf0020aaaa'+'bf0030')
                    code=prefix+(bytes.fromhex('aabe0010ac')if operation=='read'else b'\xaa')+b'\xf4'
                sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
                cold=owned_firmware(initial(sector,rom,9));expected=bytearray(cold)
                for at,value in((0x1000,0x1234),(0x2000,0x5678),(0x3000,0x9abc)):expected[at:at+2]=value.to_bytes(2,'little')
                backing=bytearray(8388608);backing[0x1000:0x1002]=b'\x34\x12'
                if operation=='read':backing[0x2000:0x2002]=b'\x78\x56'
                wanted=literal([0x9abc,0,0,0,0x7c00,0,0,0],ip=0x7c19,retired=264)
                if a.string_provider:
                    expected=bytearray(cold);backing=bytearray(8388608)
                    for at in(0x1000,0x2000):expected[at:at+2]=b'44'
                    expected[0x3000]=0x34
                    backing[0x1000:0x1002]=b'44'
                    if operation=='read':
                        backing[0x2000:0x2002]=b'44'
                    # The three-frame clock evicts code7 for the third store.
                    # The failed page1 spill occurs while refetching the next
                    # instruction,after that store;never erase its byte/count.
                    wanted=literal([0x1234,0,0,0,0x7c00,0,0x1000 if operation=='read'else 0,0x3001],
                        ip=0x7c00+len(code)-(2 if operation=='read'else 1),retired=268 if operation=='read'else 267)
                retired=[0];active=[False]
                fast_hits=[];string_fast_site=None;hooked=[False]
                if a.string_provider:
                    from build_v2 import layout
                    from v2_code_map import code_symbols
                    from unicorn import UC_HOOK_CODE
                    symbol=code_symbols(a.exe.with_name('native.map').read_text(),layout(exe[32:])).get('v2_tight_string_finish')
                    if symbol:string_fast_site=0x10100+symbol['PC']
                def observe(u,pc,size,m):
                    if not hooked[0]and string_fast_site is not None:
                        hooked[0]=True
                        u.hook_add(UC_HOOK_CODE,lambda machine,address,size,unused:fast_hits.append(address),begin=string_fast_site,end=string_fast_site)
                    if pc==m['step']:active[0]=True
                    if active[0]:retired[0]=int.from_bytes(u.mem_read(0x10100+m['data_file_offset']+m['arch']+136,4),'little')
                failure=dict(operation=operation,position=0x1000,partial=10,error=error)
                g=run(exe,image,initial_RAM=cold,fail=failure,host_clock=lambda:int(retired[0]>=256),
                      observer=observe,outer_frame_paragraphs=1024,
                      seconds=min(15,max(.1,START+120-time.monotonic())),native_guard=64000000)
                name='late-'+operation+('-error'if error is not None else'-short')
                row=dict(name=name,PASS=False,expected=wanted,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')},qualification='Native outer-DOS reply fixture,not guest PF or physical disk failure. Actual10bytes survive;previous guest stores and a clock-produced pending IRQ remain. No guest/cache injection.');rows.append(row);save()
                row['ordinary_string_fast_hits']=fast_hits
                for domain in('effective_RAM','scratch','screen'):(a.out/(name+'-'+domain+'.gz')).write_bytes(gzip.compress(g[domain],mtime=0))
                assert g['native_completed']and g['state']==wanted,(name,g['state'],wanted)
                assert g['effective_RAM']==expected and g['scratch']==backing and g['screen']==cold[0xb8000:0xbc000],name
                assert g['stop']==3 and g['native_error']==(5 if error is not None else 0xff01)and g['exit_code']==2
                assert g['pending']==1 and g['ISR']==g['shadow']==0 and'IRQCOUNT=00000000\r\n'in g['report']
                partial=('3434'if a.string_provider else'3412')+'00'*8
                assert g['provider_failures']==[dict(operation=operation,position=0x1000,requested=4096,actual_partial_bytes=10,error=error,partial_hex=partial)]
                if a.expect_string_fast:assert len(fast_hits)==2,(name,fast_hits)
                assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['input_unchanged']and g['INT24_restored']
                row['PASS']=True;save();print('PASS cold MZ provider',name,flush=True)
        save(True);return
    if a.heartbeat_video:
        code=bytes.fromhex('fab9008090e2fdb800b88ec026a17400268b16760026c7067400415af4')
        sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
        (a.out/'memory.img').write_bytes(image);cold=owned_firmware(initial(sector,a.rom.read_bytes(),9));samples=[0]
        def clock():
            value=0 if samples[0]<2 else 1;samples[0]+=1;return value
        expected=literal([0x0720,0,0x0720,0,0x7c00,0,0,0],ip=0x7c1d,retired=65544)
        expected['segments'][0]=0xb800;expected['bases'][0]=0xb8000
        g=run(exe,image,initial_RAM=cold,host_clock=clock,seconds=15,native_guard=64000000)
        row=dict(name='heartbeat-underlay-after65536',PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
        for k in('effective_RAM','scratch','screen'):(a.out/(k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
        cold[0xb8074:0xb8076]=bytes.fromhex('415a')
        assert g['state']==expected,(g['state'],expected)
        assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        assert g['pending']==1 and g['ISR']==g['shadow']==0
        assert 'HEARTBEATS=00000001\r\n'in g['report']and 'HEARTBEAT_RETIRED=00010000\r\n'in g['report']
        assert g['exit_code']==0 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        row['PASS']=True;save(True);print('PASS actual heartbeat/guest-underlay/fullRAM/pending',SHA(exe),flush=True);return
    if a.zero_code_window or a.prefix_code_write:
        cases=(
            ('offset0-self-write',bytes.fromhex('fa66c706008090c6060066c706048080f4ebf8e9ea03'),literal(ip=0x8001,retired=8),{0x8000:bytes.fromhex('f4c6060080f4ebf8')},1,False),
            ('short-CS-excludes-byte3',bytes.fromhex('fa66c7060080b83412f40f0116007d66b8110000000f22c0ea00000800'),literal([0x1234,0,0,0,0x7c00,0,0,0],ip=3,retired=7),{0x8000:bytes.fromhex('b83412f4'),0x7d15:b'\x9b'},2,True))
        if a.prefix_code_write:
            cases=(('CS-prefix-offset0-self-write',bytes.fromhex('fa2e66c7060080902ec6062e66c70604800080f4eb2ec6060880f7e9e203'),literal(ip=0x8001,retired=9),{0x8000:bytes.fromhex('f42ec6060080f4ebf7')},1,False),)
        for name,code,expected,changes,stop,gdt in cases:
            sector=bytearray(code.ljust(510,b'\0')+b'\x55\xaa')
            if gdt:
                sector[0x100:0x108]=bytes.fromhex('0f00087d00000000')
                sector[0x108:0x110]=bytes(8)
                sector[0x110:0x118]=bytes.fromhex('02000080009a0000')
                expected['segments'][1]=8;expected['bases'][1]=0x8000;expected['limits'][1]=2
                expected['tables'][0]=[15,0x7d08];expected['cr0']=0x11
            image=bytes(sector)+bytes(737280-512);(a.out/(name+'.img')).write_bytes(image)
            cold=owned_firmware(initial(sector,a.rom.read_bytes(),9));g=run(exe,image,initial_RAM=cold,seconds=15,native_guard=32000000)
            row=dict(name=name,PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
            for k in('effective_RAM','scratch','screen'):(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            for at,value in changes.items():cold[at:at+len(value)]=value
            assert g['state']==expected,(name,g['state'],expected)
            assert g['stop']==stop and g['exit_code']==(2 if stop==2 else 0)
            assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save();print('PASS',name,flush=True)
        save(True);return
    if a.tight_memory_alu or a.tight_prefix_alu:
        for bits in (8,16):
            mask=(1<<bits)-1;width=bits//8;wide=int(bits==16)
            for name,opcode,left,right,carry,value,flags in (
                ('ADD',0x00,mask,1,0,0,0x57),('OR',0x08,mask,1,0,mask,0x86),
                ('ADC',0x10,mask,0,1,0,0x57),('SBB',0x18,0,0,1,mask,0x97),
                ('AND',0x20,mask,1,0,1,2),('SUB',0x28,mask,1,0,mask-1,0x82),
                ('XOR',0x30,mask,1,0,mask-1,0x82),('CMP',0x38,mask,1,0,mask,0x82)):
                full=lambda x:(0xa5360000 if wide else 0xa5367800)|x
                variants=[(b'',None,None)]if not a.tight_prefix_alu else [(bytes([pr]),seg,sel)for pr,seg,sel in ((0x26,0,0x20),(0x2e,1,0),(0x36,2,0x30),(0x3e,3,0x10),(0x64,4,0x40),(0x65,5,0x50))]+[(b'',None,'accumulator')]
                for override,seg,selector in variants:
                    for direction in ((0,)if selector=='accumulator'else(0,2)):
                        assert time.monotonic()<START+120,'Original scalar ALU batch deadline including preparation'
                        original=left if direction==0 else right
                        ins=[b'\xfa',b'\x66\xb8'+full(original).to_bytes(4,'little'),override+bytes([0xa2+wide,0,0x20]),override+bytes([0xa0+wide,0,0x20])]
                        if selector!='accumulator':ins.append(b'\x66'+bytes([0xbb if direction==0 else 0xb8])+full(right if direction==0 else left).to_bytes(4,'little'))
                        if seg is not None and seg!=1:
                            # Before EAX's literal high-half initialization.
                            ins[1:1]=[b'\xb8'+selector.to_bytes(2,'little'),bytes([0x8e,0xc0+seg*8])]
                        if carry:ins.append(b'\xf9')
                        if selector=='accumulator':ins.append(bytes([opcode+4+wide])+right.to_bytes(width,'little'))
                        else:ins.append(override+bytes([opcode+direction+wide,0x1e if direction==0 else 0x06,0,0x20]))
                        if direction==0 and selector!='accumulator':ins.append(override+bytes([0xa0+wide,0,0x20]))
                        ins.append(b'\xf4');code=b''.join(ins);sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
                        label=f'warm-{name}{bits}-direction{direction}-prefix{override.hex()}-{selector}'
                        cold=owned_firmware(initial(sector,a.rom.read_bytes(),9))
                        expected=literal([full(value),0,0,full(right)if direction==0 and selector!='accumulator'else 0,0x7c00,0,0,0],flags=flags,ip=0x7c00+len(code),retired=len(ins))
                        if seg is not None:expected['segments'][seg]=selector;expected['bases'][seg]=selector*16
                        g=run(exe,image,initial_RAM=cold,seconds=min(15,max(.1,START+120-time.monotonic())),native_guard=32000000)
                        row=dict(name=label,PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
                        base=0 if selector in(None,'accumulator')else selector*16
                        stored=left if selector=='accumulator'else value if direction==0 else right
                        cold[base+0x2000:base+0x2000+width]=stored.to_bytes(width,'little')
                        try:
                            assert g['state']==expected,(label,g['state'],expected)
                            assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
                            assert g['exit_code']==0 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['input_unchanged']and g['INT24_restored']
                        except BaseException:
                            for k in('effective_RAM','scratch','screen'):(a.out/(label+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
                            raise
                        row['PASS']=True;save();print('PASS',label,flush=True)
        save(True);return
    if a.tight_memory:
        # Independent values: DS[2004]=1234, SS:2104=0020, AX=1254;
        # subtraction leaves1200, XCHG changes AH to34, INC makes1201,
        # DEC changes12 to11, LEA returns2106 without adding SS base.
        code=bytes.fromhex('fa66b80000bbaa66bb0020221166bd0021443366be04006655b810008ed0c7003412c70220008b000302894002836802548620f74002ffffff4002fe088d5202c706ff0fefbea1ff0ff4')
        sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
        (a.out/'memory.img').write_bytes(image);cold=owned_firmware(initial(sector,a.rom.read_bytes(),9))
        expected=literal([0xaabbbeef,0,0x2106,0x11222000,0x7c00,0x33442100,0x55660004,0],flags=6,ip=0x7c00+len(code),retired=21)
        expected['segments'][2]=0x10;expected['bases'][2]=0x100
        g=run(exe,image,initial_RAM=cold,seconds=15,native_guard=32000000)
        row=dict(name='mixed-memory-literal-DS-SS-high-FLAGS-cross',PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
        for k in('effective_RAM','scratch','screen'):(a.out/(k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
        cold[0x2004:0x2008]=bytes.fromhex('11120112');cold[0x2204:0x2206]=b'\x20\0';cold[0xfff:0x1001]=bytes.fromhex('efbe')
        assert g['state']==expected,(g['state'],expected)
        assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']and g['exit_code']==0
        row['PASS']=True;save(True);print('PASS literal',row['name'],SHA(exe),flush=True);return
    if a.branch_clock_page:
        # Five setup instructions,125 NOP/LOOP pairs, then near JMP is256.
        # Its destination has a literal MOV AX,1234 / HLT. The same offset
        # in the old page holds HLT, exposing stale-frame reuse finitely.
        code=bytes.fromhex('fac706008db834c706028d12f4c606007df4b97d0090e2fde9e510')
        assert len(code)==27
        sector=code.ljust(510,b'\0')+b'\x55\xaa'
        image=sector+bytes(737280-512);(a.out/'memory.img').write_bytes(image)
        cold=owned_firmware(initial(sector,a.rom.read_bytes(),9));samples=[0]
        def clock():
            # Outer timing starts before core reset samples its baseline.
            # Both initial reads are0; only the actual256-boundary is1.
            value=0 if samples[0]<2 else 1;samples[0]+=1;return value
        g=run(exe,image,initial_RAM=cold,host_clock=clock,seconds=15,native_guard=32000000)
        expected=literal([0x1234,0,0,0,0x7c00,0,0,0],ip=0x8d04,retired=258)
        rows.append(dict(name='cross-page-JMP-exact-clock-boundary',PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')}));save()
        for key in('effective_RAM','scratch','screen'):(a.out/(key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
        (a.out/'report.txt').write_bytes(g['report'].encode('ascii'))
        cold[0x8d00:0x8d04]=bytes.fromhex('b83412f4');cold[0x7d00]=0xf4
        assert g['state']==expected,(g['state'],expected)
        assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        assert g['pending']==1 and g['ISR']==g['shadow']==0 and g['countdown']==254
        assert g['exit_code']==0 and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        rows[0]['PASS']=True;save(True);print('PASS literal',rows[0]['name'],SHA(exe),flush=True);return
    if a.warm_lods or a.warm_lods_limit or a.warm_lods_byte:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        code=bytes.fromhex('fa66c706ff0f11223344b8ffff8ec066b8ddccbbaa66beff0f887766bfffffffffacacadfdadadfcf4')
        if a.warm_lods_limit:code=bytes.fromhex('fac606ffff5a66b8ddccbbaa66beffff8877acbeffffadf4')
        if a.warm_lods_byte:code=bytes.fromhex('fa66c706001011223344b8ffff8ec066b8ddccbbaa66be0010887766bfffffffffacacacacfdacacacacfcf4')
        sector=bytearray(512);sector[:len(code)]=code;sector[510:]=b'\x55\xaa'
        image=bytes(sector)+bytes(737280-512);(a.out/'memory.img').write_bytes(image)
        cold=owned_firmware(initial(sector,rom,9));g=run(exe,image,initial_RAM=cold,seconds=15,native_guard=32000000)
        expected=literal([0xaabb4433,0,0,0,0x7c00,0,0x77880fff,0xffffffff],ip=0x7c00+len(code),retired=15)
        expected['segments'][0]=0xffff;expected['bases'][0]=0xffff0
        if a.warm_lods_limit:expected=literal([0xaabbcc5a,0,0,0,0x7c00,0,0x7788ffff,0],ip=0x7c00+len(code)-2,retired=6)
        if a.warm_lods_byte:
            expected=literal([0xaabbcc22,0,0,0,0x7c00,0,0x77881000,0xffffffff],ip=0x7c00+len(code),retired=18)
            expected['segments'][0]=0xffff;expected['bases'][0]=0xffff0
        row=dict(name='LODS-cached-byte-word-limit'if a.warm_lods_limit else('LODS-warm-byte-both-directions'if a.warm_lods_byte else'LODS-byte-word-warm-DF-unused-ES'),PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
        for key in('effective_RAM','scratch','screen'):(a.out/(key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
        (a.out/'report.txt').write_bytes(g['report'].encode('ascii'))
        if a.warm_lods_limit:cold[0xffff]=0x5a
        elif a.warm_lods_byte:cold[0x1000:0x1004]=bytes.fromhex('11223344')
        else:cold[0xfff:0x1003]=bytes.fromhex('11223344')
        assert g['state']==expected,(g['state'],expected)
        assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        assert g['pending']==g['ISR']==g['shadow']==0 and g['countdown']==256-expected['retired']
        assert g['exit_code']==(2 if a.warm_lods_limit else 0)and g['stop']==(2 if a.warm_lods_limit else 1)and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        row['PASS']=True;save(True);print('PASS literal',row['name'],SHA(exe),flush=True);return
    if a.handoff_window:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        # Guest-written PUSH DX / POP DX / HLT at9ff4. The unrelated HLT
        # at9c19 makes a stale source cursor fail finitely. No live patch.
        code=bytes.fromhex('fabaefbec706f49f525ac606f69ff4c606199cf4b8f49fffe0')
        assert len(code)==25
        sector=bytearray(512);sector[:len(code)]=code;sector[510:]=b'\x55\xaa'
        image=bytes(sector)+bytes(737280-512);(a.out/'memory.img').write_bytes(image)
        cold=owned_firmware(initial(sector,rom,9))
        g=run(exe,image,initial_RAM=cold,seconds=15,native_guard=32000000)
        expected=literal([0x9ff4,0,0xbeef,0,0x7c00,0,0,0],ip=0x9ff7,retired=10)
        row=dict(name='indirect-jump-short-new-code-page',PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
        for key in('effective_RAM','scratch','screen'):(a.out/(key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
        (a.out/'report.txt').write_bytes(g['report'].encode('ascii'))
        cold[0x9ff4:0x9ff7]=bytes.fromhex('525af4');cold[0x9c19]=0xf4;cold[0x7bfe:0x7c00]=bytes.fromhex('efbe')
        assert g['state']==expected,(g['state'],expected)
        assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        assert g['exit_code']==0 and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        row['PASS']=True;save(True);print('PASS literal indirect short-page handoff',SHA(exe),flush=True);return
    if a.v86_disk_checked_case or a.v86_irq_clock_case or a.v86_memory_query_checked_case or a.v86_video_checked_case or a.v86_keyboard_checked_case or a.v86_key_events_checked_case or a.decimal_checked_case:
        # Reuse only a completed independently checked public component oracle,
        # not its execution state. The MZ always cold-loads the identical image.
        fixture=a.v86_disk_checked_case or a.v86_irq_clock_case or a.v86_memory_query_checked_case or a.v86_video_checked_case or a.v86_keyboard_checked_case or a.v86_key_events_checked_case or a.decimal_checked_case;result=fixture/'result.json'
        admitted=json.loads(result.read_text());pins[str(result.resolve())]=SHA(result.read_bytes())
        assert admitted['complete']and admitted['source_bookends']
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        for case in admitted['cases']:
            name=case['name']
            if a.decimal_checked_case:selected=('VM-run-decimal-0x27','VM-run-decimal-0x2f')
            elif a.v86_irq_clock_case:selected=(('VM-int-IRQ-RF-clock-producer'if a.v86_irq_rf_clock else'VM-int-IRQ-clock-producer'),)
            elif a.v86_memory_query_checked_case:selected=('VM-int-memory-query-shadow-C000',)
            elif a.v86_video_checked_case:selected=('VM-int-video-TTY-A','VM-int-video-shadow-TTY')
            elif a.v86_keyboard_checked_case:selected=('VM-int-keyboard-empty-peek','VM-int-keyboard-consume')
            elif a.v86_key_events_checked_case:selected=('VM-int-key-event-word-producer','VM-int-key-event-NT-word-producer')
            else:selected=('VM-int-disk-identity','VM-int-disk-noncontiguous','VM-int-disk-shadow','VM-int-disk-NT-identity')
            if not case['PASS']or name not in selected:continue
            paths=[fixture/(name+s)for s in('.img','-oracle.json','-v2-effective.gz')]
            for f in paths:pins[str(f.resolve())]=SHA(f.read_bytes())
            image=paths[0].read_bytes();expected=json.loads(paths[1].read_text());RAM=gzip.decompress(paths[2].read_bytes())
            assert case['v2']['state']==expected and len(RAM)==8388608
            cold=owned_firmware(initial(image[:512],rom,9))
            options={}
            if a.v86_irq_clock_case:
                retired=[0];fast_after_IRQ=[0]
                if a.require_v86_quiescent:
                    from build_v2 import layout
                    native=layout(exe[32:]);map_file=a.exe.parent/'native.map'
                    pins[str(map_file.resolve())]=SHA(map_file.read_bytes())
                    match=re.search(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+v2_tight_commit.count\s*$',map_file.read_text(),re.M)
                    assert match;fast_count=int(match.group(1),16)
                    assert exe[32+fast_count:32+fast_count+2]==b'\xff\x06'and int.from_bytes(exe[32+fast_count+2:32+fast_count+4],'little')==native['arch']+136
                def observe(u,pc,size,m):
                    arch=0x10100+m['data_file_offset']+m['arch']
                    retired[0]=int.from_bytes(u.mem_read(arch+136,4),'little')
                    if a.require_v86_quiescent and pc==fast_count and retired[0]>=519 and int.from_bytes(u.mem_read(arch+132,4),'little')&0x20000:fast_after_IRQ[0]+=1
                options=dict(observer=observe,host_clock=lambda:int(retired[0]>=(256 if a.v86_irq_rf_clock else 512)))
            if a.v86_key_events_checked_case:
                offered=[False]
                def offer(u,m):
                    retired=int.from_bytes(u.mem_read(0x10100+m['data_file_offset']+m['arch']+136,4),'little')
                    if retired<256 or offered[0]:return[]
                    offered[0]=True;return[0x1e61]
                options=dict(host_clock=lambda:0,keyboard_policy=offer)
            g=run(exe,image,initial_RAM=cold,seconds=30,native_guard=64000000,**options)
            row=dict(name=name,PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')},qualification='Fresh cold standalone MZ integration against already independent literal component oracle; no restored state or new silicon proof.');rows.append(row);save()
            if a.v86_irq_clock_case and a.require_v86_quiescent:row['V86_fast_after_actual_IRQ_return']=fast_after_IRQ[0];save()
            for k in('effective_RAM','scratch','screen'):(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            assert g['state']==expected and g['effective_RAM']==RAM and g['screen']==RAM[0xb8000:0xbc000]
            assert g['scratch']==bytes(8388608),'All public fixture pages fit63frames; no prior backing spill'
            assert g['native_completed']and g['stop']==2 and g['exit_code']==2 and g['native_error']==0
            if a.v86_irq_clock_case:
                assert g['pending']==g['ISR']==g['shadow']==0
                assert 'IRQCOUNT=00000001\r\n'in g['report']
                if a.require_v86_quiescent:
                    assert 'CLOCKDUE=00000001\r\n'in g['report']and'IRQPACE=0F7D\r\n'in g['report']and'FOLDED=00000000\r\n'in g['report']
                    assert fast_after_IRQ[0]==124,('124 remaining LOOPs after the7-instruction handler returns atret519;read-only native count,not native throughput',fast_after_IRQ[0])
            if a.v86_key_events_checked_case:
                assert g['keyboard_event']==dict(phase=0,data=0x9e,word=0x1e61,frontier=0,rejected_word=0,IRQs=2)
                assert g['pending']==g['ISR']==g['shadow']==0 and g['outer_keyboard_remaining']==[]
            assert not g['allocations']and not g['handles']and not g['scratch_exists']and g['input_unchanged']and g['INT24_restored']
            row['PASS']=True;save();print('PASS cold standalone checked public case',name,flush=True)
        assert rows,'No admitted public disk oracle selected'
        save(True);return
    if a.tight_segment_registers:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        for name,hexcode,state,changes in segment_cases():
            if not name.startswith('MOV-segment-register-'):continue
            # Select the word form whose independent literal upper halves
            # survive. Only its length differs from the retained66 control.
            code=bytes.fromhex(hexcode).replace(b'\x66\x8c',b'\x8c')
            expected=json.loads(json.dumps(state));expected['EIP']-=1
            image=code.ljust(510,b'\0')+b'\x55\xaa'+bytes(737280-512)
            cold=owned_firmware(initial(image[:512],rom,9))
            g=run(exe,image,initial_RAM=cold,seconds=15,native_guard=32000000)
            row=dict(name=name,PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
            assert g['state']==expected,(g['state'],expected)
            assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
            assert g['native_completed']and g['exit_code']==0 and g['stop']==1
            assert not g['allocations']and not g['handles']and not g['scratch_exists']and g['input_unchanged']and g['INT24_restored']
            row['PASS']=True;save();print('PASS MZ literal segment word',name,flush=True)
        save(True);return
    if a.scalar_address16_limit:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        # DS base1/limitFFFFFFFF, CS still the legal cached16-bit boot code.
        # A byte atFFFF and the following instruction's address0 are different
        # physical pages. A WORD atFFFF, however, includes offset10000.
        for word in (False,True):
            ins=['fa','0f0116f07d','0f20c0','0c01','0f22c0','b80800','8ed8',
                 'b84433','a3ffff'if word else'a2ffff','b055','a20000',
                 'a1ffff'if word else'a0ffff','a00000','f4']
            code=bytes.fromhex(''.join(ins));sector=bytearray(512)
            sector[:len(code)]=code;sector[0x100:0x110]=bytes(8)+bytes.fromhex('ffff01000093cf00')
            sector[0x1f0:0x1f6]=bytes.fromhex('0f00007d0000');sector[510:]=b'\x55\xaa'
            image=bytes(sector)+bytes(737280-512)
            cold=owned_firmware(initial(bytes(sector),rom,9));want=bytearray(cold)
            want[1]=0x55;want[0x10000:0x10000+(2 if word else 1)]=b'\x44\x33'if word else b'\x44'
            expected=literal([0x3355,0,0,0,0x7c00,0,0,0],flags=6,ip=0x7c00+len(code),retired=14)
            expected['segments'][3]=8;expected['bases'][3]=1
            expected['limits'][3]=0xffffffff;expected['attributes'][3]=0xc1
            expected['tables'][0]=[15,0x7d00];expected['cr0']=0x11
            name='large-limit-address16-'+('word'if word else'byte')
            (a.out/(name+'.img')).write_bytes(image)
            g=run(exe,image,initial_RAM=cold,seconds=15,native_guard=32000000)
            row=dict(name=name,PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
            for k in ('effective_RAM','scratch','screen'):(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            assert g['state']==expected,(g['state'],expected)
            assert g['effective_RAM']==want and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
            assert g['native_completed']and g['exit_code']==0 and g['stop']==1 and g['native_error']==0
            assert not g['allocations']and not g['handles']and not g['scratch_exists']and g['input_unchanged']and g['INT24_restored']
            row['PASS']=True;save();print('PASS public scalar address16 limit',name,flush=True)
        save(True);return
    if a.scalar_memo:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        assert SHA(rom)=='21ad46a0bcf85261c283f9b00d5871984c0c1aabcc8a76d59d1d59bf11ec840d'
        reload_state=literal([0x22,0,0,0,0x7c00,0,0,0],ip=0x7c17,retired=8)
        reload_state['segments'][3]=0x10;reload_state['bases'][3]=0x100
        for name,code,want,changes,stop in (
            ('cached-byte-then-word-limit','fac606ffff5aa0ffffa1fffff4',literal([0x5a,0,0,0,0x7c00,0,0,0],ip=0x7c09,retired=3),{0xffff:b'\x5a'},2),
            ('cached-low-then-high-offset','fab83412a30010a0001067a100100100f4',literal([0x1234,0,0,0,0x7c00,0,0,0],ip=0x7c0a,retired=4),{0x1000:b'\x34\x12'},2),
            ('cached-page-after-DS-reload','fac606001011c606001122a00010b810008ed8a00010f4',reload_state,{0x1000:b'\x11',0x1100:b'\x22'},1),
            # The prior memo starts at1000; the new word starts at0fff.
            # Its last byte being inside the old page cannot validate its first.
            ('cached-page-word-before-read-interval','fac606ff0f11c7060010223366b8ddccbbaaa00010a1ff0ff4',literal([0xaabb2211,0,0,0,0x7c00,0,0,0],ip=0x7c19,retired=7),{0xfff:b'\x11',0x1000:b'\x22\x33'},1),
            ('cached-page-word-before-write-interval','fac7060010aaaac706ff0f5566f4',literal(ip=0x7c0e,retired=4),{0xfff:b'\x55',0x1000:b'\x66\xaa'},1)):
            assert time.monotonic()-START<100
            image=bytes.fromhex(code).ljust(510,b'\0')+b'\x55\xaa'+bytes(737280-512)
            cold=owned_firmware(initial(image[:512],rom,9));expected=bytearray(cold)
            for at,data in changes.items():expected[at:at+len(data)]=data
            (a.out/(name+'.img')).write_bytes(image)
            g=run(exe,image,initial_RAM=cold,seconds=15)
            for key in ('effective_RAM','scratch','screen'):(a.out/(name+'-'+key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
            (a.out/(name+'-report.txt')).write_bytes(g['report'].encode('ascii'))
            row=dict(name=name,PASS=False,expected=want,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')},qualification='Literal current scalar-limit frontier, not delivered GP; unchanged pre-cache boundary required.');rows.append(row);save()
            assert g['state']==want,(name,g['state'],want)
            fields={k:int(v,16)for k,v in re.findall(r'^([A-Z_]+)=([0-9A-F]{4,8})\r?$',g['report'],re.M)}
            assert fields['STOP']==stop and fields['NATIVEERR']==0 and fields['IRQSTATE']==0
            assert g['effective_RAM']==expected and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
            assert g['exit_code']==(2 if stop==2 else 0)and not g['handles']and not g['allocations']and not g['scratch_exists']and g['input_unchanged']and g['INT24_restored']
            row['PASS']=True;save();print('PASS scalar memo literal',name,flush=True)
        save(True);return
    if a.memory_windows:
        from build_v2 import layout
        assert a.rom is not None
        assert 'memory_window_completed'in layout(exe[32:]),'Window metric is not implemented;normalized lifetime is not a window'
        def read_loop(n):return b'\xb9'+struct.pack('<H',n)+bytes.fromhex('a00010e2fb')
        sweep=bytes.fromhex('fa b9 409c')+b''.join(b'\xa0'+struct.pack('<H',at)for at in(0x1000,0x2000,0x3000,0x4000,0x5000,0x6000,0x8000,0x9000))+bytes.fromhex('e2e6 f4')
        # Every completed window is sampled on an EXISTING cold boundary.
        # The quiescent fast loop has256-retirement boundaries;forcing a new
        # event at100000 would alter IRQ timing and is deliberately forbidden.
        cases=(
            ('below-threshold',b'\xfa'+read_loop(49998)+b'\xf4',99999,0x4000,dict(completed=0,last_end=0,last_length=0,last_distinct=0,total_distinct=0,maximum_distinct=0,partial_instructions=99999,partial_distinct=2)),
            ('stop-boundary',b'\xfa'+read_loop(50000)+b'\xf4',100003,0x4000,dict(completed=1,last_end=100003,last_length=100003,last_distinct=2,total_distinct=2,maximum_distinct=2,partial_instructions=0,partial_distinct=0)),
            ('resident-memo-reuse',b'\xfa'+read_loop(60000)+read_loop(60000)+b'\xf4',240004,0x4000,dict(completed=2,last_end=200192,last_length=100096,last_distinct=2,total_distinct=4,maximum_distinct=2,partial_instructions=39812,partial_distinct=2)),
            ('three-frame-evictions',sweep,360003,0x400,dict(completed=3,last_end=300288,last_length=100096,last_distinct=9,total_distinct=27,maximum_distinct=9,partial_instructions=59715,partial_distinct=9)))
        for name,code,count,frames,windows in cases:
            sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(737280-512)
            cold=owned_firmware(initial(sector,a.rom.read_bytes(),9))
            want=literal([0,0,0,0,0x7c00,0,0,0],flags=2,ip=0x7c00+len(code),retired=count)
            # The three-frame literal intentionally thrashes nine pages;the
            # eviction's2048-slot invalidation dominates native instruction
            # count. Its earlier500M guard exhaustion is retained separately.
            budget=dict(seconds=180,native_guard=8000000000,profile_budget=True,observer=lambda *unused:None,observer_points=('start',))if frames==0x400 else dict(seconds=60,native_guard=500000000)
            g=run(exe,image,initial_RAM=cold,outer_frame_paragraphs=frames,host_clock=lambda:0,**budget)
            row=dict(name=name,PASS=False,expected=windows,actual=g.get('memory_windows'),state=g['state']);rows.append(row);save()
            for key in('effective_RAM','scratch'):(a.out/(name+'-'+key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
            (a.out/(name+'-report.txt')).write_bytes(g['report'].encode('ascii'))
            assert g['state']==want,(g['state'],want)
            assert g['effective_RAM']==cold and g['pending']==g['ISR']==g['shadow']==0
            assert all(g['memory_windows'][k]==v for k,v in windows.items()),(g['memory_windows'],windows)
            assert g['native_completed']and g['stop']==1 and g['exit_code']==0
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['input_unchanged']and g['INT24_restored']and g['INT09_restored']
            row['PASS']=True;save();print('PASS memory window',name,flush=True)
        save(True);return
    if a.memory_counters:
        from build_v2 import layout
        assert all(k in layout(exe[32:])for k in('backing_fills','dirty_spills','zero_fills','touched_pages'))
        for name,hexcode,frames,counts,failure in (
            ('one-code-page','faf4',0x4000,(0,0,1,1),None),
            ('four-pages-resident','fac606001011c606002022c606003033a00010f4',0x4000,(0,0,4,4),None),
            ('three-frames-reload','fac606001011c606002022c606003033a00010f4',0x400,(1,2,5,4),None),
            ('three-frames-read-error','fac606001011c606002022c606003033a00010f4',0x400,(0,2,5,4),dict(operation='read',position=0x1000,partial=10,error=5)),
            ('three-frames-read-short','fac606001011c606002022c606003033a00010f4',0x400,(0,2,5,4),dict(operation='read',position=0x1000,partial=10,error=None))):
            code=bytes.fromhex(hexcode);sector=code.ljust(510,bytes(1))+b'\x55\xaa';image=sector+bytes(737280-512)
            cold=owned_firmware(initial(sector,a.rom.read_bytes(),9));expected=bytearray(cold)
            if name!='one-code-page':
                for at,value in((0x1000,0x11),(0x2000,0x22),(0x3000,0x33)):expected[at]=value
            regs=[0x11 if name!='one-code-page'and failure is None else 0,0,0,0,0x7c00,0,0,0]
            want=literal(regs,flags=2,ip=0x7c10 if failure else 0x7c00+len(code),retired=4 if failure else(2 if name=='one-code-page'else 6))
            g=run(exe,image,initial_RAM=cold,fail=failure,outer_frame_paragraphs=frames,seconds=15,native_guard=32000000,host_clock=lambda:0)
            actual=tuple(g['memory_counters'][k]for k in('backing_fills','dirty_spills','zero_fills','touched_pages'))
            row=dict(name=name,PASS=False,expected=counts,actual=actual,state=g['state'],native_error=g['native_error'],exit_code=g['exit_code'],stop=g['stop'],provider_failures=g['provider_failures']);rows.append(row);save()
            for key in('effective_RAM','scratch'):(a.out/(name+'-'+key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
            (a.out/(name+'-report.txt')).write_text(g['report'])
            assert actual==counts,(actual,counts)
            assert g['state']==want,(g['state'],want)
            assert g['effective_RAM']==expected
            assert g['native_completed']and not g['allocations']and not g['handles']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']
            if failure:assert g['native_error']==(5 if failure['error']else 0xff01)and g['stop']==3 and g['exit_code']==2
            else:assert g['stop']==1 and g['exit_code']==0
            row['PASS']=True;save();print('PASS memory counters',name,flush=True)
        save(True);return
    if a.allocator:
        # Literal interval starts/endpoints, independently chosen at the old
        # limit, first paragraph over it and the largest code+data footprint.
        # W1 reserves a separate4KiB menu allocation before the96KiB arena.
        for resident,menu,cache,frames in [(64704,0x20000,0x21000,0x40000),(65536,0x20000,0x21000,0x40000),(65552,0x21000,0x22000,0x40000),(131312,0x31000,0x32000,0x50000),(133312,0x31000,0x32000,0x50000)]:
            expected=dict(resident=[0x10000,0x10000+resident],menu=[menu,menu+0x1000],cache=[cache,cache+0x18000],frames=[frames,frames+0x3f000],advertised_frame_block=[frames,frames+0x40000])
            actual=outer_allocation_layout(resident);row=dict(name='outer-allocation-'+str(resident),kind='pure host interval oracle; not CPU execution',actual=actual,expected=expected,PASS=False);rows.append(row);save()
            assert actual==expected
            row['PASS']=True
        without_reserve=outer_allocation_layout(65536,dos_headroom_paragraphs=0)
        assert without_reserve['frames']==without_reserve['advertised_frame_block']==[0x40000,0x7f000]
        for bad in (-16,0,257,0x70000):
            try:outer_allocation_layout(bad)
            except AssertionError:pass
            else:raise AssertionError(('Invalid owned allocation accepted',bad))
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        case=nmi_cases()[-1];sector=bytearray(512);code=bytes.fromhex(case[1]);sector[:len(code)]=code;sector[510:]=b'\x55\xaa';sector=bytes(sector)
        image=sector+bytes(737280-512);cold=owned_firmware(initial(sector,rom,9))
        (a.out/'public.img').write_bytes(image);(a.out/'oracle.json').write_text(json.dumps(case[2],indent=2)+'\n')
        g=run(exe,image,initial_RAM=cold,seconds=15,native_guard=32000000)
        row=dict(name='actual-cold-MZ-allocation-cleanup',PASS=False,actual={k:v for k,v in g.items()if k not in ('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
        for key in ('effective_RAM','scratch'):(a.out/(key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
        assert g['state']==case[2]and g['effective_RAM']==cold and g['screen']==cold[0xb8000:0xbc000]and g['NMI_control_raw']==0
        assert g['native_completed']and g['exit_code']==0 and g['stop']==1 and g['native_error']==0
        # The four independent literal addresses above keep the exact rounding
        # oracle. This cold call must cover the CURRENT MZ,not the old64704B
        # resident. Obtain DOS's minimum allocation from the actual MZ header,
        # independently of build_v2.layout/outer_allocation_layout.
        h=struct.unpack_from('<14H',exe)
        mz_bytes=(h[2]-1)*512+(h[1] or 512)
        resident_bytes=16*(16+(mz_bytes-h[4]*16+15)//16+h[5])
        areas=g['outer_allocation_layout']
        assert areas['resident']==[0x10000,0x10000+resident_bytes]
        from build_v2 import layout
        mz_layout=layout(exe[32:])
        cache_bytes=mz_layout['cache_allocation_paragraphs']*16
        headroom_bytes=mz_layout.get('dos_headroom_paragraphs',256)*16
        assert areas['cache'][0]>=areas['resident'][1]and areas['cache'][1]-areas['cache'][0]==cache_bytes
        assert areas['frames'][0]>=areas['cache'][1]and areas['frames'][1]-areas['frames'][0]==0x3f000
        assert areas['advertised_frame_block']==[areas['frames'][0],areas['frames'][1]+headroom_bytes]
        assert areas['advertised_frame_block'][1]<=0xa0000
        assert g['frame_allocation']==[areas['frames'][0]>>4,0x3f00]and not g['allocations']and not g['handles']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        if cache_bytes==0:
            # Literal former96KiB reservation becomes24 real4KiB frames.
            more=run(exe,image,initial_RAM=cold,seconds=15,native_guard=32000000,outer_frame_paragraphs=0x5800)
            rows.append(dict(name='released-arena-87-frames',PASS=False,actual_frame_allocation=more['frame_allocation']));save()
            assert more['frame_allocation'][1]==0x5700
            assert more['state']==case[2]and more['effective_RAM']==cold and more['screen']==cold[0xb8000:0xbc000]
            assert more['native_completed']and more['exit_code']==0 and not more['allocations']and not more['handles']and not more['scratch_exists']and more['INT24_restored']
            rows[-1]['PASS']=True
            if 'dos_headroom_paragraphs' in mz_layout:
                failed=run(exe,image,outer_frame_paragraphs=0x300,seconds=15,native_guard=32000000)
                failure_name='less-than-three-frames-cleanup'
                assert failed['frame_allocation'] is None
            else:
                failed=run(exe,image,fail='ui-allocation',seconds=15,native_guard=32000000)
                failure_name='live-menu-allocation-error-cleanup'
            rows.append(dict(name=failure_name,PASS=False,actual_exit=failed['exit_code']));save()
            assert failed['exit_code']==1 and not failed['allocations']and not failed['handles']and failed['INT24_restored']and not failed['scratch_exists']
            rows[-1]['PASS']=True
        row['PASS']=True;save(True);print('PASS5 literal allocation boundaries/4 invalid intervals plus current cold MZ header footprint/cleanup',flush=True);return

    if a.memory_bios or a.msw or a.real_string_faults or a.pic or a.tables or a.ss_control:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        case=memory_bios_cases(rom)[-1]if a.memory_bios else(msw_cases()[-1]if a.msw else real_string_fault_cases()[2])
        if a.pic:
            sector,expected,changes=pic_interrupt_case();case=('PIC-actual-clock-ISR-EOI',sector.hex(),expected,changes)
        if a.tables:case=table_cases()[-1]
        if a.ss_control:case=real_string_fault_cases()[-1]
        sector=bytearray(512);code=bytes.fromhex(case[1]);sector[:len(code)]=code;sector[510:]=b'\x55\xaa';sector=bytes(sector)
        image=bytearray(sector+bytes(737280-512))
        for at,value in (case[4]if len(case)>4 else{}).items():image[at:at+len(value)]=value
        image=bytes(image);(a.out/'memory.img').write_bytes(image)
        cold=owned_firmware(initial(sector,rom,9))
        g=run(exe,image,initial_RAM=cold,seconds=30,native_guard=32000000)
        effective=g.pop('effective_RAM');physical=g.pop('scratch');screen=g.pop('screen');g['foreign_file']=g['foreign_file'].hex()
        row=dict(name=case[0],PASS=False,actual=g);rows.append(row);save()
        (a.out/'report.txt').write_bytes(g['report'].encode('ascii'))
        for label,data in (('effective',effective),('physical-backing',physical)):(a.out/(label+'.gz')).write_bytes(gzip.compress(data,mtime=0))
        assert g['state']==case[2],(g['state'],case[2])
        for at,value in case[3].items():cold[at:at+len(value)]=value
        assert effective==cold and screen==cold[0xb8000:0xbc000]
        assert g['exit_code']==0 and g['stop']==1 and g['native_completed']
        assert not g['handles'] and not g['allocations'] and not g['scratch_exists'] and g['INT24_restored'] and g['input_unchanged']
        row['PASS']=True;save(True);print('PASS cold MZ',case[0],SHA(exe),flush=True);return
    if a.paced_repeat:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        sector,expected,changes=paced_repeat_case();image=sector+bytes(737280-512)
        (a.out/'memory.img').write_bytes(image)
        cold=owned_firmware(initial(sector,rom,9))
        g=run(exe,image,initial_RAM=cold,seconds=30,native_guard=32000000)
        effective=g.pop('effective_RAM');physical=g.pop('scratch');screen=g.pop('screen');g['foreign_file']=g['foreign_file'].hex()
        row=dict(name='actual-IRQ-EOI-IRET-IF1-paced-REP',PASS=False,actual=g,qualification='Cold public native interpreter, actual retirement clock/guest handler, not seeded pending or physical8259 proof');rows.append(row);save()
        (a.out/'report.txt').write_bytes(g['report'].encode('ascii'))
        for label,data in (('effective',effective),('physical',physical)):(a.out/(label+'.gz')).write_bytes(gzip.compress(data,mtime=0))
        assert g['state']==expected,(g['state'],expected)
        assert g['exit_code']==0 and g['stop']==1 and g['native_completed'] and g['pending']==0 and g['ISR']==0 and g['shadow']==0
        assert 'IRQCOUNT=00000001\r\n'in g['report'] and 'FOLDED=00000000\r\n'in g['report']
        for at,value in changes.items():cold[at:at+len(value)]=value
        assert effective==cold and physical==bytes(8388608) and screen==cold[0xb8000:0xbc000]
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        row['PASS']=True;save(True);print('PASS cold actual-IRQ paced REP',SHA(exe),flush=True);return
    if a.incomplete_export:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        for name,code,retain,guard in (('unreturned',bytes.fromhex('faebfe'),True,40000000),('normal',bytes.fromhex('faf4'),False,4000000)):
            assert time.monotonic()-START<30
            sector=bytearray(512);sector[:len(code)]=code;sector[510:]=b'\x55\xaa'
            cold=owned_firmware(initial(sector,rom,9));g=run(exe,bytes(sector)+bytes(737280-512),initial_RAM=cold,seconds=3,native_guard=guard,retain_incomplete=retain)
            for field in ('scratch','effective_RAM','screen'):
                value=g.pop(field);assert value is not None;(a.out/(name+'-'+field+'.gz')).write_bytes(gzip.compress(value,mtime=0));g[field]=dict(bytes=len(value),SHA256=SHA(value))
            value=g.pop('foreign_file');g['legacy_foreign_file']=dict(bytes=len(value),SHA256=SHA(value),qualification='Owned live scratch on unreturned invocation, not foreign mutation')
            row=dict(name=name,PASS=False,actual=g,qualification='Cold public diagnostic-export check; unreturned loop is NOT guest success, resume or cleanup proof');rows.append(row);save()
            if retain:
                assert g['exit_code']is None and not g['native_completed']and g['stop']==0 and g['state']['EIP']==0x7c01 and g['state']['retired']>1
                assert g['handles']and g['allocations']and g['scratch_exists']and not g['INT24_restored']and not g['report']and g['scratch']['bytes']==8388608 and g['effective_RAM']['bytes']==8388608
            else:
                assert g['exit_code']==0 and g['native_completed']and g['state']==literal()and g['stop']==1
                assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']
            assert len(g['trace'])<=4096 and g['trace_omitted']==g['trace_total']-len(g['trace'])
            assert g['native_guard']==guard and g['native_seconds_bound']==3
            row['PASS']=True;save();print('PASS diagnostic export',name,flush=True)
        save(True);return
    if a.disk_geometry:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        for size,spt,cylinder,valid in ((368640,9,39,True),(1474560,18,79,True),(368640,9,40,False)):
            assert time.monotonic()-START<100
            cx=cylinder<<8|spt;ins=['fa','b80102','b9'+cx.to_bytes(2,'little').hex(),'ba0001','bb0030','cd13','f4'];code=bytes.fromhex(''.join(ins))
            sector=bytearray(512);sector[:len(code)]=code;sector[510:]=b'\x55\xaa';image=bytearray(bytes(sector)+bytes(size-512));payload=bytes((i*37+13)&255 for i in range(512));image[-512:]=payload;image=bytes(image)
            name=f'disk-{size}-cylinder{cylinder}';(a.out/(name+'.img')).write_bytes(image)
            cold=owned_firmware(initial(sector,rom,spt));g=run(exe,image,initial_RAM=cold,seconds=15)
            screen=g.pop('screen');physical=g.pop('scratch');effective=g.pop('effective_RAM');g['foreign_file']=g['foreign_file'].hex()
            row=dict(name=name,PASS=False,actual=g,qualification='Cold native MZ media-size binding and selected CHS frontier; not hardware geometry or originalDOS success');rows.append(row);save()
            (a.out/(name+'-report.txt')).write_bytes(g['report'].encode('ascii'))
            for label,data in (('effective',effective),('physical',physical)):(a.out/(name+'-'+label+'.gz')).write_bytes(gzip.compress(data,mtime=0))
            if valid:
                expected=literal([1,cx,0x100,0x3000,0x7c00,0,0,0],ip=0x7c10,retired=19)
                cold[0x3000:0x3200]=payload;cold[0x7bf4:0x7c00]=bytes.fromhex('0200010000000f7c00000200')
            else:
                expected=literal([0x201,cx,0x100,0x3000,0x7bfa,0,0,0],ip=0xfe00,retired=6);expected['segments'][1]=0xf000;expected['bases'][1]=0xf0000
                cold[0x7bfa:0x7c00]=bytes.fromhex('0f7c00000200')
            assert g['state']==expected,(name,g['state'],expected)
            assert g['stop']==(1 if valid else 2)and g['exit_code']==(0 if valid else 2)
            assert effective==cold and physical==bytes(8388608)and screen==cold[0xb8000:0xbc000]
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            row['PASS']=True;save();print('PASS cold media',name,flush=True)
        save(True);return
    if a.unassigned_ports or a.ports or a.bios_keyboard or a.status_transfer or a.far_call or a.rom_execution or a.bios_unavailable or a.far_jump or a.bios_video or a.far_return or a.bios_memory or a.pop_memory or a.divide or a.multiply or a.bios_disk or a.pointers or a.shifts or a.bulk or a.repeat or a.strings or a.memory or a.core or a.ea32 or a.flow or a.window or a.data or a.segments or a.indirect or a.events or a.timer:
        rom=a.rom.read_bytes();pins[str(a.rom.resolve())]=SHA(rom)
        code=bytes.fromhex('fa66b8ffffff7f66050100000066a3ff0f66b84433221166a3005066a1ff0f6640f4')
        if a.core:code=bytes.fromhex('fa66b8ffffff7f66bb010000006601d866a3ff0f665066b80000000066596689c8e80100f46640c3')
        if a.ea32:code=bytes.fromhex('fa66b87856341266bbf00000de66be0400000067668984b3ff0e002267668b8cb3ff0e0022f4')
        if a.flow:code=bytes.fromhex('faf9669cf8669d66b903000000e2fe660f8205000000b8ffffeb03b83412f4')
        if a.window:code=bytes.fromhex('fab866f4a3ff0fe9f593')
        if a.data:code=bytes.fromhex('fac706ff0f80ff832eff0f01660fbf1eff0f66b878563412668706ff0f67668d4301c6060505aa66bb00050000b005d7f4')
        if a.segments:code=bytes.fromhex('fab800108ed066bc007c3412660fa0660fa9b834128ee0660fa0665b8ce1fb90faf4')
        if a.indirect:code=bytes.fromhex('fa66b87856341266a3ff0f66ff06ff0f66ff36ff0f665bb8407cffd0ea5000c007').ljust(0x40,b'\x00')+b'\x90\xc3'+bytes(14)+b'\xf4'
        if a.events:code=bytes.fromhex('fab800108ed066bc007c3412c706cc008000c706ce00c00766cd33f4').ljust(0x80,b'\x00')+bytes.fromhex('b8efbe66cf')
        if a.timer:code=bytes.fromhex('fbb9401fe2fefab840008ed866a16c006689c3f4')
        if a.strings:code=bytes.fromhex('fa66b84433221166a3ff0fc6060410a5beff0fbf001066a566a1ff0f8b1e0310f4')
        if a.repeat:code=bytes.fromhex('fa66c706001001020304c60604105abe0010bf0110b90300f3a4ac66a100108b1e0310f4')
        if a.bulk:code=bytes.fromhex('fab85aa5bf0010b90030f3abbe0010bf0080b90030f3a566a100808b1efedff4')
        if a.shifts:
            shift=next(c for c in shift_cases()if c[0]=='shift-native-mixed-readback')
            code=bytes.fromhex(shift[1])
        if a.multiply:
            product=next(c for c in multiply_cases()if c[0]=='product-native-mixed-readback')
            code=bytes.fromhex(product[1])
        if a.divide:
            quotient=next(c for c in divide_cases()if c[0]=='division-fault-idiv32-overflow')
            code=bytes.fromhex(quotient[1])
        if a.pop_memory:
            pop=next(c for c in pop_rm_cases()if c[0]=='POP-rm-SMC-readback')
            code=bytes.fromhex(pop[1])
        if a.pointers:
            pointer=next(c for c in pointer_cases()if c[0]=='pointer-native-segment-readback')
            code=bytes.fromhex(pointer[1])
        if a.bios_disk:
            disk=next(c for c in bios_disk_cases()if c[0]=='bios13-read-native-readback')
            code=bytes.fromhex(disk[1])
        if a.bios_memory:
            query=next(c for c in bios_memory_cases()if c[0]=='BIOS-query-real-ROM-native-pair')
            code=bytes.fromhex(query[1])
        if a.far_return:
            far=next(c for c in far_return_cases()if c[0]=='far-return-32-cs07c0-sp12341005-adjustffff')
            code=bytes.fromhex(far[1])
        if a.far_jump:
            jump=far_jump_memory_cases()[-1];code=bytes.fromhex(jump[1])
        if a.bios_unavailable:
            unavailable=bios_unavailable_cases()[-1];code=bytes.fromhex(unavailable[1])
        if a.rom_execution:
            serial=rom_serial_cases()[2];code=bytes.fromhex(serial[1])
        if a.far_call:
            farcall=far_call_cases()[-1];code=bytes.fromhex(farcall[1])
        if a.status_transfer:
            status=next(c for c in status_transfer_cases()if c[0]=='status-native-roundtrip');code=bytes.fromhex(status[1])
        if a.bios_keyboard:
            keyboard=bios_keyboard_cases()[-1];code=bytes.fromhex(keyboard[1])
        if a.ports:
            ports=port_cases()[-1];code=bytes.fromhex(ports[1])
        if a.unassigned_ports:
            ports=unassigned_port_cases()[-1];code=bytes.fromhex(ports[1])
        if a.bios_video:
            video=bios_video_cases()[0]
            code=bytes.fromhex(video[1])[:-1]+bytes.fromhex('b800b88ed8a1000089c3b840008ed88b0e5000f4')
        sector=bytearray(512);sector[:len(code)]=code;sector[510:]=b'\x55\xaa'
        image=bytearray(bytes(sector)+bytes(737280-512))
        if a.bios_disk:
            for at,value in disk[4].items():image[at:at+len(value)]=value
        image=bytes(image);(a.out/'memory.img').write_bytes(image)
        cold=owned_firmware(initial(sector,rom,9));g=run(exe,image,initial_RAM=cold,clock_start=(0x1800ad if a.outer_midnight else 999),native_guard=32000000 if a.bulk else 4000000,seconds=60 if a.bulk else 15)
        screen=g.pop('screen');physical=g.pop('scratch');effective=g.pop('effective_RAM');g['foreign_file']=g['foreign_file'].hex()
        name='cold-SS-segment-stack-STI'if a.segments else('cold-immediate-exchange-extend-LEA-XLAT'if a.data else('cold-cross-page-prefixed-halt'if a.window else('cold-FLAGS-loop-conditional'if a.flow else('cold-EA32-SIB'if a.ea32 else('cold-register-memory-stack-call'if a.core else'cold-ALU-crossing-memory')))))
        if a.indirect:name='cold-indirect-call-RMW-far-JMP'
        if a.events:name='cold-real-INT32-handler-IRETD'
        if a.timer:name='cold-elapsed-timer-owned-IRQ-ROM'
        if a.strings:name='cold-string-overlap-canary-readback'
        if a.repeat:name='cold-REP-overlap-ordinary-LODS-canary-readback'
        if a.bulk:name='cold-REP-24KiB-fill-and-24KiB-copy-readback'
        if a.shifts:name='cold-shift-native-mixed-readback'
        if a.multiply:name='cold-integer-product-group3-extension-native-readback'
        if a.divide:name='cold-IDIV32-overflow-actual-word-handler-IRET-retry'
        if a.pop_memory:name='cold-POP-CS-memory-SMC-immediate-readback'
        if a.pointers:name='cold-LDS32-cross-page-source-segment-readback'
        if a.bios_disk:name='cold-owned-BIOS-two-sector-read-real-stub-IRET-readbacks'
        if a.bios_memory:name='cold-actual-ROM-memory-equipment-query-guest-IRETs'
        if a.far_return:name='cold-far-return32-padded-selector-cleanup-relocation'
        if a.far_call:name='cold-far-CALL16-immediate-CALL32-memory-RETF-pair'
        if a.status_transfer:name='cold-LAHF-SAHF-five-status-bits-and-control-preservation'
        if a.bios_keyboard:name='cold-actual-BIOS16-peek-consume-shift-XT-service-group'
        if a.ports:name='cold-selected-KBC-A20-command-response-readbacks'
        if a.unassigned_ports:name='cold-declared-receiver-free-six-port-outputs'
        if a.far_jump:name='cold-far-JMP32-CS-EA32-complete-crossing-pointer'
        if a.bios_unavailable:name='cold-original-INT15-unavailable-RETF2-full-flags'
        if a.rom_execution:name='cold-original-serial-BIOS-CS-alias-zero-COM-base'
        if a.bios_video:name='cold-owned-text-stub-IRET-real-VRAM-BDA-readbacks'
        row=dict(name=name,PASS=False,actual=g);rows.append(row);save()
        (a.out/'report.txt').write_bytes(g['report'].encode('ascii'))
        (a.out/'effective.gz').write_bytes(gzip.compress(effective,mtime=0));(a.out/'physical-backing.gz').write_bytes(gzip.compress(physical,mtime=0))
        expected=literal([0x80000001,0,0,0,0x7c00,0,0,0],flags=0x82,ip=0x7c00+len(code),retired=9)
        if a.core:expected=literal([0x80000001,0x80000000,0,1,0x7c00,0,0,0],flags=0x82,ip=0x7c25,retired=13)
        if a.ea32:expected=literal([0x12345678,0x12345678,0,0xde0000f0,0x7c00,0,4,0],ip=0x7c26,retired=7)
        if a.flow:expected=literal([0x1234,0,0,0,0x7c00,0,0,0],flags=3,ip=0x7c1f,retired=12)
        if a.window:expected=literal([0xf466,0,0,0,0x7c00,0,0,0],ip=0x1001,retired=5)
        if a.data:expected=literal([0xffffffaa,0,0,0x500,0x7c00,0,0,0],flags=0x92,ip=0x7c31,retired=12)
        if a.segments:
            expected=literal([0x1234,0x1234,0,0x1234,0x12347c00,0,0,0],ip=0x7c22,retired=15)
            expected['segments'][2]=0x1000;expected['bases'][2]=0x10000
            expected['segments'][4]=0x1234;expected['bases'][4]=0x12340
        if a.indirect:
            expected=literal([0x12347c40,0,0,0x12345679,0x7c00,0,0,0],ip=0x51,retired=12)
            expected['segments'][1]=0x7c0;expected['bases'][1]=0x7c00
        if a.events:
            expected=literal([0xbeef,0,0,0,0x12347c00,0,0,0],ip=0x7c1c,retired=10)
            expected['segments'][2]=0x1000;expected['bases'][2]=0x10000
        if a.timer:
            expected=literal([30,0,0,30,0x7c00,0,0,0],ip=0x7c14,retired=8042)
            expected['segments'][3]=0x40;expected['bases'][3]=0x400
        if a.strings:expected=literal([0x22334444,0,0,0xa511,0x7c00,0,0x1003,0x1004],ip=0x7c21,retired=10)
        if a.repeat:expected=literal([0x01010101,0,0,0x5a01,0x7c00,0,0x1004,0x1004],ip=0x7c24,retired=11)
        if a.bulk:expected=literal([0xa55aa55a,0,0,0xa55a,0x7c00,0,0x7000,0xe000],ip=0x7c20,retired=12)
        if a.shifts:expected=shift[2]
        if a.multiply:expected=product[2]
        if a.divide:expected=quotient[2]
        if a.pop_memory:expected=pop[2]
        if a.pointers:expected=pointer[2]
        if a.bios_disk:expected=disk[2]
        if a.bios_memory:expected=query[2]
        if a.far_return:expected=far[2]
        if a.far_call:expected=farcall[2]
        if a.status_transfer:expected=status[2]
        if a.bios_keyboard:expected=keyboard[2]
        if a.ports:expected=ports[2]
        if a.unassigned_ports:expected=ports[2]
        if a.far_jump:expected=jump[2]
        if a.bios_unavailable:expected=unavailable[2]
        if a.rom_execution:expected=serial[2]
        if a.bios_video:
            expected=literal([0xaabb0040,0xccdd0001,0xeeff0000,0x11220753,0x12347c00,0x33445566,0x778899aa,0xbbccddee],flags=0x8d7,ip=0x7c00+len(code),retired=video[2]['retired']+7)
            expected['segments'][3]=0x40;expected['bases'][3]=0x400
        assert g['state']==expected and g['exit_code']==0 and g['stop']==1
        assert not g['handles'] and not g['allocations'] and not g['scratch_exists'] and g['INT24_restored'] and g['input_unchanged']
        if a.ports or a.unassigned_ports:
            for at,value in ports[3].items():cold[at:at+len(value)]=value
        elif a.bios_keyboard:
            for at,value in keyboard[3].items():cold[at:at+len(value)]=value
        elif a.status_transfer:
            for at,value in status[3].items():cold[at:at+len(value)]=value
        elif a.far_call:
            for at,value in farcall[3].items():cold[at:at+len(value)]=value
        elif a.rom_execution:
            for at,value in serial[3].items():cold[at:at+len(value)]=value
        elif a.bios_unavailable:
            for at,value in unavailable[3].items():cold[at:at+len(value)]=value
        elif a.far_jump:
            for at,value in jump[3].items():cold[at:at+len(value)]=value
        elif a.bios_video:
            for at,value in video[3].items():cold[at:at+len(value)]=value
        elif a.far_return:
            for at,value in far[3].items():cold[at:at+len(value)]=value
        elif a.bios_memory:
            for at,value in query[3].items():cold[at:at+len(value)]=value
        elif a.pop_memory:
            for at,value in pop[3].items():cold[at:at+len(value)]=value
        elif a.divide:
            for at,value in quotient[3].items():cold[at:at+len(value)]=value
        elif a.multiply:
            for at,value in product[3].items():cold[at:at+len(value)]=value
        elif a.bios_disk:
            for at,value in disk[3].items():cold[at:at+len(value)]=value
        elif a.pointers:
            for at,value in pointer[3].items():cold[at:at+len(value)]=value
        elif a.shifts:
            for at,value in shift[3].items():cold[at:at+len(value)]=value
        elif a.timer:
            cold[0x46c:0x470]=(30).to_bytes(4,'little')
            cold[0x7bf0:0x7c00]=bytes.fromhex('33ff00f0970200000000047c00000202')
            assert 'IRQCOUNT=00000002\r\n'in g['report']and 'FOLDED=0000001C\r\n'in g['report']
            assert 'IRQSTATE=0001\r\n'in g['report']and 'RUN_TICKS=00000020\r\n'in g['report']and 'TICKS=00000022\r\n'in g['report']
        elif a.bulk:cold[0x1000:0x7000]=cold[0x8000:0xe000]=bytes.fromhex('5aa5')*12288
        elif a.repeat:cold[0x1000:0x1005]=bytes.fromhex('010101015a')
        elif a.strings:cold[0xfff:0x1005]=bytes.fromhex('4444332211a5')
        elif a.events:
            cold[0xcc:0xd0]=bytes.fromhex('8000c007');cold[0x17bf4:0x17c00]=bytes.fromhex('1b7c00000000000002000000')
        elif a.indirect:
            cold[0xfff:0x1003]=bytes.fromhex('79563412');cold[0x7bfc:0x7c00]=bytes.fromhex('79561c7c')
        elif a.segments:cold[0x17bfc:0x17c00]=bytes.fromhex('34120000')
        elif a.data:
            cold[0xfff:0x1003]=bytes.fromhex('78563412');cold[0x505]=0xaa
        elif a.window:
            cold[0xfff:0x1001]=bytes.fromhex('66f4')
            assert 'FETCHED=66F4\r\n'in g['report']
        elif a.flow:cold[0x7bfc:0x7c00]=bytes.fromhex('03000000')
        else:
            cold[0xfff:0x1003]=bytes.fromhex('78563412'if a.ea32 else'00000080')
            if a.core:cold[0x7bfc:0x7c00]=bytes.fromhex('0000247c')
            elif not a.ea32:cold[0x5000:0x5004]=bytes.fromhex('44332211')
        assert effective==cold and screen==cold[0xb8000:0xbc000]
        assert physical==bytes(8388608)
        row['PASS']=True;save(True);print('PASS standalone',row['name'],SHA(exe),flush=True);return
    for name,fail,code,want in (
        ('cold-registers',None,'fa66b878563412b4cd66bfefcdab89f4',literal([0x1234cd78,0,0,0,0x7c00,0,0,0x89abcdef],ip=0x7c10,retired=5)),
        ('unknown-frontier',None,'fa0f0b',literal(ip=0x7c01,retired=1)),
        ('foreign-scratch','collision','faf4',None),
        ('input-open-error','input-open','faf4',None),
        ('allocation-error','cache-allocation','faf4',None)):
        assert time.monotonic()-START<100
        sector=bytearray(512);code=bytes.fromhex(code);sector[:len(code)]=code;sector[510:]=b'\x55\xaa'
        image=bytes(sector)+bytes(737280-512);(a.out/(name+'.img')).write_bytes(image)
        g=run(exe,image,fail=fail);screen=g.pop('screen');scratch=g.pop('scratch');foreign=g.pop('foreign_file')
        row=dict(name=name,PASS=False,actual=g);rows.append(row);save()
        (a.out/(name+'-report.txt')).write_bytes(g['report'].encode('ascii'))
        (a.out/(name+'-screen.gz')).write_bytes(gzip.compress(screen,mtime=0))
        if scratch is not None:(a.out/(name+'-scratch.gz')).write_bytes(gzip.compress(scratch,mtime=0))
        assert not g['handles'] and not g['allocations'] and g['INT24_restored'] and g['input_unchanged']
        assert g['actual_native_DS_SS'][0]==g['actual_native_DS_SS'][1]
        fields={k:int(v,16)for k,v in re.findall(r'^([A-Z_]+)=([0-9A-F]{4,8})\r?$',g['report'],re.M)}
        assert fields['CACHE_OWNER']==0 and fields['FRAME_OWNER']==0 and fields['CLEANUPERR']==0
        if want is not None:
            assert g['state']==want,(name,g['state'],want)
            from build_v2 import layout
            headroom=layout(exe[32:]).get('dos_headroom_paragraphs',256)
            assert fields['FRAME_COUNT']==63 and fields['LARGEST_PARAS']==0x3f00+headroom
            assert fields['EIP']==want['EIP'] and fields['EFLAGS']==want['EFLAGS'] and fields['STEPS']==want['retired']
            assert fields['EAX']==want['registers'][0] and fields['EDI']==want['registers'][7]
            assert g['exit_code']==int(name=='unknown-frontier')*2
            assert not g['scratch_exists'] and fields['SCRATCH_HANDLE']==65535
            assert len(scratch)==8388608 and scratch==bytes(8388608)
            assert screen==b'\x20\x07'*2000+bytes(96)+ (b'\x20\x07'*2000+bytes(96))*3
        else:
            assert g['exit_code']==1 and fields['STATUS']==1
            assert g['scratch_exists']==(fail=='collision')
            assert foreign==(b'FOREIGN_UNTOUCHED'if fail=='collision'else b'')
            assert fields['DOSERR']=={'collision':80,'input-open':2,'cache-allocation':8}[fail]
        row['PASS']=True;save();print('PASS',name,flush=True)
    save(True);print('PASS',len(rows),'standalone MZ cases',SHA(exe),flush=True)


if __name__=='__main__':main()
