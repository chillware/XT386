"""Cold literal IRQ09/BIOS-word event controls, full CPU and 8MiB RAM.

The public programs and literal frame/retirement oracles follow the retained
v1 KEYBOARD_EVENT_CONTRACT, not the candidate implementation. Outer BIOS words
are modeled input; this is not physical keyboard, raw8042 or Windows proof.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,re,struct
from pathlib import Path
from build_v2 import layout
from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware as owned_firmware
from v2_harness import run

SHA=lambda b:hashlib.sha256(b).hexdigest()
BASE=[0xdead1234,0x11223344,0x55667788,0x1234aabb,
      0x99887c00,0x66778899,0x44332211,0x88776655]


def expected_initial_ram(a, cold, *, initialize_bda=True):
    expected = bytearray(cold)
    if a.firmware_debug_vector and initialize_bda:
        expected[0x1a0:0x1a4] = bytes.fromhex('80ff00f0')
    return expected


def nonbios_reader(a,exe,rom,pins,due):
    """Literal IRQ1 consumer without the owned BIOS F2 service.

    IBM1502494,Mar1984,printed1-31/1-38/1-40:64h bit0 describes
    unread output;60h consumes it. PIC EOI is independently required.
    The BIOS-word frontend's release timing is a virtual packet policy,
    not a claim of raw8042 electrical/serial or modifier-key support.
    """
    rows=[]
    cases=(('IRQ1-controller-inhibit','IRQ1-controller-inhibit-enable',
            'IRQ1-controller-enable-after-EOI') if a.controller_gate else
           ('IRQ1-portB-clear','IRQ1-clear-without-read')if a.portb_clear else
           ('IRQ1-port-reader','IRQ1-read-without-EOI','IRQ1-EOI-without-read'))
    if a.only:cases=tuple(n for n in cases if n in a.only);assert len(cases)==len(a.only)
    def save():
        r=dict(complete=len(rows)==len(cases)and all(q['PASS']for q in rows),EXE=SHA(exe),cases=rows,source_pins=pins,source_bookends=all(SHA(Path(k).read_bytes())==h for k,h in pins.items()),seconds=time.monotonic()-START,scope=nonbios_reader.__doc__)
        (a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    for name in cases:
        assert time.monotonic()<due
        code=b''.join(bytes([0x66,0xb8+n])+struct.pack('<I',v)for n,v in enumerate(BASE))
        code+=bytes.fromhex('6847029dfac7062400807dc70626000000fbb9580290e2fde464a20305faf4')
        assert len(code)==0x4f
        handler=bytes.fromhex('50e464a20005a8017409e460a20105fe060205b020e62058cf')
        if name=='IRQ1-read-without-EOI':handler=handler.replace(bytes.fromhex('b020e620'),b'')
        if name=='IRQ1-EOI-without-read':handler=bytes.fromhex('50e464a20005a8017400b020e62058cf')
        pulse=bytes.fromhex('e4610c80e661247fe661')
        if name=='IRQ1-portB-clear':handler=handler.replace(bytes.fromhex('b020e620'),pulse+bytes.fromhex('b020e620'))
        if name=='IRQ1-clear-without-read':handler=bytes.fromhex('50e464a20005a801740e')+pulse+bytes.fromhex('fe060205b020e62058cf')
        if name.endswith('after-EOI'):
            eoi=bytes.fromhex('b020e620')
            handler=handler.replace(eoi,eoi+bytes.fromhex('b0aee664'))
        elif a.controller_gate:
            # Only the make handler changes the controller interface. Leave
            # the PIC EOI and port 60h read in the original guest handler.
            control=bytes.fromhex('b0ade664')
            if name.endswith('enable'):
                control+=bytes.fromhex('b0aee664')
            # INC [0502h]; TEST byte [0502h],1; JZ past the commands.
            count=bytes.fromhex('fe060205')
            handler=handler.replace(count,count+bytes.fromhex('f60602050174')+bytes([len(control)])+control)
        sector=bytearray(code.ljust(510,b'\0')+b'\x55\xaa');sector[0x180:0x180+len(handler)]=handler;sector=bytes(sector)
        image=sector+bytes(737280-512);(a.out/(name+'.img')).write_bytes(image)
        cold=owned_firmware(initial(sector,rom,9));ram=expected_initial_ram(a,cold)
        ram[0x24:0x28]=bytes.fromhex('807d0000')
        # Main15 setup +1200 NOP/LOOP +status read/store +CLI/HLT=1219.
        # The final status distinguishes unread output from PIC service.
        # A full reader
        # handler is12 instructions;noEOI10;noRead9. Both IRQs occur
        # after an even retirement,NOP at7c45,nextIP7c46. No timer tick.
        counts={'IRQ1-port-reader':1243,'IRQ1-read-without-EOI':1229,'IRQ1-EOI-without-read':1228,
                'IRQ1-portB-clear':1253,'IRQ1-clear-without-read':1249,
                'IRQ1-controller-inhibit':1235,'IRQ1-controller-inhibit-enable':1251,
                'IRQ1-controller-enable-after-EOI':1247}
        struct.pack_into('<4H',ram,0x7bf8,0x1234,0x7c45 if a.portb_clear else 0x7c46,0,0x247)
        read=name not in ('IRQ1-EOI-without-read','IRQ1-clear-without-read');complete=name in ('IRQ1-port-reader','IRQ1-portB-clear','IRQ1-clear-without-read','IRQ1-controller-inhibit-enable','IRQ1-controller-enable-after-EOI')
        ram[0x500:0x503]=bytes([0x15,0x9e if complete and read else 0x1e if read else 0,2 if complete else 1 if read else 0])
        ram[0x503]=0x14 if read or complete else 0x15
        regs=BASE.copy();regs[0]=0xdead1214 if read or complete else 0xdead1215;regs[1]=0x11220000
        if a.controller_gate:
            ram[0x500]=0x1d if complete else 0x15
            ram[0x503]=0x1c
            regs[0]=0xdead121c
        want=literal(regs,flags=0x47,ip=0x7c4f,retired=counts[name])
        keyboard=dict(phase=0 if complete else 2,data=0x9e if complete else 0x1e,word=0x1e61,frontier=0,rejected_word=0,IRQs=2 if complete else 1)
        g=run(exe,image,initial_RAM=cold,host_clock=lambda:0,keyboard_words=(0x1e61,),seconds=max(.1,min(15,due-time.monotonic())),native_guard=32000000)
        row=dict(name=name,PASS=False,expected=want,expected_keyboard=keyboard,expected_RAM_SHA256=SHA(ram),actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
        for k in('effective_RAM','scratch','screen'):(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
        assert g['state']==want,(name,g['state'],want)
        assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
        assert g['keyboard_event']==keyboard,(name,g['keyboard_event'],keyboard)
        assert g['pending']==0 and g['ISR']==(2 if name=='IRQ1-read-without-EOI'else 0)and g['shadow']==0
        assert g['native_completed']and g['stop']==1 and g['exit_code']==0
        assert not g['outer_keyboard_remaining']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
        row['PASS']=True;save();print('PASS nonBIOS guest IRQ1 reader',name,flush=True)


def controller_probe(a,exe,rom,pins,due):
    """The synchronous un-translated keyboard command receiver, IBM AT 4-48."""
    cases={
        'resend-05':(['b005','e660','e464','a20005','e460','a20105','e464'],bytes.fromhex('15fe'),0x14,None),
        'read-id':(['b0f2','e660','e464','a20005','e460','a20105','e464','a20205',
                    'e460','a20305','e464','a20405','e460','a20505','e464'],bytes.fromhex('15fa15ab1583'),0x14,None),
        'reply-busy':(['b0f2','e660','e464','a20005','b005'],b'\x15',0x05,'e660'),
        'controller-data-priority':(['b060','e664','b005'],b'',0x05,'e660'),
        'clock-inhibited':(['b0ad','e664','b005'],b'',0x05,'e660'),
        'other-command-closed':(['b0f3'],b'',0xf3,'e660'),
    }
    names=a.only or list(cases)
    assert all(name in cases for name in names)
    rows=[]
    def save():
        result=dict(complete=len(rows)==len(names) and all(row['PASS'] for row in rows),
                    EXE=SHA(exe),cases=rows,source_pins=pins,scope=controller_probe.__doc__,
                    source_bookends=all(SHA(Path(k).read_bytes())==h for k,h in pins.items()),
                    seconds=time.monotonic()-START)
        (a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    for name in names:
        instructions,reply,last,stop=cases[name]
        body=bytes.fromhex('fa66b8ddccbbaa'+''.join(instructions))
        code=body+bytes.fromhex(stop or 'f4')
        sector=code.ljust(510,b'\0')+b'\x55\xaa'
        ram=owned_firmware(initial(sector,rom,9))
        want=literal([0xaabbcc00|last,0,0,0,0x7c00,0,0,0],
                     ip=0x7c00+len(body)+int(stop is None),retired=2+len(instructions)+int(stop is None))
        expected=expected_initial_ram(a,ram,initialize_bda=bool(reply))
        expected[0x500:0x500+len(reply)]=reply
        g=run(exe,sector+bytes(737280-512),initial_RAM=ram,host_clock=lambda:0,
              seconds=max(.1,min(10,due-time.monotonic())),native_guard=32000000)
        row=dict(name=name,PASS=False,expected=want,reply=reply.hex(),actual=g['state'],stop=g['stop'],report=g['report'])
        rows.append(row);save()
        (a.out/(name+'-effective_RAM.gz')).write_bytes(gzip.compress(g['effective_RAM'],mtime=0))
        assert g['state']==want and g['effective_RAM']==expected,(name,g['state'],want)
        assert g['native_completed'] and (g['stop'],g['exit_code'])==((2,2) if stop else (1,0))
        assert g['pending']==g['ISR']==g['shadow']==g['keyboard_event']['IRQs']==0
        assert g['scratch']==bytes(8388608) and g['screen']==ram[0xb8000:0xbc000]
        assert not g['handles'] and not g['allocations'] and g['INT09_restored'] and g['INT24_restored']
        row['PASS']=True;save();print('PASS command probe',name,flush=True)


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only',nargs='+');p.add_argument('--nonbios-reader',action='store_true');p.add_argument('--portb-clear',action='store_true');p.add_argument('--controller-gate',action='store_true');p.add_argument('--controller-probe',action='store_true')
    p.add_argument('--firmware-debug-vector', action='store_true', help='Expect the owned INT 68h firmware vector')
    p.add_argument('--historical-unknown-stop', action='store_true', help='Keep the original stop oracle for old binaries')
    a=p.parse_args();due=START+120
    a.out.mkdir(parents=True,exist_ok=False);exe=a.exe.read_bytes();rom=a.rom.read_bytes()
    files=[a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_core.py',*sorted((ROOT/'src/v2').glob('*'))]
    files.append(a.exe.with_name('native.map'))
    pins={str(f.resolve()):SHA(f.read_bytes())for f in files if f.is_file()};rows=[]
    if a.controller_probe:
        controller_probe(a,exe,rom,pins,due);return
    if a.nonbios_reader or a.portb_clear or a.controller_gate:
        nonbios_reader(a,exe,rom,pins,due);return
    def save(complete=False):(a.out/'result.json').write_text(json.dumps(dict(complete=complete,EXE=SHA(exe),cases=rows,source_pins=pins,source_bookends=all(SHA(Path(k).read_bytes())==v for k,v in pins.items()),seconds=time.monotonic()-START,scope=__doc__),indent=2)+'\n')
    unknown_cases = ['unknown-scan-unconsumed'] if a.historical_unknown_stop else [
        'unknown-scan-ignored', 'unknown-scans-then-valid',
    ]
    cases=['make-break-word-once','IF0-retains-request','STI-delayed-entry',
           'AH00-consumes-once','AH00-real-wait',*unknown_cases,
           'corrupt-ring-no-write','full-ring-no-write','IRQ0-preempts-keyboard',
           'F10-through-guest-AH00']
    if a.only:cases=[n for n in cases if n in a.only];assert len(cases)==len(a.only)
    for name in cases:
        assert time.monotonic()<due
        native_exit=False # Historical native F10 exit belongs to pre-W1 builds.
        f10=name=='F10-through-guest-AH00'
        masked=name in ('IF0-retains-request','STI-delayed-entry')or native_exit
        bad=name=='corrupt-ring-no-write'
        full=name=='full-ring-no-write'
        waiting=name=='AH00-real-wait'or f10
        unknown_stop=name=='unknown-scan-unconsumed'
        ignored=name=='unknown-scan-ignored'
        followed=name=='unknown-scans-then-valid'
        no_packet=unknown_stop or ignored
        nested=name=='IRQ0-preempts-keyboard'
        flags=0x47 if masked else 0x247
        code=b''.join(bytes([0x66,0xb8+n])+struct.pack('<I',v)for n,v in enumerate(BASE))+b'\x68'+struct.pack('<H',flags)+b'\x9d'
        if bad or full:code+=bytes.fromhex('c7061a04')+struct.pack('<H',0x1f if bad else 0x20)
        if nested:
            code+=bytes.fromhex('c7062400007dc70626000000b92c0190e2fd')
        elif followed:
            code+=bytes.fromhex('b9900190e2fd')  # MOV CX,400; NOP; LOOP back
        elif native_exit:code+=bytes.fromhex('b92c0190e2fd')
        else:code+=bytes.fromhex('b400cd16')if waiting else b'\x90'*300
        if name=='STI-delayed-entry':code+=bytes.fromhex('fb90')
        if name=='AH00-consumes-once':code+=bytes.fromhex('b400cd16')
        code+=b'\xfa\xf4';sector=bytearray(code.ljust(510,b'\0')+b'\x55\xaa');assert len(sector)==512
        if nested:
            # Public hook enables IRQ0, waits across the next256 sample, then
            # chains the actual owned BIOS09 with PUSHF/CALL FAR/IRET.
            handler=bytes.fromhex('5051fb90b92c0190e2fd9c9ab0ff00f05958cf')
            sector[0x100:0x100+len(handler)]=handler
        sector=bytes(sector)
        image=sector+bytes(737280-512);(a.out/(name+'.img')).write_bytes(image)
        accepted=not no_packet and name!='IF0-retains-request'and not native_exit
        cold=owned_firmware(initial(sector,rom,9))
        # The IVT/BDA page is initialized on its first actual guest access.
        expected_ram=expected_initial_ram(a,cold,initialize_bda=accepted)
        struct.pack_into('<H',expected_ram,0x7bfe,flags)
        frame_ip = {
            'unknown-scans-then-valid': 0x7c38,
            'corrupt-ring-no-write': 0x7d2f,
            'full-ring-no-write': 0x7d2f,
            'STI-delayed-entry': 0x7d62,
        }.get(name, 0x7d2a)
        if accepted:struct.pack_into('<4H',expected_ram,0x7bf8,0x1234,frame_ip,0,0x247)
        if waiting:struct.pack_into('<7H',expected_ram,0x7bf2,0x1e,0xff97,0xf000,0x246,0x7c38,0,0x247)
        if accepted and not (bad or full):expected_ram[0x41c:0x420]=bytes.fromhex('2000611e')
        if bad or full:struct.pack_into('<H',expected_ram,0x41a,0x1f if bad else 0x20)
        regs=BASE.copy()
        if followed:
            regs[1]=0x11220000
        if native_exit:regs[1]=0x11220032
        if name=='AH00-consumes-once':
            regs[0]=0xdead1e61;expected_ram[0x41a:0x41c]=b'\x20\0'
            struct.pack_into('<H',expected_ram,0x7bfa,0x7c00+len(code)-2)
        if waiting:regs[0]=0xdead1e61;expected_ram[0x41a:0x41c]=b'\x20\0'
        if f10:regs[0]=0xdead4400;expected_ram[0x41e:0x420]=b'\x00\x44'
        if nested:
            regs[1]=0x11220000
            expected_ram[0x24:0x28]=bytes.fromhex('007d0000')
            expected_ram[0x46c:0x470]=struct.pack('<I',1)
            # The PUSHF/CALL FAR BIOS chain has IF1. Its EOI legitimately
            # permits release IRQ09 before POP AX atF000:FFB7. That deeper
            # hook frame overwrites the earlier nested timer's stack residue.
            struct.pack_into('<18H',expected_ram,0x7bdc,
                             0x1220,0x7d10,0,0x247,0,0x1220,0xffb7,0xf000,
                             0x247,0x1234,0x7d10,0,0x247,0xb3,0x1234,0x7c44,0,0x247)
        if bad:regs[4]=0x99887bf8
        retired = {
            'unknown-scans-then-valid': 824,
            'unknown-scan-ignored': 311,
            'unknown-scan-unconsumed': 256,
            'IRQ0-preempts-keyboard': 1863,
            'AH00-real-wait': 275,
            'F10-through-guest-AH00': 275,
            'AH00-consumes-once': 335,
            'corrupt-ring-no-write': 257,
            'full-ring-no-write': 324,
            'IF0-retains-request': 311,
            'STI-delayed-entry': 325,
        }.get(name, 323)
        if native_exit:
            retired = 512
        if not (native_exit or bad or unknown_stop):retired+=1  # CLI before HLT
        expected=literal(regs,flags=0x247 if native_exit or unknown_stop else 0x47,ip=0x7c38 if native_exit else 0xffb1 if bad else 0x7d2a if unknown_stop else 0x7c00+len(code),retired=retired)
        if bad:expected['segments'][1]=0xf000;expected['bases'][1]=0xf0000
        rejected_word = {'unknown-scans-then-valid': 0x8200, 'unknown-scan-ignored': 0x8100,
                         'unknown-scan-unconsumed': 0x8061}.get(name, 0)
        kbd=dict(phase=2 if bad else 1 if name=='IF0-retains-request'or native_exit else 0,
                 data=0 if no_packet else 0x1e if bad or name=='IF0-retains-request'or native_exit else 0x9e,
                 word=0 if no_packet else 0x1e61,frontier=1 if unknown_stop else 2 if bad else 0,
                 rejected_word=rejected_word,
                 IRQs=0 if no_packet or name=='IF0-retains-request'or native_exit else 1 if bad else 2)
        if f10:kbd.update(data=0xc4,word=0x4400)
        clock_calls=[0]
        def clock():
            clock_calls[0]+=1
            return int(nested and clock_calls[0]>=4)
        keys = {
            'F10-through-guest-AH00': (0x4400,),
            'unknown-scan-unconsumed': (0x8061,),
            'unknown-scan-ignored': (0x8100,),
            'unknown-scans-then-valid': (0x8100, 0x8200, 0x1e61),
        }.get(name, (0x1e61,))
        observation={}
        rejected_count = None
        if ignored or followed:
            address = re.search(r'^\s*[0-9a-fA-F]+\s+([0-9a-fA-F]+)\s+v2_keyboard_rejected_count\s*$',
                                a.exe.with_name('native.map').read_text(), re.M)
            assert address, 'The new rejection tests need the matching native map'
            location = 0x10100 + layout(exe[32:])['data_file_offset'] + int(address[1], 16)
            machines = []
            def remember(machine, *_):
                machines.append(machine)
            observation.update(observer=remember, observer_points=('start',))
        g=run(exe,image,initial_RAM=cold,host_clock=clock,keyboard_words=keys,seconds=max(.1,min(15,due-time.monotonic())),native_guard=32000000,**observation)
        if ignored or followed:
            machine, = machines
            rejected_count = int.from_bytes(machine.mem_read(location,4), 'little')
        row=dict(name=name,PASS=False,expected=expected,expected_keyboard=kbd,expected_RAM_SHA256=SHA(expected_ram),actual={k:v for k,v in g.items()if k not in ('effective_RAM','scratch','screen','foreign_file')});rows.append(row);save()
        if ignored or followed:
            row['rejected_count'] = rejected_count
        try:
            assert g['state']==expected,(name,g['state'],expected)
            assert g['effective_RAM']==expected_ram and g['scratch']==bytes(8388608)and g['screen']==expected_ram[0xb8000:0xbc000]
            assert g['keyboard_event']==kbd,(g['keyboard_event'],kbd)
            # New stop-only fields preserve the actual keyboard admission
            # facts; old immutable binaries legitimately lack these fields.
            if 'KEY_PHASE_DATA='in g['report']:
                for key,value in {
                    'KEY_PHASE_DATA':kbd['phase']|(kbd['data']<<8),
                    'KEY_WORD':kbd['word'],'KEY_FRONTIER':kbd['frontier'],
                    'KEY_IRQS':kbd['IRQs'],
                }.items():
                    width=8 if key=='KEY_IRQS'else 4
                    assert f'{key}={value:0{width}X}\r\n'in g['report'],(name,key,value)
            assert g['pending']==0 and g['ISR']==(2 if bad else 0)and g['shadow']==0
            assert g['stop']==(20 if native_exit else 4 if unknown_stop else 2 if bad else 1)and g['exit_code']==(2 if unknown_stop or bad or native_exit else 0)
            assert g['outer_keyboard_remaining']==([0x8061]if unknown_stop else [])
            if ignored or followed:
                assert rejected_count == (2 if followed else 1)
            if nested:assert 'IRQCOUNT=00000001\r\n'in g['report']
            assert not g['allocations']and not g['handles']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        except BaseException:
            for k in ('effective_RAM','scratch','screen'):(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            raise
        row['PASS']=True;save();print('PASS cold IRQ09 event',name,flush=True)
    save(True)


if __name__=='__main__':main()
