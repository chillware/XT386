"""Cold literal PIT0 mode2/3 byte programs;outer clock is an explicit fixture.

No Python guest CPU/device implementation. The outer BIOS/PIT fixture supplies
clock pins only;native8086 assembly performs counter,port and IRQ-credit work.
"""
import time
START=time.monotonic()
import argparse,importlib.util,json,hashlib,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware


def cases():
    init=[('w',0x43,0x34),('w',0x40,0x34),('w',0x40,0x12),('t',1)]
    rows=[
      ('mode2-latched-alive',[('w',0x43,0x34),('w',0x40,0xa6),('w',0x40,0xfb),('t',1),('w',0x43,0),('r',0x40,0xa6),('t',20),('r',0x40,0xfb)],dict(mode=2,reload=64422,phase=19,OUT=1,enabled=1,load_wait=0,latched=0,latch_value=64422),0),
      ('latch-command-preserves-mode',init+[('w',0x43,15),('r',0x40,0x34),('r',0x40,0x12)],dict(mode=2,reload=0x1234,phase=0,access=3,latched=0,latch_value=0x1234),0),
      ('unlatched-pair-can-tear',init+[('r',0x40,0x34),('t',0x102),('r',0x40,0x11)],dict(mode=2,reload=0x1234,phase=0x101,read_phase=0),0),
      ('mode2-first-rising-edge',[('w',0x43,0x34),('w',0x40,4),('w',0x40,0),('t',5),('r',0x40,4),('r',0x40,0)],dict(mode=2,reload=4,phase=0,OUT=1),1),
      ('mode-word-forces-rising-OUT',[('w',0x43,0x34),('w',0x40,4),('w',0x40,0),('t',4),('r',0x40,1),('r',0x40,0),('w',0x43,0x36)],dict(mode=3,reload=4,phase=0,OUT=1,enabled=0),1),
      ('low-only',[('w',0x43,0x14),('w',0x40,4),('t',1),('r',0x40,4),('t',2),('r',0x40,3)],dict(mode=2,reload=4,phase=1,access=1,read_phase=0),0),
      ('high-only',[('w',0x43,0x24),('w',0x40,0x12),('t',1),('r',0x40,0x12),('t',0x101),('r',0x40,0x11)],dict(mode=2,reload=0x1200,phase=0x100,access=2,read_phase=0),0),
      ('mode3-odd-halves',[('w',0x43,0x36),('w',0x40,5),('w',0x40,0),('t',2),('r',0x40,4),('r',0x40,0),('t',4),('r',0x40,5),('r',0x40,0),('t',6),('r',0x40,5),('r',0x40,0)],dict(mode=3,reload=5,phase=0,OUT=1),1),
      ('mode2-pending-reload',[('w',0x43,0x34),('w',0x40,4),('w',0x40,0),('t',3),('w',0x40,7),('w',0x40,0),('t',5),('r',0x40,7),('r',0x40,0)],dict(mode=2,reload=7,phase=0,OUT=1,reload_pending=0),1),
      ('mode3-next-half-reload',[('w',0x43,0x36),('w',0x40,6),('w',0x40,0),('t',3),('w',0x40,5),('w',0x40,0),('t',4),('r',0x40,5),('r',0x40,0),('t',6),('r',0x40,5),('r',0x40,0)],dict(mode=3,reload=5,phase=0,OUT=1,reload_pending=0),1),
      ('legacy-default-zero-reload',[('w',0x40,0),('w',0x40,0)],dict(mode=3,reload=0,phase=0,OUT=1,active=0,source_valid=0),0),
      ('count1-closed-after-earlier-byte',[('w',0x43,0x34),('w',0x40,1),('x',0x40,0)],dict(mode=2,reload=0,write_phase=1,enabled=0),0),
      ('counter-not-loaded-closed',[('w',0x43,0x34),('z',0x40)],dict(mode=2,reload=0,enabled=0),0),
      ('overlapping-latch-retains-count',init+[('w',0x43,0),('t',2),('w',0x43,0),('r',0x40,0x34),('r',0x40,0x12)],dict(mode=2,reload=0x1234,phase=1,latched=0,latch_value=0x1234,latch_phase=0),0),
      ('unfinished-read-before-write-closed',init+[('r',0x40,0x34),('x',0x40,0x55)],dict(mode=2,reload=0x1234,read_phase=1,write_phase=0),0),
    ]
    rows +=[(f'closed-control-{v:02x}',[('x',0x43,v)],dict(mode=3,reload=0,active=0,source_valid=0),0)for v in(0x30,0x32,0x38,0x3a,0x35,0x74,0xc0)]
    rows +=[(f'closed-read-{v:02x}',[('z',v)],dict(mode=3,reload=0,active=0,source_valid=0),0)for v in(0x41,0x43)]
    rows.append(("speaker-rate-control",[("w",0x43,0xb4)],dict(mode=3,reload=0,active=0,source_valid=0),0))
    rows.append(("speaker-reset-count",[("r",0x42,0)],dict(mode=3,reload=0,active=0,source_valid=0),0))
    return rows


def count_readback_cases():
    # Intel 8254 Fig. 10/13: D2 latches counter 0 count without status.
    init=[('w',0x43,0x34),('w',0x40,0x34),('w',0x40,0x12),('t',1)]
    want=dict(mode=2,reload=0x1234,access=3,latched=0,latch_phase=0,latch_value=0x1234)
    yield ('readback-0-count-held',init+[('w',0x43,0xd2),('r',0x40,0x34),
           ('t',20),('r',0x40,0x12)],dict(want,phase=19),0,None)
    yield ('readback-0-repeat-preserves-first',init+[('w',0x43,0xd2),('r',0x40,0x34),
           ('t',20),('w',0x43,0xd2),('r',0x40,0x12)],dict(want,phase=19),0,None)
    yield ('readback-0-then-latch-retains-first',init+[('w',0x43,0xd2),
           ('t',20),('w',0x43,0),('r',0x40,0x34),('r',0x40,0x12)],dict(want,phase=19),0,None)
    short=[('w',0x43,0x34),('w',0x40,4),('w',0x40,0),('t',1),('w',0x43,0xd2)]
    yield ('readback-0-does-not-consume-IRQ0',short+[('t',5),('r',0x40,4),('r',0x40,0)],
           dict(want,reload=4,phase=0,latch_value=4,OUT=1),1,None)
    for value in (0xc2,0xe2,0xd3,0xd4,0xd8):
        yield (f'readback-closed-{value:02x}',[('x',0x43,value)],
               dict(mode=3,reload=0,active=0,source_valid=0,latched=0),0,None)


def speaker_cases():
    def program(divisor, control=0xb6):
        return [('w',0x43,control),('w',0x42,divisor&255),('w',0x42,divisor>>8)]

    enabled=[('w',0x61,0x43)]
    for name,ops,expected in (
        ('speaker-low-high-zero',program(0)+[('r',0x61,0x40)],
         dict(configured=1,ready=1,reload=0,phase=0,output=1,load_wait=0)),
        ('speaker-alias-pair',program(0x1234,0xbe),
         dict(configured=1,ready=1,reload=0x1234,write_phase=0)),
        ('speaker-count-load',program(5)+enabled+[('t',1),('r',0x61,0x43)],
         dict(reload=5,phase=0,output=1,load_wait=0)),
        ('speaker-odd-falling-edge',program(5)+enabled+[('t',4),('r',0x61,0x43)],
         dict(reload=5,phase=3,output=0)),
        ('speaker-odd-rising-edge',program(5)+enabled+[('t',6),('r',0x61,0x43)],
         dict(reload=5,phase=0,output=1)),
        ('speaker-even-falling-edge',program(4)+enabled+[('t',3),('r',0x61,0x43)],
         dict(reload=4,phase=2,output=0)),
        ('speaker-gate-forces-high',program(5)+enabled+
         [('t',4),('r',0x61,0x43),('w',0x61,0x40),('r',0x61,0x40)],
         dict(reload=5,phase=0,output=1,load_wait=0)),
        ('speaker-gate-restarts',program(5)+enabled+
         [('t',4),('w',0x61,0x40),('t',5),*enabled,('t',7),('r',0x61,0x43)],
         dict(reload=5,phase=1,output=1,load_wait=0)),
        ('speaker-data-separate',program(5)+[('w',0x61,0x41),('t',4),('r',0x61,0x41)],
         dict(reload=5,phase=3,output=0)),
        ('speaker-next-half-reload',program(4)+enabled+
         [('t',2),('w',0x42,5),('w',0x42,0),('t',3),('r',0x61,0x43)],
         dict(reload=5,phase=3,output=0,pending=0)),
        ('speaker-invalid-divisor', [('w',0x43,0xb6),('w',0x42,1),('x',0x42,0)],
         dict(configured=1,ready=0,reload=0,low=1,write_phase=1)),
        ('speaker-unconfigured-gate',[('w',0x61,0x43),('r',0x61,0x43)],
         dict(configured=0,ready=0,output=1)),
    ):
        yield name,ops,dict(mode=3,reload=0),0,expected
    for mode in (0, 1, 2, 4, 5):
        for elapsed in (1, 4, 5, 6):
            clocks = elapsed - 1
            count = (4-clocks) & 65535
            if mode == 2:
                count = 4-(clocks % 4)
                high = count != 1
            elif mode in (0, 1):
                high = clocks >= 4
            else:
                high = clocks != 4
            ops = program(4, 0xb0+2*mode)+enabled+[
                ('t',elapsed),('r',0x42,count & 255),('r',0x42,count >> 8)]
            yield (f'speaker-mode-{mode}-at-{elapsed}',ops,dict(mode=3,reload=0),0,
                   dict(reload=4,output=int(high),load_wait=0))
    for mode in (0, 1, 2, 4, 5):
        # A falling gate suspends 0/4, inhibits 2, and leaves 1/5 running.
        count = 1 if mode in (1, 5) else 3
        ops = program(4, 0xb0+2*mode)+enabled+[
            ('t',2),('w',0x61,0x40),('t',4),('r',0x42,count),('r',0x42,0)]
        yield (f'speaker-mode-{mode}-gate',ops,dict(mode=3,reload=0),0,dict(reload=4))
    for mode in (0, 4):
        yield (f'speaker-inhibited-load-{mode}', program(4, 0xb0+2*mode)+[
            ('t',3),('r',0x42,4),('r',0x42,0)],dict(mode=3,reload=0),0,
            dict(reload=4,phase=0,load_wait=0))
    yield ('speaker-rate-wide-pending',program(0,0xb4)+enabled+[
        ('t',1),('w',0x42,5),('w',0x42,0),('t',2),('r',0x42,255),('r',0x42,255)],
        dict(mode=3,reload=0),0,dict(reload=0,phase=1,pending=1))
    yield ('speaker-keeps-PIT0-IRQ',
           [('w',0x43,0x34),('w',0x40,4),('w',0x40,0),('t',1)]+program(5)+enabled+
           [('t',6),('r',0x61,0x43)],
           dict(mode=2,reload=4,phase=1,last_edges=1),1,dict(reload=5,phase=4,output=0))


def speaker_read_cases():
    initialize=[('w',0x43,0xb6)]
    gate=[('w',0x61,0x43)]
    odd=initialize+[('w',0x42,5),('w',0x42,0)]+gate
    wide=initialize+[('w',0x42,0x34),('w',0x42,0x12)]+gate
    for name,ops,expected in (
        ('speaker-read-before-first-load',initialize+[('r',0x42,0),('r',0x42,0)],
         dict(configured=1,ready=0,output=1)),
        ('speaker-live-odd-halves',odd+[('t',2),('r',0x42,4),('r',0x42,0),
         ('t',3),('r',0x42,2),('r',0x42,0),('t',4),('r',0x42,5),('r',0x42,0),
         ('t',5),('r',0x42,2),('r',0x42,0),('t',6),('r',0x42,5),('r',0x42,0)],
         dict(reload=5,phase=0,output=1)),
        ('speaker-live-pair-can-tear',wide+[('t',1),('r',0x42,0x34),('t',0x102),('r',0x42,0x10)],
         dict(reload=0x1234,phase=0x101,output=1)),
        ('speaker-gate-holds-count',wide+[('t',4),('w',0x61,0x40),('t',0x102),('r',0x42,0x2e),
         ('r',0x42,0x12)]+gate+[('t',0x103),('r',0x42,0x34),('r',0x42,0x12)],
         dict(reload=0x1234,phase=0,output=1)),
        ('speaker-control-preserves-count-before-load',wide+[('t',4),('w',0x43,0xb6),
         ('t',0x102),('r',0x42,0x2e),('r',0x42,0x12)],
         dict(configured=1,ready=0,phase=0,output=1)),
        ('speaker-unfinished-read-blocks-control',wide+[('t',1),('r',0x42,0x34),('x',0x43,0xb6)],
         dict(configured=1,ready=1,reload=0x1234,write_phase=0)),
        ('speaker-unfinished-read-blocks-data',wide+[('t',1),('r',0x42,0x34),('x',0x42,0x20)],
         dict(configured=1,ready=1,reload=0x1234,write_phase=0)),
        ('speaker-unfinished-write-blocks-read',initialize+[('w',0x42,0x34),('z',0x42)],
         dict(configured=1,ready=0,low=0x34,write_phase=1)),
    ):
        yield name,ops,dict(mode=3,reload=0),0,expected
    yield ('speaker-read-retains-pending-IRQ0',
           [('w',0x43,0x34),('w',0x40,4),('w',0x40,0),('t',1)]+odd+
           [('t',5),('r',0x42,5),('r',0x42,0)],
           dict(mode=2,reload=4,phase=0),1,dict(reload=5,phase=3,output=0))


def main():
    p=argparse.ArgumentParser()
    for k in ('exe','rom','out'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--diagnostic-harness',type=Path,help='Explicit sparse-overlay copy of the existing outer BIOS harness;not a product CPU helper')
    p.add_argument('--before',action='store_true',help='Pre-PIT first-case expected failure;no native PIT callbacks supplied')
    p.add_argument('--first-only',action='store_true')
    group=p.add_mutually_exclusive_group()
    group.add_argument('--speaker',action='store_true',help='Counter 2 mode-3 and PC speaker gate controls')
    group.add_argument('--speaker-read',action='store_true',help='Counter 2 live reads and bus ordering')
    group.add_argument('--count-readback',action='store_true',help='8254 counter-0 count read-back and its boundaries')
    a=p.parse_args();a.out.mkdir(exist_ok=False)
    harness=(a.diagnostic_harness or ROOT/'scripts/v2_harness.py').resolve();assert harness.is_relative_to(ROOT)
    spec=importlib.util.spec_from_file_location('pit_outer_diagnostic',harness);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    from build_v2 import layout
    external=layout(a.exe.read_bytes()[32:]).get('external_rom')
    rows=[];inputs=[a.exe,a.rom,Path(__file__),harness];pins={str(f):hashlib.sha256(f.read_bytes()).hexdigest()for f in inputs};d=dict(complete=False,scope=__doc__,source_pins=pins,cases=rows,before=a.before)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    try:
        if a.count_readback:
            programs = list(count_readback_cases())
        elif a.speaker_read:
            programs = list(speaker_read_cases())
        elif a.speaker:
            programs = list(speaker_cases())
        else:
            programs = [(*row,None) for row in cases()]
        for name,ops,want_device,pending,want_speaker in (programs[:1]if a.first_only else programs):
            assert time.monotonic()-START<120
            regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x17000,0x12345678,0xabcdef01,0x88772000]
            prefix=['cli','push word 8d7h','popf']+[f'mov {r},{v}'for r,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]
            body=[];witness=[];epochs=[];closed=False
            for op,*args in ops:
                if op=='t':body+=['nop'];epochs.append((len(prefix)+len(body),args[0]));continue
                port=args[0]
                if op in ('w','x'):
                    value=args[1];regs[0]=(regs[0]&~255)|value;body+=[f'mov al,{value}',('tested: 'if op=='x'else'')+f'out {port},al']
                else:
                    body +=[('tested: 'if op=='z'else'')+f'in al,{port}']
                    if op=='r':body+=['stosb'];regs[0]=(regs[0]&~255)|args[1];regs[7]+=1;witness.append(args[1])
                if op in ('x','z'):closed=True;break
            text='cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(prefix+body+['hlt'])+'\nend:\ndb "PITCOLD1"\ndw end,'+('tested'if closed else'end')+'\ntimes 510-($-$$)db 0\ndw 0aa55h\n'
            asm=a.out/(name+'.asm');out=a.out/(name+'.sector');asm.write_text(text);subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(asm),'-o',str(out)],check=True,timeout=10);raw=out.read_bytes();end,tested=struct.unpack_from('<2H',raw,raw.index(b'PITCOLD1')+8)
            want=literal(regs,flags=0x8d7,ip=tested if closed else end,retired=len(prefix)+len(body)+( -1 if closed else 1))
            cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18));ram=bytearray(cold);ram[0x7bfe:0x7c00]=bytes.fromhex('d708');ram[0x2000:0x2000+len(witness)]=bytes(witness)
            def clock(u,m):
                retired=int.from_bytes(u.mem_read(0x10100+m['data_file_offset']+m['arch']+136,4),'little');value=0
                for at,ticks in epochs:
                    if retired>=at:value=ticks
                return 100*65536+value
            files={r'C:\TOOLS\GLABIOS.ROM':a.rom.read_bytes()} if external else {}
            g=mod.run(a.exe.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,extra_files=files,host_clock=lambda:0,seconds=10,native_guard=16000000,**({}if a.before else dict(host_pit_clock=clock)))
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,expected_PIT=want_device,PIT=g.get('PIT8253'),postBIOS=g.get('postBIOS_control'),pending=g['pending'],report=g['report']);rows.append(row);save()
            if want_speaker is not None:
                row.update(expected_speaker=want_speaker,speaker=g.get('PIT2'))
                save()
            assert g['state']==want and row['RAM_equal'],row
            assert g['PIT8253']is not None and all(g['PIT8253'][k]==v for k,v in want_device.items()),row
            if want_speaker is not None:
                assert row['speaker'] is not None and all(row['speaker'][key]==value for key,value in want_speaker.items()),row
            if name=='count1-closed-after-earlier-byte':assert g['postBIOS_control']['PIT0_low']==1
            assert g['pending']==pending and g['ISR']==g['shadow']==0 and g['native_error']==0
            assert g['scratch']==bytes(8388608)and g['native_completed']and g['exit_code']==(2 if closed else 0)and g['stop']==(2 if closed else 1)and not g['handles']and not g['allocations']and not g['scratch_exists']and g['input_unchanged']and g['INT09_restored']and g['INT24_restored']
            row['PASS']=True;save()
        d['complete']=True;print('PASS',len(rows),'cold literal PIT CPU/full8MiB/bus/pending questions',flush=True)
    except BaseException as error:d['error']=repr(error);raise
    finally:d.update(seconds=time.monotonic()-START,source_bookends=all(hashlib.sha256(Path(k).read_bytes()).hexdigest()==v for k,v in pins.items()));save()


if __name__=='__main__':main()
