"""Public monitor/owned-firmware literal, not an ordinary INT privilege bypass."""
import time
START = time.monotonic()
import argparse
import gzip
import hashlib
import json
import os
import struct
import subprocess
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_v86_execution_cases import BASE
from v2_v86_interrupt_cases import make
from v2_v86_disk_cases import DATA, STUB


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--exe', type=Path, required=True)
    p.add_argument('--rom', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--iopl', type=int, choices=(0,1,2,3), default=0)
    p.add_argument('--scenario', choices=('normal','paged','readonly','wrong-origin','wrong-CS','damaged','prefix','shadow','cross','read-error','read-short','event-closed','adapter','adapter-paged','adapter-followup'), default='normal')
    p.add_argument('--service',choices=('disk','memory','video','keyboard','event'),default='disk')
    p.add_argument('--rf',action='store_true',help='Real monitor IRETD sets RF at the owned service entry')
    p.add_argument('--video-mode',type=lambda s:int(s,0),default=0x1130,help='Literal adapter call AX;only used by adapter scenarios')
    a = p.parse_args(); assert not a.out.exists(); a.out.mkdir()
    H = lambda b: hashlib.sha256(b).hexdigest()
    pins = {str(q): H(q.read_bytes()) for q in
            (a.exe, a.rom, Path(__file__), ROOT/'scripts/v2_harness.py',
             ROOT/'scripts/v2_v86_interrupt_cases.py', *sorted((ROOT/'src/v2').glob('*.inc')))}
    r = dict(complete=False, PID=os.getpid(), source_pins=pins,
             scope=__doc__, outer_seconds=120, guest_seconds=15, builds=[],
             IOPL=a.iopl, scenario=a.scenario,service=a.service,RF=a.rf)
    (a.out/'executing-test.py').write_bytes(Path(__file__).read_bytes())
    def save():
        (a.out/'result.json').write_text(json.dumps(r, indent=2)+'\n')
    def build(src, dest):
        argv = [str(ROOT/'tools/nasm-2.16.03/nasm.exe'), '-f', 'bin', '-o', str(dest), str(src)]
        with dest.with_suffix('.stdout').open('xb') as out, dest.with_suffix('.stderr').open('xb') as err:
            child = subprocess.Popen(argv, stdout=out, stderr=err, cwd=ROOT)
            receipt = dict(PID=child.pid, argv=argv); r['builds'].append(receipt); save()
            receipt['numeric_wait'] = child.wait(timeout=10); save()
            assert receipt['numeric_wait'] == 0
    save()
    try:
        regs = BASE.copy(); regs[:5] = [0xaabb0201, 0x11220002, 0x55660000, 0x99aa0800, 0x12346000]
        if a.service=='event':assert a.scenario=='event-closed'
        elif a.service!='disk':assert a.scenario in(('normal','paged','wrong-origin','adapter','adapter-paged','adapter-followup')if a.service=='video'else('normal','paged','wrong-origin'))
        adapter_case=a.scenario in('adapter','adapter-paged','adapter-followup')
        followup=a.scenario=='adapter-followup'
        if followup:assert a.iopl==3
        if a.iopl==3:assert adapter_case,'IOPL3 positive return is the adapter oracle only'
        source_failed=a.scenario in('read-error','read-short')
        entry,vector,private,output_ax,body_count,fault_ip,fault_cs,fault_sp={
            'disk':(0xfe00,0x13,0xf3,0x0001,13,0xfe06,0xf000,0x12345ff6),
            'memory':(0xfe40,0x15,0xf5,0x1c00,13,0xfe46,0xf000,0x12345ff6),
            'video':(0xfe21,0x10,0xf4,0x5003,10,0xfe23,0xf000,0x12345ffa),
            'keyboard':(0xffa7,0x16,0xf1,0x001e,11,0x507,0,0x12346000),
            'event':(0xffb1,0x09,0xf2,0,9,0xffb1,0xf000,0x12345ffa)}[a.service]
        if a.service=='memory':regs[0]=0xaabb8800
        if a.service=='video':regs[0]=0xaabb0f00;regs[3]=0x99aa0000
        if adapter_case:
            assert 0<=a.video_mode<=65535
            regs[0]=0xaabb0000|a.video_mode;output_ax=0xbeef;body_count=11;fault_ip=0x13;fault_cs=0xc000
            if a.iopl==3:body_count=13;fault_ip=0x508;fault_cs=0;fault_sp=0x12346000
            if followup:body_count=25;fault_ip=0x512
        if a.service=='keyboard':regs[0]=0xaabb0100
        vmflags=0x20002|(a.iopl<<12)|(0x10000 if a.rf else 0)
        if a.service in('video','keyboard'):vmflags|=0x200
        resultflags=vmflags|(0x44 if a.service=='keyboard'else 0)
        denied=a.scenario in ('wrong-origin','wrong-CS','damaged','prefix','event-closed')
        pg=a.scenario in ('paged','readonly','damaged','prefix','shadow','cross','read-error','read-short','adapter-paged','adapter-followup')
        if a.scenario=='cross':regs[3]=0x99aa1ff0
        target_ip,target_cs=(0x507,0)if a.scenario=='wrong-origin'else((0xfdf0,0xf001)if a.scenario=='wrong-CS'else((0xfdff,0xf000)if a.scenario=='prefix'else(0xfe00,0xf000)))
        if not denied:target_ip=entry
        if a.scenario=='event-closed':target_ip=entry
        handler = [f'mov dword [ss:esp],{target_ip}', f'mov dword [ss:esp+4],{target_cs}',
                   f'mov dword [ss:esp+8],{vmflags}', 'iretd',
                   'times 30h-($-handler) db 0', 'hlt']
        # The original INT13 is allowed atIOPL3 and really enters this monitor.
        # Only its actual IRETD lowers IOPL before the private firmware escape.
        gp_gate = struct.pack('<HHBBH', 0x7d70, 0x20, 0, 0x8e, 0)
        prep = [f'mov dword [{0x3068+i}],{int.from_bytes(gp_gate[i:i+4], "little")}' for i in (0, 4)]
        if a.iopl==3:prep += [f'mov dword [{0x3030+i}],{int.from_bytes(gp_gate[i:i+4], "little")}'for i in(0,4)]
        if a.scenario in ('damaged','prefix','shadow'):
            prep += ['push ds','mov ax,0f000h','mov ds,ax','mov si,0fe00h',
                     'xor ax,ax','mov es,ax','mov di,5e00h','mov cx,23','rep movsb','pop ds']
            if a.scenario!='shadow':prep +=['mov byte [5e16h],90h'if a.scenario=='damaged'else'mov byte [5dffh],66h']
        entries={0xa000:5 if a.scenario=='readonly'else 7,0xa014:0x5007,0xa3fc:0x5007 if a.scenario in ('damaged','prefix','shadow')else 0xff007}if pg else{}
        if adapter_case and pg:entries[0xa300]=0xc0007
        if followup:entries[0xa2e0]=0x35007 # User video address is ordinary RAM,not hostVRAM.
        if a.scenario=='cross':entries.update({0xa004:7,0xa008:0x30007})
        item = make('owned-firmware-IOPL'+str(a.iopl)+'-'+a.scenario, build, a.out, literal,
                    vector=vector, flags=0x23002, initial_regs=regs,
                    selectors=[0]*6, insn='9c0e680705cd'+bytes([vector]).hex(),after='b803009c0e681105cd10fa'if followup else('cd'+bytes([private]).hex()if a.scenario=='wrong-origin'else'fa'),
                    handler=handler, prep_extra=prep,pg=pg,entries=entries)
        _, code, expected, changes, _, meta = item
        sector = bytes.fromhex(code)+b'\x55\xaa'
        expected['registers'] = regs.copy()
        expected['registers'][0] = regs[0] if denied or a.scenario=='readonly'or source_failed else 0xaabb0000|output_ax
        expected['registers'][4] = 0x6fd8
        expected['registers'][5] = 0x12345ff8 if not denied and a.service in('disk','memory')else 0x12345678
        expected.update(EIP=0x7d71,EFLAGS=(vmflags if denied else resultflags)&~0x34300,retired=meta['entry_retired']+(9 if denied else body_count))
        changes[0x3068] = gp_gate
        if a.iopl==3:changes[0x3030]=gp_gate
        frame_at=0x30fd8 if pg else 0x6fd8
        changes[frame_at] = struct.pack('<10I',0,target_ip if denied else fault_ip,target_cs if denied else fault_cs,
                                    (vmflags if denied else resultflags)|0x10000,0x12345ffa if denied else fault_sp,0,0,0,0,0)
        if a.iopl==3:
            changes.pop(frame_at)
            # Actual adapter IRET consumes the original word frame. CLI then
            # completes;the following undefined opcode faults at0508. UD has
            # no error-code slot,unlike the low-IOPL IRET GP control.
            frame_at=0x30fdc if pg else 0x6fdc
            for at in range(frame_at,frame_at+36):changes.pop(at,None)
            changes[frame_at]=struct.pack('<9I',fault_ip,0,0x33002,0x12346000,0,0,0,0,0)
            expected['registers'][4]=0x6fdc;expected['EFLAGS']=0x3002
        stack_words=[(0x5ffa,0x511 if followup else 0x507),(0x5ffc,0),(0x5ffe,0x3002)]
        if not denied and a.scenario!='readonly'and not source_failed and a.service in('disk','memory'):stack_words +=[(0x5ff8,0x5678),(0x5ff6,output_ax)]
        for at, value in stack_words:
            changes[at] = struct.pack('<H',value)
        if not denied and a.scenario!='readonly'and not source_failed and a.service=='disk':
            if a.scenario=='cross':changes.update({0xff0:DATA[:16],0x30000:DATA[16:]})
            else:changes[0x800] = DATA
        if pg:
            table={0x9000:0xa007,0xa000:entries[0xa000],0xa00c:0x3003,0xa010:0x4003,0xa014:0x5007,0xa018:0x30003,0xa01c:0x7003,0xa040:0x10003,0xa3fc:entries[0xa3fc]}
            dirty={5,6,7}|({0}if not denied and a.scenario!='readonly'and a.service=='disk'else set())
            if a.scenario=='cross':table.update({0xa004:7,0xa008:0x30007});dirty={1,2,5,6,7}
            if adapter_case:table[0xa300]=0xc0027
            for at,value in table.items():changes[at]=struct.pack('<I',value|0x20|(0x40 if at!=0x9000 and(at-0xa000)//4 in dirty else 0))
        if a.scenario=='readonly'or source_failed:
            changes.pop(frame_at)
            # make() expresses its original software frame as individual
            # bytes. Remove those old keys before replacing the full frame.
            for at in range(0x30fdc,0x31000):changes.pop(at,None)
            changes[0x30fdc]=struct.pack('<9I',0xfe00,0xf000,vmflags,0x12345ffa,0,0,0,0,0)
            expected.update(segments=[0,0xf000,0,0,0,0],bases=[0,0xf0000,0,0,0,0],limits=[65535]*6,access=[147,155,147,147,147,147],attributes=[1]*6,CPL=3,EIP=0xfe00,EFLAGS=vmflags,retired=meta['entry_retired']+8)
            expected['registers'][4]=0x12345ffa;expected['registers'][5]=0x12345678
        cold = owned_removable_firmware(initial(sector, a.rom.read_bytes(), 9))
        adapter=None
        if adapter_case:
            adapter=bytearray(4096);adapter[:3]=bytes.fromhex('55aa08')
            adapter[16:20]=bytes.fromhex('b8efbecf');adapter[-1]=(-sum(adapter))&255
            cold[0xc0000:0xc1000]=adapter
        # Real guest copy/map/alias writes: changing initial_RAM ROM would not
        # change the product's immutable embedded firmware source.
        if a.scenario=='damaged':changes[0x5e00]=STUB[:-1]+b'\x90'
        if a.scenario=='prefix':changes.update({0x5dff:b'\x66',0x5e00:STUB})
        if a.scenario=='shadow':changes[0x5e00]=STUB
        wanted = bytearray(cold)
        for at, value in changes.items():wanted[at:at+len(value)] = value
        (a.out/'expected_RAM.gz').write_bytes(gzip.compress(wanted,mtime=0))
        r.update(expected=expected, expected_RAM_SHA256=H(wanted),
                 expected_backing_SHA256=H(bytes(8388608)),
                 expected_GP_origin='No GP:USER readonly frontier'if a.scenario=='readonly'else('Ordinary private-number INT,error0,no service'if denied else(f'UD at0000:{fault_ip:04X},no error slot;actual adapter IRET/CLI completed'if a.iopl==3 else f'{fault_cs:04X}:{fault_ip:04X} '+{'disk':'PUSHF','memory':'PUSHF','video':'IRET','keyboard':'CLI'}[a.service]+',error0;private service already completed')),
                 input_SHA256=H(sector+DATA+bytes(737280-1024)))
        save(); assert time.monotonic()-START < 90
        file_fail=None
        if source_failed:file_fail=dict(name='CASE.BIN',operation='read',call=2,error=5 if a.scenario=='read-error'else None,partial=77 if a.scenario=='read-error'else 511)
        r['declared_source_failure']=file_fail;save()
        g = run(a.exe.read_bytes(), sector+DATA+bytes(737280-1024),
                initial_RAM=cold, host_clock=lambda:0, seconds=15, native_guard=32000000,file_fail=file_fail,
                **(dict(host_video_rom=bytes(adapter),host_video_entry=(0xc000,16))if adapter_case else{}))
        r['actual'] = {k:v for k,v in g.items() if k not in
                       ('effective_RAM','scratch','screen','foreign_file','extra_files')}
        for label in ('effective_RAM','scratch','screen'):
            if g[label] is not None:(a.out/(label+'.gz')).write_bytes(gzip.compress(g[label],mtime=0))
        save()
        assert g['state'] == expected, (g['state'],expected)
        assert g['effective_RAM'] == wanted, 'Full literal effective RAM'
        assert g['scratch'] == bytes(8388608), 'No eviction with63frames; full literal backing'
        assert g['screen'] == cold[0xb8000:0xbc000]
        assert g['GP_delivery']['count'] == (0 if a.scenario=='readonly'or source_failed else 1)
        if a.scenario!='readonly'and not source_failed:assert g['GP_delivery']['primary_vector']==(6 if a.iopl==3 else 13) and g['GP_delivery']['primary_error']==0
        # MZ maps non-HALT product stops toSTATUS/exit2;STOP3 is retained
        # separately with its actual native error,not used as a DOS exit.
        assert g['native_completed'] and g['exit_code'] == (2 if source_failed or a.scenario=='readonly'else 0) and g['stop'] == (3 if source_failed else(2 if a.scenario=='readonly'else 1))
        assert g['native_error']==(5 if a.scenario=='read-error'else(0xff02 if a.scenario=='read-short'else 0))
        assert next(x['calls']for x in g['native_file_calls']
                    if x['name']=='CASE.BIN'and x['operation']=='read') == (2 if not denied and a.scenario!='readonly'and a.service=='disk'else 1)
        assert not g['handles'] and not g['allocations'] and not g['scratch_exists']
        assert g['INT24_restored'] and g['INT09_restored'] and g['outer_DTA_restored']
        r['complete'] = True
        print(f'PASS public monitor/IRETD {a.service}/IOPL{a.iopl}/{a.scenario},literal CPU/fullRAM/backing/source-I/O/cleanup')
    except BaseException as e:
        r['error'] = repr(e); raise
    finally:
        r.update(seconds=time.monotonic()-START,
                 source_bookends=all(H(Path(q).read_bytes())==h for q,h in pins.items()))
        save()


if __name__ == '__main__':
    main()
