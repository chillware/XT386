"""Cold literal original-8250 registers and board IRQ gating,not a mouse pass.

IBM XT Technical Reference,revised Apr1983,printed1-217/218/222/226..239:
DLAB aliases,read-only IIR,permanent-zero reserved bits,modem loopback,
source-specific interrupt acknowledgement and OUT2 board gate. No16550 FIFO
or scratch register. RBR/THR/divisors have a selected cold value0;the manual
excludes them from master reset,so reset must not be claimed to zero them.
These static controls neither admit timed transfers nor CPU IRQ4 delivery.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,shutil,struct,subprocess
from pathlib import Path
from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from build_v2 import layout
from v2_code_map import code_symbols

H=lambda b:hashlib.sha256(b).hexdigest()
REGS=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,
      0x99887c00,0x12345678,0x44332211,0x88772000]


def timed_cases():
    # Selected virtual frame timing,not an electrical UART phase witness.
    # 1200baud/8N1:ceil(96*20*1193182/230400)=9944 PIT CLK/frame.
    setup=[('w',0x3fb,0x83),('w',0x3f8,96),('w',0x3f9,0),
           ('w',0x3fb,3),('w',0x3fc,0x1b),('w',0x3f9,5),('w',0x3f8,0x41)]
    yield 'timed-loop-byte','UART',setup+[
        ('r',0x3fd,0x20),('r',0x3fd,0x20),('r',0x3fd,0x61),
        ('r',0x3f8,0x41),('r',0x3fd,0x60)],16,(0,0,9943,9944,9944,9944)
    yield 'timed-queued-overrun','UART',setup+[
        ('w',0x3f8,0x42),('r',0x3fd,0),('r',0x3fd,0x21),
        ('r',0x3fd,0x63),('r',0x3f8,0x42),('r',0x3fd,0x60)],16,(0,0,0,9944,19888,19888,19888)
    for name,tail,lcr in (
        ('live-format',[('w',0x3fb,2)],3),
        ('live-divisor',[('w',0x3fb,0x83),('w',0x3f8,1)],0x83),
        ('live-loop-route',[('w',0x3fc,0x0b)],3)):
        yield 'timed-frontier-'+name,'UART',setup+tail,0,(0,),dict(LSR=0x20,THR=0x41,LCR=lcr,MCR=0x1b,divisor=96,TX_active=1,TX_left=9944)
    for name,ops,lcr,divisor in (
        ('zero-divisor',setup[:1]+[('w',0x3f8,0)]+setup[2:],3,0),
        ('break-waveform',setup[:3]+[('w',0x3fb,0x43)]+setup[4:],0x43,96)):
        yield 'timed-frontier-'+name,'UART',ops,0,(0,),dict(LSR=0x60,THR=0,LCR=lcr,MCR=0x1b,divisor=divisor,TX_active=0)
    yield 'mouse-power-ID-through-guest-ports','MOUSE',[
        ('w',0x3fb,0x82),('w',0x3f8,96),('w',0x3f9,0),('w',0x3fb,2),
        ('w',0x3f9,5),('w',0x3fc,0x0b),('r',0x3fd,0x60),('r',0x3fd,0x61),
        ('r',0x3f8,0x4d),('r',0x3fa,1)],16,(0,0,0,0,0,0,8948,8949,8949,8949)
    yield 'wide-late-frontier-retains-first-byte','UART',[
        ('w',0x3f9,2),('ww',0x3fc,0x0108)],16,(0,),dict(
            MCR=8,LSR=0x60,IER=2,IIR=2,THRE_pending=1,IRQ_high=1,TX_active=0)


def cases():
    # Each read specifies its independent literal answer. A write never
    # obtains an expected value from the implementation or another emulator.
    reset=[('r',0x3f9,0),('r',0x3fa,1),('r',0x3fb,0),('r',0x3fc,0),
           ('r',0x3fd,0x60),('r',0x3fe,0),('r',0x3ff,0xff),('r',0x2f8,0xff)]
    yield 'reset-registers','UART',reset,0
    yield 'wide-DLAB-ordered-aliases','UART',[
        ('w',0x3fb,0x80),('ww',0x3f8,0x1234),('rw',0x3f8,0x1234),
        ('w',0x3fb,3),('rw',0x3f8,0),('ww',0x3fa,0x8300),('rw',0x3fa,0x8301)],0
    yield 'dword-ordered-aliases','UART',[
        ('w',0x3fb,0x80),('wd',0x3f8,0x83001234),('rd',0x3f8,0x83011234),
        ('w',0x3fb,3),('w',0x3fc,31),('rd',0x3fc,0xfffb601f),('rd',0x3fc,0xfff0601f)],0
    yield 'absent-explicit','NONE',[(op,port,0xff)for op,port,v in reset],0
    yield 'absent-default',None,[(op,port,0xff)for op,port,v in reset],0
    yield 'DLAB-aliases','UART',[
        ('w',0x3fb,0x80),('w',0x3f8,0x34),('w',0x3f9,0x12),
        ('r',0x3f8,0x34),('r',0x3f9,0x12),('w',0x3fb,3),('r',0x3f9,0),
        ('w',0x3f9,5),('r',0x3f9,5),('w',0x3fb,0x83),
        ('r',0x3f8,0x34),('r',0x3f9,0x12),('w',0x3fb,3),('r',0x3f9,5)],0
    yield 'IER-mask-THRE-ack','UART',[
        ('w',0x3f9,0xff),('r',0x3f9,15),('r',0x3fa,2),
        ('r',0x3fa,1),('r',0x3fd,0x60),('r',0x3fa,1)],0
    yield 'LCR-all-bits','UART',[('w',0x3fb,0xff),('r',0x3fb,0xff),
        ('w',0x3fb,0),('r',0x3fb,0)],0
    yield 'MCR-mask-loop-deltas','UART',[
        ('w',0x3fc,0xff),('r',0x3fc,31),('r',0x3fe,0xfb),('r',0x3fe,0xf0),
        ('w',0x3fc,16),('r',0x3fe,15),('r',0x3fe,0)],0
    yield 'IIR-read-only-not-FIFO','UART',[
        ('w',0x3fa,0xff),('r',0x3fa,1),('w',0x3f9,2),('w',0x3fa,0),
        ('r',0x3fa,2),('r',0x3fa,1)],0
    yield 'no-SCR-no-COM2','UART',[
        ('w',0x3ff,0x55),('r',0x3ff,0xff),('w',0x3ff,0xaa),('r',0x3ff,0xff),
        ('w',0x2ff,0x55),('r',0x2ff,0xff)],0
    yield 'OUT2-gates-THRE','UART',[
        ('w',0x3f9,2),('r',0x20,0),('w',0x3fc,8),('r',0x20,16),
        ('r',0x3fa,2),('r',0x3fa,1),('r',0x20,16),
        ('w',0x3fc,0),('r',0x20,16)],16
    yield 'modem-ack-not-PIC-ack','UART',[
        ('w',0x3f9,8),('w',0x3fc,31),('r',0x3fa,0),('r',0x20,16),
        ('r',0x3fe,0xfb),('r',0x3fa,1),('r',0x20,16),
        ('w',0x3fc,16),('r',0x3fe,15),('r',0x3fe,0),('r',0x20,16)],16


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only',nargs='+');p.add_argument('--timed',action='store_true',help='Require checked PIT-driven loopback/THR/TSR/overrun behavior');a=p.parse_args();due=START+120
    assert not a.out.exists()and shutil.disk_usage(a.out.parent).free>20*1024**3+16*1024**2
    a.out.mkdir();exe=a.exe.read_bytes();rom=a.rom.read_bytes();rows=[]
    files=[a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_core.py']
    pins={str(f.resolve()):H(f.read_bytes())for f in files}
    selected=list(timed_cases()if a.timed else cases())
    if a.only:
        selected=[q for q in selected if q[0]in a.only]
        assert len(selected)==len(a.only),'Unknown or duplicate requested case'
    result=dict(complete=False,EXE_SHA256=H(exe),cases=rows,source_pins=pins,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    try:
        for name,binding,ops,pending,*timing in selected:
            assert time.monotonic()<due
            regs=REGS.copy();body=[];witness=[]
            for op,port,value in ops:
                body.append(f'mov dx,{port}');regs[2]=(regs[2]&0xffff0000)|port
                width=4 if op in ('wd','rd')else 2 if op in ('ww','rw')else 1
                acc={1:'al',2:'ax',4:'eax'}[width]
                if op in ('w','ww','wd'):body.extend((f'mov {acc},{value}',f'out dx,{acc}'))
                else:
                    body.extend((f'in {acc},dx',{1:'stosb',2:'stosw',4:'stosd'}[width]))
                    witness.extend(value.to_bytes(width,'little'))
                regs[0]=(regs[0]&~((1<<(8*width))-1))|value
            regs[7]+=len(witness)
            setup=['cli','push word 8d7h','popf']+[f'mov {n},{v}'for n,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),REGS)]
            text='bits 16\norg 7c00h\n'+'\n'.join(setup+body+['hlt','end:','db "UARTLIT1"','dw end','times 510-($-$$) db 0','dw 0aa55h'])+'\n'
            src=a.out/(name+'.asm');dst=a.out/(name+'.sector');src.write_text(text)
            subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
            sector=dst.read_bytes();end=struct.unpack_from('<H',sector,sector.index(b'UARTLIT1')+8)[0]
            cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold)
            ram[0x7bfe:0x7c00]=bytes.fromhex('d708');ram[0x2000:0x2000+len(witness)]=bytes(witness)
            if binding in ('UART','MOUSE'):
                struct.pack_into('<H',ram,0x400,0x3f8)
                equipment=struct.unpack_from('<H',ram,0x410)[0]
                struct.pack_into('<H',ram,0x410,(equipment&~0xe00)|0x200)
            cfg=b'RAM_MB=8\r\n'+(f'COM1={binding}\r\n'.encode()if binding else b'')
            frontier=len(timing)>1
            if frontier:assert sector[end-0x7c00-2:end-0x7c00]in(b'\xee\xf4',b'\xef\xf4')
            want=literal(regs,flags=0x8d7,ip=end-2 if frontier else end,retired=12+3*len(ops)-(2 if frontier else 0))
            replies=[];source_calls=[0]
            native=layout(exe[32:]);pt=struct.unpack_from('<21H',exe,exe.index(b'V2PT0001')+8)
            valid=0x10100+native['data_file_offset']+pt[15]
            mapping=code_symbols(a.exe.with_name('native.map').read_text(),native)
            sites={mapping[n]['PC']for n in ('v2_uart_in','v2_uart_out')}
            phase=[0];transactions=[1]
            def observe(machine,pc,size,mapping):
                if timing and pc in sites and machine.mem_read(valid,1)[0]:
                    k=transactions[0];transactions[0]+=1
                    phase[0]=timing[0][min(k,len(timing[0])-1)]
            def clock(machine,mapping):
                if not machine.mem_read(valid,1)[0]:return 0
                source_calls[0]+=1
                value=phase[0]
                replies.append(value);return value
            g=run(exe,sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,
                  **(dict(host_pit_clock=clock,observer=observe)if timing else{}),
                  extra_files={'XT386.CFG':cfg},seconds=max(.1,min(10,due-time.monotonic())),native_guard=8000000)
            row=dict(name=name,PASS=False,expected=want,expected_RAM_SHA256=H(ram),expected_PIC_IRR=pending,
                     image_SHA256=H(sector+bytes(737280-512)),config_SHA256=H(cfg),clock_replies=replies,
                     actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file','extra_files')})
            rows.append(row);save()
            try:
                assert g['state']==want,(name,g['state'],want)
                assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
                assert g['pending']==g['ISR']==g['shadow']==0
                assert g['PIC8259']['extra_IRR']==pending
                assert g['native_completed']and g['stop']==(2 if frontier else 1)and g['exit_code']==(2 if frontier else 0)
                if frontier:assert all(g['UART8250'][k]==v for k,v in timing[1].items()),(name,g['UART8250'],timing[1])
                assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
                assert g['extra_files']=={'XT386.CFG':cfg}
            except BaseException:
                for k in('effective_RAM','scratch','screen'):
                    if g.get(k)is not None:(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
                raise
            row['PASS']=True;save();print('PASS cold original8250 CPU/RAM/board',name,flush=True)
        result['complete']=True
    except BaseException as e:result['error']=repr(e);raise
    finally:
        result.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()));save()


if __name__=='__main__':main()
