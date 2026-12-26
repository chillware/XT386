"""The read-paced virtual mouse policy;not physical/Windows evidence.

Ordered button edges, bounded motion coalescing, and a full character time
after each read. The historical single-pending profile keeps its old expectations.
Guest architecture/RAM and already-pending interrupts are independent oracles.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,re,struct
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INTR,UC_HOOK_INSN
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--single-pending', action='store_true')
    p.add_argument('--report-rom', type=Path)
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    raw=a.exe.read_bytes();m=layout(raw[32:]);text=a.map.read_text();code=code_symbols(text,m)
    sy={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    pressure = 'v2_mouse_merges' if 'v2_mouse_merges' in sy else 'v2_mouse_overflow'
    rows=[];record=dict(complete=False,scope=__doc__,EXE_SHA256=hashlib.sha256(raw).hexdigest(),cases=rows)
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    base=0x10100;data=base+m['data_file_offset'];sp=m['stack_top']-2
    def fixture():
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,raw[32:])
        def put(n,v,w=1):u.mem_write(data+sy[n],(v&((1<<(8*w))-1)).to_bytes(w,'little'))
        def get(n,w=1):return int.from_bytes(u.mem_read(data+sy[n],w),'little')
        for reg,v in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,data>>4),(UC_X86_REG_SP,sp),(UC_X86_REG_BP,0xa55a)):u.reg_write(reg,v)
        def clock(machine,n,unused):
            assert n==0x1a;machine.reg_write(UC_X86_REG_CX,0);machine.reg_write(UC_X86_REG_DX,0)
        u.hook_add(UC_HOOK_INTR,clock)
        u.hook_add(UC_HOOK_INSN,lambda machine,port,width,unused:0 if (port,width)==(0x40,1)else (_ for _ in ()).throw(AssertionError((port,width))),None,1,0,UC_X86_INS_IN)
        def latch(machine,port,width,value,unused):assert(port,width,value)==(0x43,1,0)
        u.hook_add(UC_HOOK_INSN,latch,None,1,0,UC_X86_INS_OUT)
        def call(n,ax=0,dx=0,bx=0):
            assert time.monotonic()-START<60
            site=code[n];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph'])
            for reg,v in ((UC_X86_REG_AX,ax&65535),(UC_X86_REG_DX,dx&65535),(UC_X86_REG_BX,bx),(UC_X86_REG_EFLAGS,0xed7)):u.reg_write(reg,v)
            arch=bytes(u.mem_read(data+m['arch'],142));guest=bytes(u.mem_read(0,65536));done=[]
            def stop(machine,pc,size,unused):
                assert m['stack_bottom']<=machine.reg_read(UC_X86_REG_SP)<=sp
                if machine.reg_read(UC_X86_REG_SP)==sp and machine.mem_read(pc,1)[0]==0xc3:done.append(pc);machine.emu_stop()
            h=u.hook_add(UC_HOOK_CODE,stop)
            try:u.emu_start(base+site['PC'],data,count=40000,timeout=1000000)
            finally:u.hook_del(h)
            assert len(done)==1,(n,'return')
            assert bytes(u.mem_read(data+m['arch'],142))==arch and bytes(u.mem_read(0,65536))==guest,n
            for k,v in [('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)]:assert get(k)==v,(n,k,get(k))
            assert u.reg_read(UC_X86_REG_BP)==0xa55a and u.reg_read(UC_X86_REG_DS)==u.reg_read(UC_X86_REG_SS)==data>>4
            if n in ('v2_mouse_enqueue','v2_mouse_queue_reset'):assert u.reg_read(UC_X86_REG_EFLAGS)==0xed7,n
            return u.reg_read(UC_X86_REG_AX)&255,bool(u.reg_read(UC_X86_REG_EFLAGS)&1)
        for n,v,w in [('v2_uart_binding',2,1),('v2_uart_lcr',2,1),('v2_uart_divisor',96,2),('v2_uart_lsr',0x60,1),('v2_uart_ier',5,1),('v2_uart_mcr',0xb,1),('v2_clock_pending',1,1),('v2_irq_inservice',0x12,1),('v2_pic_extra_irr',0x90,1),('v2_interrupt_shadow',1,1)]:put(n,v,w)
        call('v2_cold_link_init');call('v2_pit_reset');return put,get,call
    try:
        for divisor, lcr in ((12, 3), (96, 3), (12, 2)):
            put, get, call = fixture()
            put('v2_uart_divisor', divisor, 2)
            put('v2_uart_lcr', lcr)
            call('v2_mouse_modem_changed')
            assert not call('v2_mouse_advance', 8949)[1]
            assert get('v2_stop', 2) == 0 and not get('v2_mouse_rx_active')
            assert call('v2_uart_in', 0x3fd) == (0x69, False)
            assert call('v2_uart_in', 0x3fd) == (0x61, False)
            assert call('v2_uart_in', 0x3f8) == (0x4d, False)
            assert get('v2_uart_lsr') == 0x60
            rows.append(dict(name=f'framing-{divisor}-{lcr}', PASS=True))
        event_cases = [
            ('saturate-by-button-state', [(50,-70,0), (100,-100,1), (-10,10,2)],
             [(117,-118,2)] if a.single_pending else [(50,-70,0), (100,-100,1), (-10,10,2)]),
            ('no-word-overflow', [(32767,-32768,1), (32767,-32768,3)],
             [(127,-128,3)] if a.single_pending else [(127,-128,1), (127,-128,3)]),
            ('reverse-saturation', [(32767,-32768,1), (-32768,32767,0)],
             [(-128,127,0)] if a.single_pending else [(127,-128,1), (-128,127,0)]),
        ]
        for name, events, want in event_cases:
            put,get,call=fixture()
            for x,y,b in events:call('v2_mouse_enqueue',x,y,b)
            actual = []
            while not call('v2_mouse_dequeue')[1]:
                motion = tuple(struct.unpack('<h',get(n,2).to_bytes(2,'little'))[0]
                               for n in ('v2_mouse_dx', 'v2_mouse_dy'))
                actual.append((*motion, get('v2_mouse_buttons')))
                assert len(actual) <= len(want), (name, actual)
            assert actual == want, (name, actual, want)
            assert not get(pressure);rows.append(dict(name=name,PASS=True));save()
        put,get,call=fixture()
        for i in range(1000):call('v2_mouse_enqueue',300 if i%2==0 else -300,-300 if i%2==0 else 300,i&3 if a.single_pending else 0)
        assert not get(pressure)and get('v2_mouse_head')==0 and get('v2_mouse_tail')==1
        assert not call('v2_mouse_dequeue')[1]
        assert get('v2_mouse_dx',2)==0xff80 and get('v2_mouse_dy',2)==127 and get('v2_mouse_buttons')==(3 if a.single_pending else 0)
        assert call('v2_mouse_dequeue')[1]
        rows.append(dict(name='thousand-host-updates-one-saturated-latest-packet',PASS=True));save()
        put,get,call=fixture();call('v2_mouse_modem_changed');call('v2_mouse_enqueue',1,-1,1)
        call('v2_mouse_advance',8948);assert not get('v2_uart_lsr')&1
        call('v2_mouse_advance',1);assert get('v2_uart_rbr')==0x4d and get('v2_uart_lsr')==0x61
        call('v2_mouse_advance',65535,5);assert get('v2_uart_rbr')==0x4d and get('v2_uart_lsr')==0x61 and not get('v2_mouse_rx_active')
        assert call('v2_uart_in',0x3f8)==(0x4d,False)
        for value in [0x6c,1,0x3f]:
            assert get('v2_mouse_rx_active')and get('v2_mouse_rx_left',4)==8949
            call('v2_mouse_advance',8948);assert not get('v2_uart_lsr')&1
            call('v2_mouse_advance',1);assert get('v2_uart_rbr')==value and get('v2_uart_lsr')==0x61
            call('v2_mouse_advance',65535,7);assert get('v2_uart_rbr')==value and get('v2_uart_lsr')==0x61 and not get('v2_mouse_rx_active')
            assert call('v2_uart_in',0x3f8)==(value,False)
        assert not get('v2_mouse_rx_active');rows.append(dict(name='read-plus-full-character-no-overrun-or-backdating',PASS=True));save()
        put,get,call=fixture();put('v2_mouse_powered',1);call('v2_mouse_enqueue',3,4,1);call('v2_mouse_pump');call('v2_mouse_advance',8949)
        call('v2_mouse_enqueue',200,-200,2);call('v2_mouse_enqueue',-5,5,0)
        for value in [0x60,3,4]:
            assert call('v2_uart_in',0x3f8)==(value,False)
            if value!=4:call('v2_mouse_advance',8949)
        for value in ([0x49,58,5] if a.single_pending else [0x59,63,0,0x43,59,5]):
            call('v2_mouse_advance',8949);assert call('v2_uart_in',0x3f8)==(value,False)
        assert not get('v2_mouse_rx_active')and not get(pressure);rows.append(dict(name='active-packet-immutable-with-waiting-edges',PASS=True));save()
        put,get,call=fixture();put('v2_mouse_powered',1)
        call('v2_mouse_enqueue',0,0,1);call('v2_mouse_pump')
        for index,value in enumerate((0x60,0,0)):
            call('v2_mouse_advance',8949)
            if index==1:
                call('v2_mouse_enqueue',0,0,0)     # release with unread motion byte
                call('v2_mouse_advance',89490)
                assert get('v2_mouse_tail') != get('v2_mouse_head') and get('v2_uart_rbr')==0
            assert call('v2_uart_in',0x3f8)==(value,False)
        for value in (0x40,0,0):
            call('v2_mouse_advance',8948)
            assert not get('v2_uart_lsr')&1        # cannot backdate the release
            call('v2_mouse_advance',1)
            assert call('v2_uart_in',0x3f8)==(value,False)
        assert get('v2_mouse_tail') == get('v2_mouse_head') and not get('v2_mouse_rx_active')
        assert not get('v2_mouse_last_buttons') and not get('v2_uart_lsr')&2
        rows.append(dict(name='button-only-release-drains-without-more-host-input',PASS=True));save()
        if not a.single_pending:
            put, get, call = fixture()
            put('v2_mouse_powered', 1)
            # Four distinct events per click. No guest service until all 40 finish.
            events = [(1, -1, 0), (0, 0, 1), (1, -1, 1), (0, 0, 0)] * 40
            for event in events:
                call('v2_mouse_enqueue', *event)
            _, failed = call('v2_mouse_pump')
            assert not failed and not get('v2_stop', 2), ('burst stopped', get('v2_stop', 2))
            expected = events[:30] + [(sum(e[0] for e in events[30:]),
                                       sum(e[1] for e in events[30:]), 0)]
            for x, y, buttons in expected:
                wire = [0x40 | (buttons << 5) | ((y >> 4) & 12) | ((x >> 6) & 3),
                        x & 63, y & 63]
                for value in wire:
                    assert not call('v2_mouse_advance', 8949)[1]
                    assert get('v2_uart_lsr') & 1
                    assert call('v2_uart_in', 0x3f8) == (value, False)
            assert get('v2_mouse_head') == get('v2_mouse_tail')
            assert not get('v2_mouse_rx_active') and not get('v2_stop', 2)
            assert get('v2_mouse_host_buttons') == get('v2_mouse_last_buttons') == 0
            assert get('v2_mouse_merges', 4) == len(events) - len(expected)
            call('v2_mouse_queue_reset')
            assert get('v2_mouse_merges', 4) == 129
            rows.append(dict(name='forty-moving-clicks', packets=31, merges=129, PASS=True))
            save()
        for loopback in (False,True):
            put,get,call=fixture();put('v2_uart_binding',2 if loopback else 1)
            if loopback:
                put('v2_uart_mcr',0x1b);call('v2_mouse_modem_changed')
                for value in (0x11,0x22):
                    put('v2_io_output_value',value) # retained UART OUT ABI
                    call('v2_uart_out',0x3f8);call('v2_uart_advance',8949)
            else:
                for value in (0x11,0x22):call('v2_uart_receive_complete',value)
            record['last_UART_control']=dict(loopback=loopback,RBR=get('v2_uart_rbr'),LSR=get('v2_uart_lsr'));save()
            assert get('v2_uart_rbr')==0x22 and get('v2_uart_lsr')==0x63
            assert call('v2_uart_in',0x3f8)==(0x22,False)and get('v2_uart_lsr')==0x62
            rows.append(dict(name='genuine-overrun-'+('loopback'if loopback else'nonmouse'),PASS=True));save()
        if a.report_rom:
            from test_bios_post import initial
            from test_v2_floppy_media import owned_removable_firmware
            from v2_harness import run
            rom = a.report_rom.read_bytes()
            sector = bytes.fromhex('fab9006090e2fdf4').ljust(510, b'\0') + b'\x55\xaa'
            cold = owned_removable_firmware(initial(sector, rom, 18))
            files = {'XT386.CFG': b'RAM_MB=8\r\nCOM1=MOUSE\r\nMOUSE_HOST=INT33\r\n'}
            if m.get('external_rom'):
                files[r'C:\TOOLS\GLABIOS.ROM'] = rom
            burst = [(1, 1, -1, 1), (1, 1, -1, 0)] * 20
            got = run(raw, sector.ljust(1474560, b'\0'), initial_RAM=cold,
                      host_pit_clock=lambda *_: 100 * 65536, host_mouse_events=burst,
                      extra_files=files, seconds=18, native_guard=80_000_000)
            assert got['native_completed'] and got['stop'] == 1 and got['exit_code'] == 0
            assert not got['outer_mouse']['remaining'], len(got['outer_mouse']['events'])
            assert 'MOUSE_MERGES=00000009\r\n' in got['report'], got['report']
            rows.append(dict(name='callback-burst-exit-report', merges=9, PASS=True))
        record['complete']=True;print('PASS',len(rows),'virtual mouse guest-time/pending/UART-separation questions')
    except BaseException as error:record['error']=repr(error);raise
    finally:record['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
