"""Native pending-mouse literals,not host mouse or Windows success evidence.

Current policy keeps ordered button edges and saturates motion-only tails.
The two historical profile switches retain their original comparisons.
No queue operation acknowledges an unrelated IRQ.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re,struct
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--legacy-queue',action='store_true')
    p.add_argument('--preserve-button-edges', action='store_true')
    p.add_argument('--single-pending', action='store_true')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    if sum((a.legacy_queue, a.preserve_button_edges, a.single_pending)) > 1:
        p.error('Choose at most one historical or focused profile')
    blob=a.exe.read_bytes();m=layout(blob[32:]);text=a.map.read_text();code=code_symbols(text,m)
    sy={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    pressure = 'v2_mouse_merges' if 'v2_mouse_merges' in sy else 'v2_mouse_overflow'
    rows=[];r=dict(complete=False,cases=rows,scope=__doc__,EXE_SHA256=hashlib.sha256(blob).hexdigest(),bound_seconds=30)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    try:
        assert 'v2_mouse_enqueue'in code,'Mouse event queue not implemented'
        base=0x10100;data=base+m['data_file_offset'];sp=m['stack_top']-2
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
        def put(n,v,w=1):u.mem_write(data+sy[n],int(v&((1<<(8*w))-1)).to_bytes(w,'little'))
        def get(n,w=1):return int.from_bytes(u.mem_read(data+sy[n],w),'little')
        for reg,v in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,0x900),(UC_X86_REG_SP,sp),(UC_X86_REG_BP,0xa55a)):
            u.reg_write(reg,v)
        for n,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)):put(n,v)
        def call(n,x=0,y=0,buttons=0):
            assert time.monotonic()-START<30
            site=code[n];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph'])
            u.reg_write(UC_X86_REG_AX,x&65535);u.reg_write(UC_X86_REG_DX,y&65535);u.reg_write(UC_X86_REG_BX,buttons)
            u.reg_write(UC_X86_REG_EFLAGS,0xad7);done=[]
            before=bytes(u.mem_read(data+m['arch'],142));guest=bytes(u.mem_read(0,65536))
            def stop(machine,pc,size,unused):
                assert m['stack_bottom']<=machine.reg_read(UC_X86_REG_SP)<=sp
                if machine.reg_read(UC_X86_REG_SP)==sp and machine.mem_read(pc,1)[0]==0xc3:done.append(pc);machine.emu_stop()
            h=u.hook_add(UC_HOOK_CODE,stop,begin=base,end=data-1)
            try:u.emu_start(base+site['PC'],data,count=2000,timeout=1000000)
            finally:u.hook_del(h)
            assert len(done)==1 and bytes(u.mem_read(data+m['arch'],142))==before and bytes(u.mem_read(0,65536))==guest
            assert all(get(k)==v for k,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)))
            assert u.reg_read(UC_X86_REG_BP)==0xa55a and u.reg_read(UC_X86_REG_DS)==data>>4 and u.reg_read(UC_X86_REG_SS)==data>>4 and u.reg_read(UC_X86_REG_SP)==sp
            assert (u.reg_read(UC_X86_REG_EFLAGS)&~1)==0xad6
            if n!='v2_mouse_dequeue':assert u.reg_read(UC_X86_REG_EFLAGS)==0xad7
            return bool(u.reg_read(UC_X86_REG_EFLAGS)&1)
        if a.preserve_button_edges:
            for name, events, expected_edges in (
                    ('click-during-motion', [(4, 1, 0), (1, 2, 1), (-2, 1, 0)], [1, 0]),
                    ('double-click-before-drain', [(0, 0, 1), (0, 0, 0), (0, 0, 1), (0, 0, 0)], [1, 0, 1, 0])):
                put('v2_mouse_host_buttons', 0)
                call('v2_mouse_queue_reset')
                for x, y, buttons in events:
                    call('v2_mouse_enqueue', x, y, buttons)
                motion = [0, 0]
                edges = []
                prior_buttons = 0
                for _ in range(32):
                    if call('v2_mouse_dequeue'):
                        break
                    motion[0] += struct.unpack('<h', get('v2_mouse_dx', 2).to_bytes(2, 'little'))[0]
                    motion[1] += struct.unpack('<h', get('v2_mouse_dy', 2).to_bytes(2, 'little'))[0]
                    buttons = get('v2_mouse_buttons')
                    if buttons != prior_buttons:
                        edges.append(buttons)
                        prior_buttons = buttons
                else:
                    raise AssertionError('The finite mouse input did not drain')
                row = dict(name=name, PASS=False, edges=edges, motion=motion)
                rows.append(row)
                save()
                assert edges == expected_edges and motion == [sum(event[i] for event in events) for i in (0, 1)], row
                assert get(pressure) == 0
                row['PASS'] = True
            r['complete'] = True
            return

        fixtures=[('coalesce-preserve-edge',[(1,2,0),(3,4,0),(0,0,1),(2,1,1),(-1,-1,1),(0,0,0)],[(4,6,0),(0,0,1),(1,0,1),(0,0,0)]),
                  ('positive-overflow-splits',[(32767,0,0),(1,0,0)],[(32767,0,0),(1,0,0)]),
                  ('negative-overflow-splits',[(0,-32768,0),(0,-1,0)],[(0,-32768,0),(0,-1,0)]),
                  ('high-word-motion',[(256,0,0),(0,256,0)],[(256,256,0)]),
                  ('ignore-no-change',[(0,0,0)],[])]
        if not a.legacy_queue and not a.single_pending:
            fixtures[1:4] = [
                ('positive-clamp', [(32767,0,0),(1,0,0)], [(127,0,0)]),
                ('negative-clamp', [(0,-32768,0),(0,-1,0)], [(0,-128,0)]),
                ('high-word-motion-clamped', [(256,0,0),(0,256,0)], [(127,127,0)]),
            ]
        if a.single_pending:
            fixtures=[('latest-buttons-saturated-motion',[(1,2,0),(3,4,0),(0,0,1),(2,1,1),(-1,-1,1),(0,0,0)],[(5,6,0)]),
                      ('positive-clamp',[(32767,0,0),(1,0,0)],[(127,0,0)]),
                      ('negative-clamp',[(0,-32768,0),(0,-1,0)],[(0,-128,0)]),
                      ('high-word-motion-clamped',[(256,0,0),(0,256,0)],[(127,127,0)]),
                      ('ignore-no-change',[(0,0,0)],[])]
        for name,events,want in fixtures:
            put('v2_mouse_host_buttons',0);call('v2_mouse_queue_reset')
            for x,y,b in events:call('v2_mouse_enqueue',x,y,b)
            actual=[]
            for _ in range(32):
                if call('v2_mouse_dequeue'):break
                actual.append((struct.unpack('<h',get('v2_mouse_dx',2).to_bytes(2,'little'))[0],struct.unpack('<h',get('v2_mouse_dy',2).to_bytes(2,'little'))[0],get('v2_mouse_buttons')))
            assert actual==want and get(pressure)==0,(name,actual,want)
            rows.append(dict(name=name,PASS=True,records=actual));save()
        put('v2_mouse_host_buttons',0);call('v2_mouse_queue_reset')
        if a.single_pending:
            for i in range(1000):call('v2_mouse_enqueue',1,-1,i&3)
            assert get(pressure)==0 and get('v2_mouse_head')==0 and get('v2_mouse_tail')==1
            assert not call('v2_mouse_dequeue')
            assert get('v2_mouse_dx',2)==127 and get('v2_mouse_dy',2)==0xff80 and get('v2_mouse_buttons')==3
            assert call('v2_mouse_dequeue')
            rows.append(dict(name='thousand-events-one-packet-latest-buttons',PASS=True));save()
            call('v2_mouse_queue_reset')
            assert get('v2_mouse_host_buttons')==3 and get('v2_mouse_head')==get('v2_mouse_tail')==get(pressure)==0
            rows.append(dict(name='reset-retains-host-buttons-and-IRQ',PASS=True));r['complete']=True
            print('PASS',len(rows),'single pending mouse packet/reset/state literals',flush=True)
            return
        if not a.legacy_queue:
            for _ in range(1000):
                call('v2_mouse_enqueue', 1, -1, 0)
            assert not call('v2_mouse_dequeue')
            assert (get('v2_mouse_dx', 2), get('v2_mouse_dy', 2), get('v2_mouse_buttons')) == (127, 0xff80, 0)
            assert call('v2_mouse_dequeue') and get(pressure) == 0
            rows.append(dict(name='thousand-motion-updates-one-saturated-packet', PASS=True))
            call('v2_mouse_queue_reset')
        for i in range(31):call('v2_mouse_enqueue',0,0,(i+1)&1)
        if pressure == 'v2_mouse_merges':
            put(pressure, 0xffff, 4)
            call('v2_mouse_enqueue', 1, 2, 0)
            assert get(pressure, 4) == 0x10000 and get('v2_mouse_tail') == 31
            assert get('v2_work_pending') == 1 and get('v2_direct_safe_end', 2) == 0
            for i in range(31):
                assert not call('v2_mouse_dequeue')
                actual = get('v2_mouse_dx', 2), get('v2_mouse_dy', 2), get('v2_mouse_buttons')
                assert actual == ((0, 0, (i+1)&1) if i < 30 else (1, 2, 0))
            assert call('v2_mouse_dequeue')
            # Wrap both indices and exercise a full queue with a nonzero head.
            for i in range(31):
                call('v2_mouse_enqueue', 0, 0, (i+1)&1)
            call('v2_mouse_enqueue', -1, 0, 3)
            assert get(pressure, 4) == 0x10001 and get('v2_mouse_tail') == 30
            call('v2_mouse_queue_reset')
            assert get('v2_mouse_host_buttons') == 3 and get('v2_mouse_head') == get('v2_mouse_tail') == 0
            rows.append(dict(name='full-merges-newest-wrap-count-reset', PASS=True))
            r['complete'] = True
            print('PASS', len(rows), 'ordered queue, saturation, wrap and reset')
            return
        before=bytes(u.mem_read(data+sy['v2_mouse_queue'],256));tail=get('v2_mouse_tail')
        call('v2_mouse_enqueue',1,2,0)
        assert get(pressure)==1 and get('v2_mouse_head')==0 and get('v2_mouse_tail')==tail and bytes(u.mem_read(data+sy['v2_mouse_queue'],256))==before
        assert get('v2_work_pending')==1 and get('v2_direct_safe_end',2)==0
        rows.append(dict(name='full-retains-all-records-sticky-overflow',PASS=True));save()
        call('v2_mouse_queue_reset');assert get('v2_mouse_host_buttons')==1 and get('v2_mouse_head')==get('v2_mouse_tail')==get(pressure)==0
        rows.append(dict(name='reset-retains-host-buttons-and-IRQ',PASS=True));r['complete']=True
        print('PASS',len(rows),'mouse queue edge/overflow/reset/state literals',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
