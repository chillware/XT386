"""Literal native clock-policy ABI controls,not cold guest/time evidence.

The fixture supplies completed retirement intervals and actual context latches.
It never injects a successful guest IRQ/IRET. Cold timer programs and original
Windows remain independent integration checks. No pending line may be cleared.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,re,struct
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INTR
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in('exe','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--long-run', action='store_true')
    p.add_argument('--baseline',action='store_true')
    p.add_argument('--credit-context',action='store_true')
    p.add_argument('--blocked-debt',action='store_true')
    p.add_argument('--remapped-credit', action='store_true')
    p.add_argument('--held-credit-lane', action='store_true', help='Check lane admission with matching timer CS and SS')
    a=p.parse_args();assert not a.out.exists()
    raw=a.exe.read_bytes();m=layout(raw[32:]);text=a.exe.with_name('native.map').read_text();symbols=code_symbols(text,m)
    names={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',text,re.M)}
    base=0x10100;data=base+m['data_file_offset'];rows=[]
    def fixture(mode):
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,raw[32:])
        u.mem_write(data+m['bss_start'],bytes(m['stack_top']-m['bss_start']))
        for r in(UC_X86_REG_DS,UC_X86_REG_SS):u.reg_write(r,data>>4)
        u.reg_write(UC_X86_REG_SP,m['stack_top']-32)
        def put(n,v,width=2,offset=0):u.mem_write(data+names[n]+offset,v.to_bytes(width,'little'))
        def get(n,width=2):return int.from_bytes(u.mem_read(data+names[n],width),'little')
        def call(n):
            assert time.monotonic()-START<120
            site=symbols[n];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph']);sp=u.reg_read(UC_X86_REG_SP);done=[]
            def stop(machine,at,size,unused):
                if machine.mem_read(at,1)==b'\xc3'and machine.reg_read(UC_X86_REG_SP)==sp:done.append(at);machine.emu_stop()
            h=u.hook_add(UC_HOOK_CODE,stop,begin=base,end=base+m['data_file_offset']-1)
            try:u.emu_start(base+site['PC'],base+m['data_file_offset'],count=50000)
            finally:u.hook_del(h)
            assert len(done)==1,(n,'native helper bound')
        call('v2_cold_link_init')
        call('v2_pic_reset')
        put('v2_cr0',0x10 if mode=='real'else 0x11,4)
        put('v2_eflags',0x23002 if mode=='V86'else 0x202,4)
        put('v2_cpl',3 if mode=='V86'else 0,1)
        put('v2_segments',0x1234,offset=2);put('v2_segments',0x2345,offset=4)
        put('v2_segment_bases',0x12340,4,4);put('v2_segment_bases',0x23450,4,8)
        put('v2_eip',0x5678,4);put('v2_regs',0x789a,4,16)
        put('v2_retired',0xfff0,4);put('v2_clock_countdown',256)
        if 'v2_clock_adapt_spacing'in names:put('v2_clock_adapt_spacing',4096)
        put('v2_clock_pending',1,1);put('v2_irq_inservice',1,1);put('v2_interrupt_shadow',1,1)
        return u,put,get,call
    if a.long_run:
        for enabled in (1, 0):
            u,put,get,call=fixture('real')
            put('v2_readout_enabled',enabled,1)
            call('v2_heartbeat_reset')
            for count in (0xffff0000, 0, 0x10000):
                put('v2_retired', count, 4)
                call('v2_heartbeat_update')
            if enabled:
                text = bytes(u.mem_read(0xb8000, 160))[::2]
                assert b'R=000100010000 IPS=' in text, text
            assert get('v2_retired_upper') == 1
            call('v2_heartbeat_restore')
            call('v2_heartbeat_reset')
            assert get('v2_retired_upper') == 0
            rows.append(dict(readout=enabled, wrap=True, PASS=True))
    for mode in('real','V86','PM'):
        for elapsed in(17,204,205,806,3000,4000,65535,65536):
            u,put,get,call=fixture(mode)
            before=bytes(u.mem_read(data+m['arch'],142))
            call('v2_clock_origin');call('v2_clock_irq_committed')
            assert get('v2_clock_pace')==4096
            # Earlier cold accounting is explicit;only the last <=255
            # retirements remain unpublished to this clock-account call.
            remainder=elapsed%256;prior=elapsed-remainder
            put('v2_retired',0xfff0+elapsed,4);put('v2_clock_accounted',(0xfff0+prior)&65535)
            put('v2_clock_pace',max(0,4096-prior));put('v2_clock_countdown',256)
            expected_arch=bytearray(before);struct.pack_into('<I',expected_arch,136,0xfff0+elapsed)
            call('v2_clock_completed')
            spacing=4096 if a.baseline else max(4096,min(65535,20*elapsed))
            want=max(0,spacing-elapsed)
            assert get('v2_clock_pace')==want,(mode,elapsed,get('v2_clock_pace'),want)
            assert bytes(u.mem_read(data+m['arch'],142))==expected_arch
            assert get('v2_clock_pending',1)==get('v2_irq_inservice',1)==get('v2_interrupt_shadow',1)==1
            assert get('v2_clock_due',4)==0
            if not a.baseline:
                assert get('v2_clock_adapt_spacing')==spacing and get('v2_clock_adapt_samples',4)==1
                assert get('v2_clock_adapt_saturated',4)==int(elapsed>3276)
            rows.append(dict(mode=mode,handler_retirements=elapsed,remaining=want,PASS=True))
    if not a.baseline:
        for name,width,offset in(('v2_segments',2,2),('v2_segments',2,4),('v2_eip',4,0),('v2_regs',4,16),
                                  ('v2_segment_bases',4,4),('v2_segment_bases',4,8),('v2_cr0',2,0),
                                  ('v2_eflags',2,2),('v2_cpl',1,0),('v2_code32',1,0)):
            u,put,get,call=fixture('V86');call('v2_clock_origin');call('v2_clock_irq_committed')
            address=data+names[name]+offset;original=bytes(u.mem_read(address,width))
            put(name,int.from_bytes(original,'little')^(2 if name=='v2_eflags'else 1),width,offset)
            put('v2_retired',0xfff0+806,4);put('v2_clock_accounted',(0xfff0+768)&65535)
            put('v2_clock_pace',4096-768)
            before=bytes(u.mem_read(data+m['arch'],142));call('v2_clock_completed')
            assert bytes(u.mem_read(data+m['arch'],142))==before
            assert get('v2_clock_adapt_active',1)==1 and get('v2_clock_adapt_samples',4)==0
            assert get('v2_clock_adapt_spacing')==4096 and get('v2_clock_pace')==4096-806
            u.mem_write(address,original);put('v2_retired',0xfff0+807,4)
            call('v2_clock_completed')
            assert get('v2_clock_adapt_active',1)==0 and get('v2_clock_adapt_samples',4)==1
            assert get('v2_clock_adapt_spacing')==16140 and get('v2_clock_pace')==15333
            assert get('v2_clock_pending',1)==get('v2_irq_inservice',1)==get('v2_interrupt_shadow',1)==1
            rows.append(dict(context_field=name,offset=offset,false_return_rejected=True,PASS=True))
        u,put,get,call=fixture('V86');call('v2_clock_origin');call('v2_clock_irq_committed')
        put('v2_eip',0x1111,4);put('v2_retired',0xfff0+100,4)
        call('v2_clock_origin');call('v2_clock_irq_committed')
        put('v2_eip',0x5678,4);put('v2_retired',0xfff0+900,4)
        put('v2_clock_accounted',(0xfff0+768)&65535);call('v2_clock_completed')
        assert get('v2_clock_adapt_active',1)==0 and get('v2_clock_adapt_samples',4)==0
        assert get('v2_clock_adapt_spacing')==4096 and get('v2_clock_pending',1)==1
        rows.append(dict(nested_interval_not_learned=True,PASS=True))
        u,put,get,call=fixture('V86');call('v2_clock_irq_committed')
        assert get('v2_clock_adapt_active',1)==get('v2_clock_adapt_valid',1)==0
        rows.append(dict(PIC_poll_without_CPU_entry_not_measured=True,PASS=True))
        u,put,get,call=fixture('V86');put('v2_retired',0xfffffff0,4)
        call('v2_clock_origin');call('v2_clock_irq_committed')
        put('v2_retired',790,4);put('v2_clock_accounted',752);put('v2_clock_pace',3328)
        call('v2_clock_completed')
        assert get('v2_clock_adapt_last',4)==806 and get('v2_clock_pace')==15314
        rows.append(dict(full32_retirement_wrap=True,PASS=True))
        u,put,get,call=fixture('V86');call('v2_clock_origin');call('v2_clock_irq_committed')
        put('v2_clock_adapt_last',123,4);put('v2_clock_adapt_samples',7,4);put('v2_clock_adapt_saturated',2,4)
        before=bytes(u.mem_read(data+m['arch'],142))
        def native_time(machine,number,unused):
            assert number==0x1a;machine.reg_write(UC_X86_REG_CX,0);machine.reg_write(UC_X86_REG_DX,0)
        u.hook_add(UC_HOOK_INTR,native_time);call('v2_clock_reset')
        assert bytes(u.mem_read(data+m['arch'],142))==before
        assert get('v2_clock_adapt_spacing')==4096
        for field,width in(('active',1),('prepared',1),('valid',1),('last',4),('samples',4),('saturated',4)):
            assert get('v2_clock_adapt_'+field,width)==0,field
        assert get('v2_clock_pending',1)==get('v2_irq_inservice',1)==get('v2_interrupt_shadow',1)==1
        rows.append(dict(reset_private_state_without_guest_or_IRR_mutation=True,PASS=True))
    if a.credit_context:
        for mode in ('real','V86'):
            u,put,get,call=fixture(mode)
            put('v2_eflags',0x20002 if mode=='V86' else 2,4)
            put('v2_interrupt_shadow',0,1)
            call('v2_clock_origin')
            put('v2_clock_covered',1,1)
            call('v2_clock_irq_committed')
            assert get('v2_clock_credit',1)==1
            put('v2_segments',0x3456,offset=2);put('v2_eip',0x1234,4)
            before=bytes(u.mem_read(data+m['arch'],142))
            call('v2_recheck_work')
            assert get('v2_work_pending',1)==0 and get('v2_clock_credit',1)==1
            assert bytes(u.mem_read(data+m['arch'],142))==before
            put('v2_segments',0xf000,offset=2)
            call('v2_recheck_work')
            assert get('v2_work_pending',1)==1 and get('v2_clock_credit',1)==1
            put('v2_segments',0x3456,offset=2)
            call('v2_recheck_work')
            u.reg_write(UC_X86_REG_AX,0x1234);u.reg_write(UC_X86_REG_BX,2)
            call('v2_publish_real_segment')
            assert get('v2_work_pending',1)==1 and get('v2_clock_credit',1)==1
            call('v2_clock_completed')
            assert get('v2_clock_credit',1)==1
            put('v2_eip',0x5678,4);put('v2_retired',0xfff1,4)
            call('v2_clock_completed')
            assert get('v2_clock_credit',1)==0
            assert get('v2_clock_pending',1)==get('v2_irq_inservice',1)==1
            rows.append(dict(credit_context=mode,outside_kept=True,owned_BIOS_checked=True,
                             far_publish_checks_return=True,credit_consumed_at=0xfff1,PASS=True))
    if a.held_credit_lane:
        for helper in ('v2_recheck_work', 'v2_checked_recheck_work'):
            for name, override in (('BIOS', None), ('remapped', (0, 0x50)), ('special mask', (6, 1))):
                u, put, get, call = fixture('PM')
                put('v2_eflags', 2, 4)
                put('v2_interrupt_shadow', 0, 1)
                if override:
                    offset, value = override
                    put('v2_pic_state', value, 1, offset)
                call('v2_clock_origin')
                put('v2_clock_covered', 1, 1)
                call('v2_clock_irq_committed')
                put('v2_eip', 0x5680, 4)  # Same CS/SS inside the handler, before the saved return IP.
                assert get('v2_clock_credit', 1) == get('v2_clock_adapt_active', 1) == 1
                first = names['v2_clock_credit']
                size = names['v2_clock_adapt_saturated'] + 4 - first
                tracker = bytes(u.mem_read(data + first, size))
                arch = bytes(u.mem_read(data + m['arch'], 142))
                call(helper)
                assert get('v2_work_pending', 1) == int(override is None), (helper, name)
                assert bytes(u.mem_read(data + first, size)) == tracker
                assert bytes(u.mem_read(data + m['arch'], 142)) == arch
                rows.append(dict(helper=helper, held_credit_PIC=name, PASS=True))
    if a.remapped_credit:
        u,put,get,call=fixture('PM')
        put('v2_pic_state',0x50,1)
        put('v2_eflags',2,4)
        put('v2_interrupt_shadow',0,1)
        put('v2_clock_covered',1,1)
        call('v2_clock_origin')
        assert get('v2_clock_adapt_active',1)==get('v2_clock_credit',1)==0
        call('v2_clock_irq_committed')
        assert get('v2_clock_context_custom',1)==get('v2_clock_credit',1)==1
        call('v2_recheck_work')
        assert get('v2_work_pending',1)==0
        put('v2_retired',0xfff1,4)
        put('v2_clock_accounted',0xfff0)
        put('v2_opcode',0x90,1)
        call('v2_clock_completed')
        assert get('v2_clock_credit',1)==get('v2_clock_adapt_active',1)==1
        put('v2_eip',0x1111,4)
        put('v2_retired',0xfff0+32,4)
        call('v2_clock_origin')
        assert get('v2_clock_return_ip',4)==0x5678
        put('v2_clock_covered',1,1)
        call('v2_clock_irq_committed')
        assert get('v2_clock_return_ip',4)==0x1111
        put('v2_opcode',0xcf,1)
        put('v2_eip',0x5678,4)
        call('v2_clock_completed')
        assert get('v2_clock_credit',1)==get('v2_clock_adapt_active',1)==1
        put('v2_eip',0x1111,4)
        put('v2_retired',0xfff0+100,4)
        call('v2_clock_completed')
        assert get('v2_clock_credit',1)==get('v2_clock_adapt_active',1)==0
        assert get('v2_clock_adapt_last',4)==68
        rows.append(dict(remapped_iret_and_successful_replacement=True,PASS=True))

        u,put,get,call=fixture('PM')
        put('v2_pic_state',0x50,1)
        call('v2_clock_origin')
        call('v2_clock_irq_committed')
        put('v2_retired',0xfff0+65535,4)
        call('v2_clock_adapt_expire')
        assert get('v2_clock_adapt_active',1)==1
        put('v2_retired',0xfff0+65536,4)
        call('v2_clock_adapt_expire')
        assert get('v2_clock_adapt_active',1)==get('v2_clock_adapt_samples',4)==0
        assert get('v2_clock_pending',1)==get('v2_irq_inservice',1)==1
        rows.append(dict(remapped_sample_expired_without_IRQ_mutation=True,PASS=True))
    if a.blocked_debt:
        cases = (
            ('real', None, 0x202, 0x10000, 1),
            ('real', None, 2, 1, 1),
            ('real', None, 0x4202, 1, 1),
            ('real', None, 0x202, 0, 0),
            ('real', (0, 0x50), 0x202, 4, 0),
            ('real', (2, 3), 0x202, 4, 0),
            ('real', (4, 1), 0x202, 4, 0),
            ('real', (5, 6), 0x202, 4, 0),
            ('real', (6, 1), 0x202, 4, 0),
            ('PM', None, 0x202, 4, 0),
            ('PM', (0, 0x50), 2, 4, 0),
            ('V86', (0, 0x50), 0x23202, 4, 0),
        )
        for helper in ('v2_recheck_work', 'v2_checked_recheck_work'):
            for mode, pic_override, flags, debt, pending in cases:
                u, put, get, call = fixture(mode)
                call('v2_pic_reset')
                put('v2_eflags', flags, 4)
                put('v2_interrupt_shadow', 0, 1)
                put('v2_clock_blocked', 1, 1)
                put('v2_clock_due', debt, 4)
                put('v2_clock_pending', 1, 1)
                put('v2_irq_inservice', 1, 1)
                if pic_override is not None:
                    offset, value = pic_override
                    put('v2_pic_state', value, 1, offset)
                call(helper)
                assert get('v2_work_pending', 1) == pending, (helper, mode, pic_override, flags, debt)
                assert get('v2_clock_due', 4) == debt
                assert get('v2_clock_blocked', 1) == get('v2_clock_pending', 1) == get('v2_irq_inservice', 1) == 1
                if not pending:
                    put('v2_irq_inservice', 0, 1)
                    put('v2_clock_pace', 0)
                    put('v2_eflags', flags | 0x200, 4)
                    if pic_override is None or pic_override[0] in (0, 2):
                        call(helper)
                        assert get('v2_work_pending', 1) == get('v2_clock_pending', 1) == 1
                        assert get('v2_irq_inservice', 1) == 0
                rows.append(dict(helper=helper, blocked_debt=debt, mode=mode, pic_override=pic_override,
                                 flags=flags, work_pending=pending, PASS=True))
    a.out.write_text(json.dumps(dict(complete=True,baseline=a.baseline,EXE=hashlib.sha256(raw).hexdigest(),cases=rows,seconds=time.monotonic()-START,qualification=__doc__),indent=2)+'\n')
    print('PASS',len(rows),'native clock-policy literals;baseline',a.baseline)


if __name__=='__main__':main()
