"""Independent literal8088 clock equations + real REP hook behavior on public bytes."""
import unittest
from common import ROOT
from cycles8088 import decode_cost, Cycle8088Profiler, calibrated_fetch_estimate
from dos_harness import HostInstructionHistogram
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_CX, UC_X86_REG_DI, UC_X86_REG_SI, UC_CPU_X86_486


class TimingTests(unittest.TestCase):
    def test_routine_self_literal_blocks_and_dynamic_shift(self):
        from cycles8088 import SelfBlockCycle8088Profiler
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,65536)
        u.mem_write(0x100,bytes.fromhex('b90300d3e04975fd90'))
        p=SelfBlockCycle8088Profiler(u,bytes(u.mem_read(0,0x109)),[(0x100,'init'),(0x105,'loop'),(0x108,'tail')],base=0)
        u.emu_start(0x100,0x109,count=100);r=p.finish()
        self.assertEqual((r['clocks_min'],r['clocks_max']),(129,161))
        rows={v['routine']:v for v in r['routine_self']}
        self.assertEqual([(rows[n]['clocks_min'],rows[n]['clocks_max'],rows[n]['entries'])for n in ('init','loop','tail')],[(44,44,1),(78,110,3),(7,7,1)])

    def test_routine_self_rep_partial_boundary_and_origin_modes(self):
        from cycles8088 import SelfBlockCycle8088Profiler
        for count in (0,1,4096):
            u=Uc(UC_ARCH_X86,UC_MODE_16);u.ctl_set_cpu_model(UC_CPU_X86_486);u.mem_map(0,65536)
            u.mem_write(0x100,b'\xb9'+count.to_bytes(2,'little')+bytes.fromhex('f3a590'))
            u.reg_write(UC_X86_REG_SI,0x1000);u.reg_write(UC_X86_REG_DI,0x4000)
            p=SelfBlockCycle8088Profiler(u,bytes(u.mem_read(0,0x106)),[(0x100,'init'),(0x103,'copy'),(0x105,'tail')],base=0)
            p.select('V86');u.emu_start(0x100,0x106,count=20000);r=p.finish()
            self.assertEqual((r['clocks_min'],r['clocks_max']),(40+25*count,40+25*count))
            self.assertEqual({x['mode']for x in r['routine_self']},{'V86'})
            copy=next(x for x in r['routine_self']if x['routine']=='copy')
            self.assertEqual(copy['clocks_min'],17+25*count)
            self.assertEqual(copy['entries'],1)

    def test_routine_self_changes_origin_at_a_partial_block_mark(self):
        from cycles8088 import SelfBlockCycle8088Profiler
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,65536)
        u.mem_write(0x100,bytes.fromhex('b90300d3e04975fd90'))
        p=SelfBlockCycle8088Profiler(u,bytes(u.mem_read(0,0x109)),[(0x100,'init'),(0x105,'loop'),(0x108,'tail')],base=0)
        def enter(uc,pc,size,_):p.mark(uc,pc);p.select('PM32-CPL0')
        u.hook_add(UC_HOOK_CODE,enter,begin=0x105,end=0x105)
        u.emu_start(0x100,0x109,count=100);r=p.finish();rows={(x['mode'],x['routine']):x for x in r['routine_self']}
        self.assertEqual(rows['setup','init']['clocks_min'],44)
        self.assertEqual(rows['PM32-CPL0','loop']['entries'],3)
        self.assertEqual(rows['PM32-CPL0','loop']['clocks_min'],78)
        self.assertEqual(rows['PM32-CPL0','tail']['clocks_min'],7)

    def test_routine_self_native_code_change_keeps_old_and_new_prices(self):
        from cycles8088 import SelfBlockCycle8088Profiler
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,65536)
        u.mem_write(0x100,bytes.fromhex('b90300d3e04975fd90'))
        p=SelfBlockCycle8088Profiler(u,bytes(u.mem_read(0,0x109)),[(0x100,'init'),(0x108,'tail')],base=0)
        u.emu_start(0x100,0x109,count=100);self.assertEqual(p.finish()['clocks_min'],129)
        u.mem_write(0x108,b'\x50');p._invalidate(u,0,0x108,1,0x50,None)
        u.emu_start(0x108,0x109,count=1);r=p.finish()
        # Re-entering108 after the previous stop at109 adds a separate0..16
        # queue-discard interval;it is not another guest/native instruction.
        self.assertEqual((r['clocks_min'],r['clocks_max']),(148,196))
        tail=next(x for x in r['routine_self']if x['routine']=='tail')
        self.assertEqual((tail['entries'],tail['clocks_min']),(2,26))

    def test_routine_self_conditional_rep_and_zero_entry_cost(self):
        from cycles8088 import SelfBlockCycle8088Profiler
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.ctl_set_cpu_model(UC_CPU_X86_486);u.mem_map(0,65536)
        u.mem_write(0x100,bytes.fromhex('b90400f3a690'));u.reg_write(UC_X86_REG_SI,0x1000);u.reg_write(UC_X86_REG_DI,0x2000)
        u.mem_write(0x1000,b'12xx');u.mem_write(0x2000,b'19xx')
        p=SelfBlockCycle8088Profiler(u,bytes(u.mem_read(0,0x106)),[(0x100,'init'),(0x103,'compare'),(0x105,'tail')],base=0)
        u.emu_start(0x100,0x106,count=100);r=p.finish()
        self.assertEqual((r['clocks_min'],r['clocks_max']),(84,84))
        compare=next(x for x in r['routine_self']if x['routine']=='compare')
        self.assertEqual((compare['entries'],compare['clocks_min']),(1,61))

    def test_block_pricing_literal_loop_and_boundary_splits(self):
        from cycles8088 import BlockCycle8088Profiler
        from unicorn.x86_const import UC_X86_REG_IP
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,65536)
        raw=bytes.fromhex('b9 03 00 d3 e0 49 75 fd 90');u.mem_write(0x100,raw)
        p=BlockCycle8088Profiler(u,bytes(u.mem_read(0,0x109)),base=0)
        marks=[]
        def mark(uc,pc,size,_):p.mark(uc,pc);marks.append((p.running_low,p.running_high))
        u.hook_add(UC_HOOK_CODE,mark,begin=0x105,end=0x105)
        u.emu_start(0x100,0x109,count=100);r=p.finish()
        self.assertEqual((r['clocks_min'],r['clocks_max']),(129,161))
        self.assertEqual(r['native_starts'],9)
        self.assertEqual(len(marks),3)
        self.assertEqual(r['unpriced_starts'],0)

    def test_block_pricing_rep_uses_real_elements(self):
        from cycles8088 import BlockCycle8088Profiler
        for count in (0,1,4096):
            u=Uc(UC_ARCH_X86,UC_MODE_16);u.ctl_set_cpu_model(UC_CPU_X86_486);u.mem_map(0,65536)
            raw=bytes.fromhex('b9')+count.to_bytes(2,'little')+bytes.fromhex('f3a590')
            u.mem_write(0x100,raw);u.reg_write(UC_X86_REG_SI,0x1000);u.reg_write(UC_X86_REG_DI,0x4000)
            p=BlockCycle8088Profiler(u,bytes(u.mem_read(0,0x106)),base=0)
            u.emu_start(0x100,0x106,count=20000);r=p.finish()
            self.assertEqual((r['clocks_min'],r['clocks_max']),(40+25*count,40+25*count))
            self.assertEqual((r['REP_elements'],r['REP_invocations']),(count,1))

    def test_block_pricing_conditional_rep(self):
        from cycles8088 import BlockCycle8088Profiler
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.ctl_set_cpu_model(UC_CPU_X86_486);u.mem_map(0,65536)
        u.mem_write(0x100,bytes.fromhex('b90400f3a690'));u.reg_write(UC_X86_REG_SI,0x1000);u.reg_write(UC_X86_REG_DI,0x2000)
        u.mem_write(0x1000,b'12xx');u.mem_write(0x2000,b'19xx')
        p=BlockCycle8088Profiler(u,bytes(u.mem_read(0,0x106)),base=0)
        u.emu_start(0x100,0x106,count=100);r=p.finish()
        self.assertEqual((r['clocks_min'],r['clocks_max']),(84,84))
        self.assertEqual((r['REP_elements'],r['REP_invocations']),(2,1))

    def test_code_bytes_and_taken_queue_refill_are_separate_from_table_cost(self):
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,65536)
        u.mem_write(0x100,bytes.fromhex('b9 03 00 d3 e0 49 75 fd 90'))
        h=HostInstructionHistogram();c=Cycle8088Profiler(h,0x200,base=0,code_fetch=True)
        u.hook_add(UC_HOOK_CODE,lambda uc,pc,size,_:c.observe(uc,pc,size,h.observe(uc,pc,size)))
        u.emu_start(0x100,0x109,count=100);r=c.report([(0x100,'public')],1)
        self.assertEqual(r['table_only_clocks_min'],69)
        self.assertEqual(r['code_fetch']['observed_encoding_bytes'],15)
        self.assertEqual(r['code_fetch']['queue_refills'],2)
        self.assertEqual((r['estimated_clocks_min'],r['estimated_clocks_max']),(129,161))
        self.assertEqual((c.running_low,c.running_high),(129,161))
        prediction=calibrated_fetch_estimate(r,1,.5)
        self.assertEqual((prediction['estimated_clocks_min'],prediction['estimated_clocks_max']),(99,131))
        self.assertEqual((r['estimated_clocks_min'],r['estimated_clocks_max']),(129,161))
        with self.assertRaises(ValueError):calibrated_fetch_estimate(r,1,1.1)

    def test_inclusive_lane_accounting_coalesces_checked_retry_and_keeps_fault_cost(self):
        from v2_lane_census import LaneCensus
        class Costs:running_low=0;running_high=0
        c=Costs();p=LaneCensus(c)
        c.running_low=c.running_high=10;p.begin((1,),'MOV ax,bx','real')
        c.running_low=c.running_high=30;p.begin((1,),'MOV ax,bx','real')
        c.running_low=c.running_high=50;p.fast();p.retire()
        p.begin((2,),'INT imm','V86')
        c.running_low=c.running_high=90;p.begin((3,),'PUSH ax','PM-CPL0')
        c.running_low=c.running_high=120;p.retire();r=p.report()
        self.assertEqual(r['total_retired'],2)
        self.assertEqual((r['clocks_min'],r['clocks_max']),(120,120))
        fault=next(x for x in r['complex_all']if x['form']=='INT imm')
        self.assertEqual((fault['retirements'],fault['attempts'],fault['clocks_min']),(0,1,40))

    def test_literal_word_bus_and_ea_equations(self):
        for raw,expected in [('8b07',17),('8b4702',21),('8907',18),('8b00',19),
                             ('8b01',20),('a10020',14),('50',15),('06',14),
                             ('58',12),('9c',14),('9d',12),('c3',12),('cf',36),
                             ('cd21',71),('f3a5',9),('a5',26),('26a5',28)]:
            with self.subTest(raw=raw):
                self.assertEqual(decode_cost(bytes.fromhex(raw))[:2],(expected,expected))

    def test_later_instruction_unpriced_and_multiply_interval(self):
        self.assertIsNone(decode_cost(bytes.fromhex('0f b6 c0')))
        self.assertIsNone(decode_cost(bytes.fromhex('66 90')))
        self.assertEqual(decode_cost(bytes.fromhex('f7 e3'))[:2],(118,133))
        self.assertEqual(decode_cost(bytes.fromhex('f7 27'))[:2],(133,148))

    def test_zero_origin_relocated_mz_code_and_separate_data(self):
        # Same literal69 clocks as the COM control, with IP0/CS1010 and DS2020.
        # A later PUSH at the patched NOP adds15, not the old NOP's3.
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,0x40000)
        from unicorn.x86_const import UC_X86_REG_CS,UC_X86_REG_DS,UC_X86_REG_SS,UC_X86_REG_SP
        u.reg_write(UC_X86_REG_CS,0x1010);u.reg_write(UC_X86_REG_DS,0x2020)
        u.reg_write(UC_X86_REG_SS,0x3000);u.reg_write(UC_X86_REG_SP,0x1000)
        u.mem_write(0x10100,bytes.fromhex('b9 03 00 d3 e0 49 75 fd 90'))
        h=HostInstructionHistogram();c=Cycle8088Profiler(h,0x100,base=0x10100,code_start=0)
        u.hook_add(UC_HOOK_CODE,lambda uc,pc,size,_:c.observe(uc,pc-0x10100,size,h.observe(uc,pc-0x10100,size)))
        u.emu_start(0x10100,0x10109,count=100)
        self.assertEqual(c.report([(0,'public')],1)['estimated_clocks_max'],69)
        self.assertEqual(h.pcs[0],1)
        u.mem_write(0x10108,b'\x50');c._write(u,0,0x10108,1,0,None)
        u.emu_start(0x10108,0x10109,count=1)
        self.assertEqual(c.report([(0,'public')],1)['estimated_clocks_max'],84)

    def test_segmented_native_addresses_keep_branch_fallthrough_cost(self):
        # Same independent69-clock loop,now represented by actual physical
        # native PCs above64KiB,as required by a separate executable arena.
        from unicorn.x86_const import UC_X86_REG_CS
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,0x40000)
        u.reg_write(UC_X86_REG_CS,0x2010)
        u.mem_write(0x20100,bytes.fromhex('b9 03 00 d3 e0 49 75 fd 90'))
        h=HostInstructionHistogram(address_space=0x40000)
        c=Cycle8088Profiler(h,0x40000,base=0,code_start=0,segmented=True)
        u.hook_add(UC_HOOK_CODE,lambda uc,pc,size,_:c.observe(uc,pc,size,h.observe(uc,pc,size)))
        u.emu_start(0x20100,0x20109,count=100)
        r=c.report([(0x20100,'public')],1)
        self.assertEqual((r['estimated_clocks_min'],r['estimated_clocks_max']),(69,69))
        self.assertEqual(h.pcs[0x20100],1)

    def public_rep(self, raw, count, expected_remaining, expected_min, expected_max=None):
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.ctl_set_cpu_model(UC_CPU_X86_486);u.mem_map(0,65536)
        u.mem_write(0x100,bytes.fromhex(raw));u.reg_write(UC_X86_REG_CX,count)
        u.reg_write(UC_X86_REG_SI,0x1000);u.reg_write(UC_X86_REG_DI,0x2000)
        u.mem_write(0x1000,b'\x31\x32'*4096);u.mem_write(0x2000,b'\x31\x99'*4096)
        # No static REP-site hint: actual native bytes must discover it.
        h=HostInstructionHistogram();c=Cycle8088Profiler(h,0x200,base=0)
        def hook(uc,pc,size,_):c.observe(uc,pc,size,h.observe(uc,pc,size))
        u.hook_add(UC_HOOK_CODE,hook);u.emu_start(0x100,0x103,count=20000)
        r=c.report([(0x100,'public')],1)
        self.assertEqual(u.reg_read(UC_X86_REG_CX),expected_remaining)
        self.assertEqual((r['estimated_clocks_min'],r['estimated_clocks_max']),
                         (expected_min,expected_min if expected_max is None else expected_max))
        self.assertEqual(r['REP_elements'],count-expected_remaining)
        self.assertEqual(r['REP_invocations'],1)
        self.assertEqual(r['unpriced_instructions'],0)
        return r

    def test_actual_rep_movsw_zero_one_4096_elements(self):
        # Independent9+25*n plus NOP3. UC supplies n+1 callbacks, not n+1 copies.
        for n in (0,1,4096):self.public_rep('f3 a5 90',n,0,12+25*n)

    def test_conditional_rep_uses_actual_completed_elements(self):
        # First byte equal, second differs:2 actualCMPSB, not initialCX4.
        self.public_rep('f3 a6 90',4,2,9+2*22+3)

    def test_repne_scasw_zero_first_last_and_absent_match_cost(self):
        from cycles8088 import BlockCycle8088Profiler
        from unicorn.x86_const import UC_X86_REG_AX,UC_X86_REG_ES
        # Intel8088 table equation: REP startup9 + SCASW19/element + NOP3.
        # The block estimator separately charges4/code-byte:8+4 here.
        for count,match in((0,None),(2048,0),(2048,2047),(2048,None)):
            u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,65536)
            u.mem_write(0x100,bytes.fromhex('f2 af 90'))
            table=bytearray(b'\x00\x31'*2048)
            if match is not None:table[match*2:match*2+2]=b'\x00\x32'
            u.mem_write(0x2000,bytes(table));u.reg_write(UC_X86_REG_ES,0)
            u.reg_write(UC_X86_REG_AX,0x3200);u.reg_write(UC_X86_REG_CX,count);u.reg_write(UC_X86_REG_DI,0x2000)
            p=BlockCycle8088Profiler(u,bytes(u.mem_read(0,0x103)),base=0)
            u.emu_start(0x100,0x103,count=8192);r=p.finish()
            n=0 if not count else match+1 if match is not None else count
            self.assertEqual(u.reg_read(UC_X86_REG_CX),count-n)
            self.assertEqual(r['REP_elements'],n)
            self.assertEqual((r['clocks_min'],r['clocks_max']),(24+19*n,24+19*n))

    def test_taken_not_taken_branch_cl_and_runtime_code_patch(self):
        # MOV CX,3; SHL AX,CL; DEC CX; JNZ(dec); NOP. 4+20+3*2+2*16+4+3=69.
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,65536)
        u.mem_write(0x100,bytes.fromhex('b9 03 00 d3 e0 49 75 fd 90'))
        h=HostInstructionHistogram();c=Cycle8088Profiler(h,0x200,base=0)
        u.hook_add(UC_HOOK_CODE,lambda uc,pc,size,_:c.observe(uc,pc,size,h.observe(uc,pc,size)))
        u.emu_start(0x100,0x109,count=100)
        self.assertEqual(c.report([(0x100,'public')],1)['estimated_clocks_max'],69)
        # Re-executing this host site after an actual memory write must reprice
        # NOP3 -> PUSH AX15, without charging the prior execution as PUSH.
        u.mem_write(0x108,b'\x50')
        # mem_write API bypasses UC memory hooks; invoke the same notification
        # explicitly. The callback only invalidates profiler models.
        c._write(u,0,0x108,1,0,None)
        u.emu_start(0x108,0x109,count=1)
        self.assertEqual(c.report([(0x100,'public')],1)['estimated_clocks_max'],84)

    def test_actual_host_smc_write_reprices_cached_encoding(self):
        # Unicorn repeats the MOV hook when its translated block invalidates:
        # NOP3; observed MOV16 twice; JMP15; new PUSH15 =65 table clocks.
        # These are observed starts, not certified native retirement/cycles.
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,65536)
        u.mem_write(0x100,bytes.fromhex('90 c6 06 00 01 50 eb f8'))
        h=HostInstructionHistogram();c=Cycle8088Profiler(h,0x200,base=0)
        pcs=[]
        def observe(uc,pc,size,_):
            pcs.append(pc);c.observe(uc,pc,size,h.observe(uc,pc,size))
        u.hook_add(UC_HOOK_CODE,observe)
        u.emu_start(0x100,0x108,count=5)
        record=c.report([(0x100,'public')],1)
        self.assertEqual(pcs,[0x100,0x101,0x101,0x106,0x100])
        self.assertEqual(h.instructions,5)
        self.assertEqual(record['estimated_clocks_max'],65)


if __name__=='__main__':unittest.main()
