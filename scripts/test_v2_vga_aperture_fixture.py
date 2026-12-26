"""Selected IBM-VGA fixture windows/open bus;not physical VGA certification."""
import unittest
from common import ROOT  # Existing workspace-local dependency path.
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16
from unicorn.x86_const import UC_X86_REG_AX,UC_X86_REG_DX,UC_X86_REG_BX
from v2_vga_ports_fixture import VgaPorts


class ApertureTests(unittest.TestCase):
    def machine(self,code,gc6=0x0e):
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,0x110000)
        u.mem_write(0x1000,bytes.fromhex(code));u.mem_write(0xb0000,b'\x12\x34')
        u.mem_write(0xb7fff,b'\x55\x66');u.mem_write(0xb8001,b'\x77')
        v=VgaPorts();v.gc[6]=gc6;v.install(u,{'arch':0},0x9000)
        return u,v

    def test_unselected_window_read_and_ignored_write(self):
        u,v=self.machine('b800b08ec026a1000026891e0000268b160000f4')
        u.reg_write(UC_X86_REG_BX,0xaabb);u.emu_start(0x1000,0x1013,count=30)
        self.assertEqual(u.reg_read(UC_X86_REG_AX),0xffff)
        self.assertEqual(u.reg_read(UC_X86_REG_DX),0xffff)
        self.assertEqual(bytes(u.mem_read(0xb0000,2)),b'\xff\xff')
        self.assertEqual(bytes(u.mem_read(0xb8000,2)),b'\x66\x77')

    def test_crossing_unselected_to_text_window(self):
        u,v=self.machine('b800b08ec026a1ff7f26891eff7f268b16ff7ff4')
        u.reg_write(UC_X86_REG_BX,0xaabb);u.emu_start(0x1000,0x1013,count=30)
        self.assertEqual(u.reg_read(UC_X86_REG_AX),0x66ff)
        self.assertEqual(u.reg_read(UC_X86_REG_DX),0xaaff)
        self.assertEqual(bytes(u.mem_read(0xb7fff,2)),b'\xff\xaa')

    def test_gc6_window_ranges(self):
        v=VgaPorts()
        for gc6,expected in ((0,(0xa0000,0xc0000)),(4,(0xa0000,0xb0000)),(8,(0xb0000,0xb8000)),(12,(0xb8000,0xc0000))):
            v.gc[6]=gc6;self.assertEqual(v.aperture_range(),expected)

    def test_selected_planar_window_still_closed(self):
        for gc6 in(8,15):
            u,v=self.machine('b800b08ec026a10000f4'if gc6==8 else'b800b88ec026a10000f4',gc6)
            with self.assertRaisesRegex(TimeoutError,'planar aperture'):u.emu_start(0x1000,0x100a,count=20)

    def planar(self):
        v=VgaPorts(planar=True);v.gc[6]=5;v.gc[5]=0;v.seq[4]=6;v.seq[2]=15
        return v

    def test_current_aperture_snapshot_ignores_stale_bus_without_read_effects(self):
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576)
        u.mem_write(0xa0000,b'\xdd'*131072)
        v=self.planar();v.gc[4]=2;v.vram[:8]=bytes.fromhex('12345678aaccf000');v.latch[:]=b'\x11\x22\x33\x44'
        raw=v.aperture_snapshot(u)
        self.assertEqual(raw[:2],b'\x56\xf0');self.assertEqual(raw[65536:],b'\xff'*65536)
        self.assertEqual(v.latch,b'\x11\x22\x33\x44');self.assertEqual(v.planar_reads,0)
        self.assertEqual(bytes(u.mem_read(0xb8000,2)),b'\xdd\xdd')
        v.gc[5]=8;v.gc[2]=3;v.gc[7]=3
        self.assertEqual(v.aperture_snapshot(u)[1],0x88)
        self.assertEqual(v.latch,b'\x11\x22\x33\x44');self.assertEqual(v.planar_reads,0)

    def test_planar_map_select_and_latches(self):
        v=self.planar();v.vram[:4]=bytes.fromhex('aaccf000')
        for p,n in enumerate((0xaa,0xcc,0xf0,0)):
            v.gc[4]=p;self.assertEqual(v.memory_read(0xa0000),n)
            self.assertEqual(v.latch,bytes.fromhex('aaccf000'))
        v.gc[5]=8;v.gc[2]=3;v.gc[7]=3
        self.assertEqual(v.memory_read(0xa0000),0x88)
        v.gc[2]=0;self.assertEqual(v.memory_read(0xa0000),0x11)
        v.gc[7]=0;self.assertEqual(v.memory_read(0xa0000),255)

    def test_planar_rotate_plane_mask_and_write_does_not_load_latch(self):
        v=self.planar();v.vram[:4]=bytes.fromhex('12345678');v.memory_read(0xa0000)
        v.seq[2]=5;v.gc[3]=1;v.memory_write(0xa0000,0x81)
        self.assertEqual(v.vram[:4],bytes.fromhex('c034c078'))
        self.assertEqual(v.latch,bytes.fromhex('12345678'))
        v.seq[2]=15;v.gc[0]=5;v.gc[1]=15;v.gc[8]=0xf0
        v.memory_write(0xa0000,0)
        self.assertEqual(v.vram[:4],bytes.fromhex('f204f608'))

    def test_planar_logic_and_bit_mask(self):
        for op,want in ((0,'ac5cfc0c'),(8,'a854f00c'),(16,'ae5dfc0f'),(24,'a659fc03')):
            v=self.planar();v.vram[:4]=bytes.fromhex('aa55f00f');v.memory_read(0xa0000)
            v.gc[3]=op;v.gc[8]=15;v.memory_write(0xa0000,0x3c)
            self.assertEqual(v.vram[:4],bytes.fromhex(want))

    def test_planar_latch_copy_and_colour_expand_and_mode3(self):
        v=self.planar();v.vram[:4]=bytes.fromhex('aa55f00f');v.memory_read(0xa0000)
        v.gc[5]=1;v.seq[2]=5;v.memory_write(0xa0001,0x99)
        self.assertEqual(v.vram[4:8],bytes.fromhex('aa00f000'))
        self.assertEqual(v.latch,bytes.fromhex('aa55f00f'))
        v.seq[2]=15;v.gc[5]=2;v.gc[8]=15;v.memory_write(0xa0000,5)
        self.assertEqual(v.vram[:4],bytes.fromhex('af50ff00'))
        v.gc[5]=3;v.gc[0]=5;v.gc[3]=1;v.gc[8]=0xf0
        v.memory_write(0xa0000,0x81)
        self.assertEqual(v.vram[:4],bytes.fromhex('ea15f00f'))

    def test_planar_odd_even_and_chain4_selected_backend_layout(self):
        v=self.planar();v.seq[4]=2;v.gc[5]=0x10
        v.memory_write(0xa0000,0x12);v.memory_write(0xa0001,0x34)
        self.assertEqual(v.vram[:4],bytes.fromhex('12341234'))
        for p in (0,2):
            v.gc[4]=p
            self.assertEqual(v.memory_read(0xa0000),0x12)
            self.assertEqual(v.memory_read(0xa0001),0x34)
        v.seq[4]=14;v.gc[5]=0
        v.memory_write(0xa0005,0x56)
        self.assertEqual(v.vram[16:20],bytes.fromhex('00560000'))
        self.assertEqual(v.memory_read(0xa0005),0x56)

    def test_planar_aperture_and_end_are_not_ram_aliases(self):
        v=self.planar();v.memory_write(0xaffff,0x5a)
        self.assertEqual(v.vram[-4:],b'\x5a'*4)
        v.memory_write(0xb0000,0x99);self.assertEqual(v.memory_read(0xb0000),255)
        self.assertEqual(v.vram[-4:],b'\x5a'*4)
        v.gc[6]=0;v.memory_write(0xb0000,0x33)
        self.assertEqual(v.memory_read(0xb0000),255)
        self.assertEqual(v.latch,b'\xff'*4)

    def test_native_word_bus_and_graphics_to_text_shared_storage(self):
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,0x110000)
        # Two 8-bit accesses for the XT's little-endian word bus.
        code=bytes.fromhex('b800a08ec0b8341226a3000026a10000f4')
        u.mem_write(0x1000,code);v=self.planar();v.install(u,{'arch':0},0x9000)
        u.emu_start(0x1000,0x1000+len(code),count=30)
        self.assertEqual(u.reg_read(UC_X86_REG_AX),0x1234)
        self.assertEqual(v.vram[:8],bytes.fromhex('3434343412121212'))
        v.gc[6]=0x0e;v.seq[4]=2;v.gc[5]=0x10
        code=bytes.fromhex('b800b88ec026a10000f4');u.mem_write(0x1100,code)
        u.emu_start(0x1100,0x1100+len(code),count=20)
        self.assertEqual(u.reg_read(UC_X86_REG_AX),0x3434)


if __name__=='__main__':unittest.main()
