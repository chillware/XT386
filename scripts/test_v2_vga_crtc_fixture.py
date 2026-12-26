"""Literal selected86Box6 IBM-VGA CRTC profile,not generic hardware rules."""
import unittest
from v2_vga_ports_fixture import VgaPorts


class CrtcTests(unittest.TestCase):
    def test_unclaimed_crtc_neighbor_ports(self):
        # The selected IBM VGA's vga_in/out and standard svga_in/out have
        # no case for these byte cycles. They are not CRTC mirrors.
        d=VgaPorts(planar=True)
        for misc, active in ((0x67,0x3d4),(0x66,0x3b4)):
            d.write(0x3c2,1,misc)
            d.write(active,1,0x19)
            d.write(active+1,1,0x5a)
            for port in (0x3b0,0x3b1,0x3b2,0x3b3,0x3b6,0x3b7,0x3b8,0x3b9,
                         0x3bb,0x3bc,0x3bd,0x3be,0x3bf,0x3cb,0x3cd,0x3d0,
                         0x3d1,0x3d2,0x3d3,0x3d6,0x3d7,0x3d8,0x3d9,0x3db,
                         0x3dc,0x3dd,0x3de,0x3df):
                self.assertEqual(d.read(port,1),0xff)
                d.write(port,1,0x3c)
                self.assertEqual(d.read(port,1),0xff)
            self.assertEqual(d.read(active,1),0x19)
            self.assertEqual(d.read(active+1,1),0x5a)
        with self.assertRaises(TimeoutError):
            d.read(0x3d6,2)

    def test_stored_32_registers(self):
        d=VgaPorts()
        for i in range(32):
            d.write(0x3d4,1,i);self.assertEqual(d.read(0x3d5,1),0)
            d.write(0x3d5,1,0x40+i)
        for i in range(32):
            d.write(0x3d4,1,i);self.assertEqual(d.read(0x3d5,1),0x40+i)

    def test_index_mask_and_unimplemented_half(self):
        d=VgaPorts();d.write(0x3d4,1,0xff)
        self.assertEqual(d.read(0x3d4,1),0x3f)
        for i in range(32,64):
            d.write(0x3d4,1,i);d.write(0x3d5,1,0xa5)
            self.assertEqual(d.read(0x3d5,1),255)
        d.write(0x3d4,1,0x40);self.assertEqual(d.read(0x3d4,1),0)
        self.assertEqual(d.read(0x3d5,1),0)

    def test_crtc_protection(self):
        d=VgaPorts()
        d.write(0x3d4,1,7);d.write(0x3d5,1,0xa5)
        d.write(0x3d4,1,0x11);d.write(0x3d5,1,0x80)
        for i in range(7):
            d.write(0x3d4,1,i);d.write(0x3d5,1,0xff)
            self.assertEqual(d.read(0x3d5,1),0)
        d.write(0x3d4,1,7);d.write(0x3d5,1,255)
        self.assertEqual(d.read(0x3d5,1),0xb5)
        d.write(0x3d4,1,0x11);d.write(0x3d5,1,0)
        d.write(0x3d4,1,0);d.write(0x3d5,1,0x5a)
        self.assertEqual(d.read(0x3d5,1),0x5a)

    def test_selected_bank(self):
        d=VgaPorts();d.write(0x3b4,1,0x19);d.write(0x3b5,1,0x42)
        self.assertEqual(d.read(0x3b5,1),255)
        d.write(0x3c2,1,0x66);d.write(0x3b4,1,0x19)
        self.assertEqual(d.read(0x3b5,1),0)
        d.write(0x3b5,1,0x42);self.assertEqual(d.read(0x3b5,1),0x42)
        self.assertEqual(d.read(0x3d5,1),255)

    def test_readonly_feature_port_write_does_not_change_latch(self):
        # Retained86Box6 vid_svga.c:OUT3CA reaches default(no effect),
        # IN3CA returns fcr;OUT active3DA/3BA owns the actual latch.
        # Selected backend contract,not an assertion about all VGA cards.
        d=VgaPorts()
        for misc,status in ((0x67,0x3da),(0x66,0x3ba)):
            d.write(0x3c2,1,misc);d.write(status,1,0x5a)
            for value in (0,0xff,0xa5):
                d.write(0x3ca,1,value);d.write(0x3cc,1,value)
                self.assertEqual(d.read(0x3ca,1),0x5a)
                self.assertEqual(d.read(0x3cc,1),misc)
            d.write(status,1,0xa5)
            self.assertEqual(d.read(0x3ca,1),0xa5)


if __name__=='__main__':unittest.main()
