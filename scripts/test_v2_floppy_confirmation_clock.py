"""Exercise stock Setup confirmation across the measured Disk 6 timeline and midnight."""

import unittest

from v2_floppy_confirmation_clock import BIOS_TICKS_PER_DAY, FloppyConfirmationClock


class FloppyConfirmationClockTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.clock = FloppyConfirmationClock()
        self.clock.file_io = {f"W95{disk:02}.IMG": {"read": 0} for disk in range(1, 14)}
        self.clock.read_tick = lambda: self.now

    def test_measured_disk_six_control_and_paced_confirmation(self):
        self.clock.begin(0)
        self.now = 210981
        self.clock.file_io["W9505.IMG"]["read"] = 1439744
        self.clock.poll(5)
        self.now = 210994
        self.clock.begin(5)
        self.now = 210998
        self.assertEqual(self.clock.elapsed(), 17)
        self.assertFalse(self.clock.ready())
        self.now = 211035
        self.assertFalse(self.clock.ready())
        self.now = 211036
        self.assertTrue(self.clock.ready())

    def test_midnight_and_last_observed_read(self):
        self.now = BIOS_TICKS_PER_DAY - 20
        self.clock.file_io["W9506.IMG"]["read"] = 512
        self.clock.poll(6)
        self.now = BIOS_TICKS_PER_DAY - 11
        self.clock.file_io["W9506.IMG"]["read"] += 512
        self.clock.begin(6)
        self.now = 43
        self.assertEqual(self.clock.elapsed(), 54)
        self.assertFalse(self.clock.ready())
        self.now = 44
        self.assertTrue(self.clock.ready())

    def test_swap_without_observed_read_waits_from_mount(self):
        self.now = 100
        self.clock.begin(7)
        self.now = 154
        self.assertFalse(self.clock.ready())
        self.now = 155
        self.assertTrue(self.clock.ready())


if __name__ == "__main__":
    unittest.main()
