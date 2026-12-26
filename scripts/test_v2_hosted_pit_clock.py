"""Check the hosted PIT clock's conversion, replay identity and phase coverage."""

import unittest
from fractions import Fraction

from v2_hosted_pit_clock import HostedPitClock, PHASE_DENOMINATOR, PIT_CLOCKS_PER_BIOS_DAY, PIT_HZ


class HostedPitClockTests(unittest.TestCase):
    def test_calibrated_rate_is_close_to_model(self):
        for lower, upper, retirements in ((14_038_866_905, 16_051_519_375, 5_000_000),
                                          (13_040_474_018, 14_892_134_036, 5_000_000),
                                          (15_983_627_206, 18_110_415_522, 5_000_000)):
            clock = HostedPitClock.from_modeled_window(lower, upper, retirements,
                                                      retirement_origin=84, pit_origin=37)
            target = Fraction((lower + upper) * PIT_HZ, 2 * retirements * 16_000_000)
            actual = Fraction(clock.rate_numerator, PHASE_DENOMINATOR)
            self.assertLessEqual(abs(actual - target), Fraction(2, PHASE_DENOMINATOR))
            self.assertEqual(clock.absolute_ticks(84), 37)
            self.assertEqual(clock.absolute_ticks(84 + PHASE_DENOMINATOR) - 37, clock.rate_numerator)

    def test_legacy_16_retirement_loop_can_reach_ff_high_byte(self):
        every_16 = range(0, 16 * PHASE_DENOMINATOR * 17, 16)
        legacy = [(0xF001 - 256 * retired) & 0xFFFF for retired in every_16]
        clock = HostedPitClock(256 * PHASE_DENOMINATOR + 1, 0, 0)
        adjusted = [(0xF001 - clock.absolute_ticks(retired)) & 0xFFFF for retired in every_16]
        self.assertEqual(len(set(legacy)), 16)
        self.assertNotIn(0xFF, {value >> 8 for value in legacy})
        self.assertIn(0xFF, {value >> 8 for value in adjusted})

    def test_order_and_day_wrap_do_not_change_samples(self):
        first = HostedPitClock(727, 17, PIT_CLOCKS_PER_BIOS_DAY - 5)
        second = HostedPitClock(727, 17, PIT_CLOCKS_PER_BIOS_DAY - 5)
        indices = (17, 18, 19, 20, 17 + 2**32, 17 + 2**32 + 1)
        forward = [(first.stamp(n), first.nanoseconds(n)) for n in indices]
        backward = [(second.stamp(n), second.nanoseconds(n)) for n in reversed(indices)]
        self.assertEqual(forward, list(reversed(backward)))
        self.assertEqual(forward[2][0], 0)
        self.assertLess(forward[1][1], forward[2][1])


if __name__ == '__main__':
    unittest.main()
