"""Deterministic PIT time for a hosted window with a declared modeled rate."""

from dataclasses import dataclass
from fractions import Fraction


PIT_HZ = 1_193_182
PIT_CLOCKS_PER_BIOS_DAY = 0x1800B0 * 65_536
PHASE_DENOMINATOR = 257


@dataclass(frozen=True)
class HostedPitClock:
    rate_numerator: int
    retirement_origin: int
    pit_origin: int

    def __post_init__(self):
        if (self.rate_numerator <= 0 or not self.rate_numerator & 1 or
                self.rate_numerator % PHASE_DENOMINATOR == 0):
            raise ValueError('The PIT rate needs an odd numerator coprime to the phase denominator')
        if self.retirement_origin < 0 or self.pit_origin < 0:
            raise ValueError('The hosted PIT origins must be nonnegative')

    @classmethod
    def from_modeled_window(cls, lower_clocks, upper_clocks, retirements, *,
                            retirement_origin, pit_origin, cpu_hz=16_000_000):
        """Convert the midpoint of the window's CPU clock bounds to PIT clocks."""
        if not (0 < lower_clocks <= upper_clocks and retirements > 0 and cpu_hz > 0):
            raise ValueError('Invalid modeled clock window')
        scaled_rate = Fraction((lower_clocks + upper_clocks) * PIT_HZ * PHASE_DENOMINATOR,
                               2 * retirements * cpu_hz)
        nearest = round(scaled_rate)
        candidates = (value for value in range(max(1, nearest - 3), nearest + 4)
                      if value & 1 and value % PHASE_DENOMINATOR)
        numerator = min(candidates, key=lambda value: (abs(value - scaled_rate), value))
        return cls(numerator, retirement_origin, pit_origin)

    def absolute_ticks(self, retired):
        elapsed = retired - self.retirement_origin
        if elapsed < 0:
            raise ValueError('Retirements precede the hosted PIT origin')
        return self.pit_origin + elapsed * self.rate_numerator // PHASE_DENOMINATOR

    def stamp(self, retired):
        return self.absolute_ticks(retired) % PIT_CLOCKS_PER_BIOS_DAY

    def nanoseconds(self, retired):
        return self.absolute_ticks(retired) * 1_000_000_000 // PIT_HZ
