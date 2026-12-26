"""Pace hosted Setup floppy changes using the emulated BIOS data-area tick."""

from v2_hosted_pit_clock import PIT_CLOCKS_PER_BIOS_DAY


BIOS_TICKS_PER_DAY = PIT_CLOCKS_PER_BIOS_DAY // 65_536
MINIMUM_SWAP_TICKS = 55


class FloppyConfirmationClock:
    """Sample the existing recorder's positive read counts and BIOS tick callback."""

    def __init__(self):
        self.file_io = None
        self.read_tick = None
        self.bytes = {}
        self.last_tick = {}
        self.previous = None
        self.at_mount = None

    def poll(self, disk):
        if not disk or self.file_io is None:
            return
        current = self.file_io[f"W95{disk:02}.IMG"]["read"]
        previous = self.bytes.get(disk, 0)
        if current < previous:
            raise ValueError("Floppy read counter decreased during the stage")
        if current > previous:
            # The recorder sees the transfer at or after completion, so elapsed
            # ticks measured from this poll give a conservative wait.
            self.last_tick[disk] = self.read_tick()
        self.bytes[disk] = current

    def begin(self, old_disk):
        if not old_disk:
            return
        self.poll(old_disk)
        self.previous = old_disk
        self.at_mount = self.read_tick()
        self.last_tick.setdefault(old_disk, self.at_mount)

    def elapsed(self):
        if self.previous is None:
            raise ValueError("A swap needs a previous disk")
        return (self.read_tick() - self.last_tick[self.previous]) % BIOS_TICKS_PER_DAY

    def ready(self):
        return self.elapsed() >= MINIMUM_SWAP_TICKS
