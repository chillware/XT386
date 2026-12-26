"""Guard retained host calls with one preparation-inclusive session deadline."""
import math
import time


class RetainedClock:
    def __init__(self, deadline_epoch, unix_time=time.time, monotonic=time.monotonic):
        remaining = deadline_epoch - unix_time()
        if not math.isfinite(remaining) or not 25 < remaining <= 52 * 3600:
            raise ValueError("Windows 95 session deadline outside qualified range")
        self.unix_time = unix_time
        self.monotonic = monotonic
        self.deadline_epoch = deadline_epoch
        self.session_end = monotonic() + remaining - 25
        self.call_end = None

    def begin_call(self, seconds):
        if not 0 < seconds <= 19_775:
            raise ValueError("Windows 95 call bound outside qualified range")
        if self.call_end is not None:
            raise RuntimeError("An emulator call is already active")
        now = self.monotonic()
        duration = min(seconds, self.session_end - now, self.deadline_epoch - self.unix_time() - 25)
        if duration <= 0:
            raise TimeoutError("Acceptance absolute deadline exhausted")
        self.call_end = now + duration
        return duration

    def check_call(self):
        if self.call_end is None:
            raise RuntimeError("No emulator call is active")
        if self.monotonic() >= self.call_end or self.unix_time() >= self.deadline_epoch - 25:
            raise TimeoutError("Owned v2 retained hosted bound")

    def end_call(self):
        self.check_call()
        self.call_end = None
