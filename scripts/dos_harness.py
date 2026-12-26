class HostInstructionHistogram:
    """Host-only UC_HOOK_CODE histogram, never an 8088 cycle measurement.

    REP produces per-element/end callbacks in Unicorn. Count an invocation once
    in headline instruction starts; retain all hook events and extra REP events.
    """
    def __init__(self, rep_sites=(), address_space=65536):
        from array import array
        if not 0<address_space<=1048576:raise ValueError('Invalid native histogram address space')
        self.pcs = array("Q", [0]) * address_space
        self.events = 0
        self.instructions = 0
        self.rep_extra = 0
        self.outside = 0
        self.rep_sites = frozenset(rep_sites)
        self.last_rep = None

    def observe(self, _uc, offset, _size):
        self.events += 1
        started = offset != self.last_rep
        if offset == self.last_rep:
            self.rep_extra += 1
        else:
            self.instructions += 1
            if 0 <= offset < len(self.pcs):
                self.pcs[offset] += 1
            else:
                self.outside += 1
        self.last_rep = offset if offset in self.rep_sites else None
        return started

    def routines(self, symbols, top=20):
        from bisect import bisect_right
        starts, names = zip(*sorted(symbols))
        counts = {}
        for pc, count in enumerate(self.pcs):
            if not count:
                continue
            i = bisect_right(starts, pc) - 1
            name = names[i] if i >= 0 else "<before-first-symbol>"
            counts[name] = counts.get(name, 0) + count
        if self.outside:
            counts["<outside-COM>"] = self.outside
        return [{"routine": name, "host_instructions": count,
                 "share_percent": 100 * count / self.instructions}
                for name, count in sorted(counts.items(),
                                           key=lambda row: (-row[1], row[0]))[:top]]
