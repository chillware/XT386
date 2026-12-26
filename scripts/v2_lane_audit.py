"""Read-only observations of dispatch, timer state and address-space traffic."""
from collections import Counter, defaultdict
from functools import partial
from time import perf_counter_ns

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_AX, UC_X86_REG_DX, UC_X86_REG_SI


STICKY = ("clock_credit", "clock_adapt_active", "clock_blocked", "page_system", "provider_active")
GATES = {0: "V86 INT", 1: "V86 fault", 2: "V86 IRQ", 3: "V86 fault",
         6: "ring3 IRQ", 7: "ring3 INT", 8: "ring3 fault", 9: "ring3 fault"}
PORTS = set(range(0xe4, 0xe8)) | set(range(0xec, 0xf0)) | set(range(0x6c, 0x70))
PREFIXES = {0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3}
HOST = (0x21, 0x13, 0x10, 0x16, 0x1a, 0x33)


class LaneAudit:
    def __init__(self, machine, data, arch, labels, symbols, costs, position):
        self.u, self.data, self.arch = machine, data, arch
        self.labels, self.symbols = labels, symbols
        self.costs, self.position = costs, position
        self.traffic = defaultdict(Counter)
        self.reasons = defaultdict(Counter)
        self.eligible = Counter()
        self.samples = 0
        self.sample_spans = []
        self.pending_returns = Counter()
        self.streaks = {key: [None, 0] for key in STICKY}
        self.sample_runs = {key: [None, 0] for key in STICKY}
        self.violations = Counter()
        self.forms = defaultdict(Counter)
        self.mapping_ends = Counter()
        self.pending_mappings = 0
        self.rebuild = defaultdict(Counter)
        self.host = defaultdict(Counter)
        self.host_call = None
        self.current = None
        self.gate_attempt = False

    def read(self, name, width=1):
        return int.from_bytes(self.u.mem_read(self.data + self.labels["v2_" + name], width), "little")

    def mode(self):
        a = self.u.mem_read(self.arch, 142)
        if not a[116] & 1:
            return "real"
        if a[134] & 2:
            return "V86"
        return f"PM{32 if self.read('code32') else 16}-CPL{a[141]}"

    def reason(self, reason):
        self.reasons[self.mode()][reason] += 1

    def sticky(self, runs, instruction):
        n = self.position()
        mask = 0
        for bit, (field, row) in enumerate(runs.items()):
            value = self.read(field)
            mask |= int(bool(value)) << bit
            if value and row[0] is None:
                row[0] = n
            if row[0] is not None:
                # At a zero sample the transition could have been anywhere
                # since the previous sample. Only count the observed span.
                if value:
                    row[1] = max(row[1], n - row[0])
                else:
                    row[0] = None
            if instruction and value and field in ("page_system", "provider_active"):
                self.violations[field] += 1
        return mask

    def begin(self, origin, raw, fast):
        self.current = origin
        origin["started_fast"] = fast
        origin["opcode"] = next((value for value in raw if value not in PREFIXES), None)
        origin["pending"] = bool(self.read("work_pending"))
        self.sticky(self.streaks, True)
        self.gate_attempt = False
        self.costs.live.select(origin["mode"] + ("/fast decode" if fast else "/checked decode"))

    def retry(self, pc):
        if self.current and self.current["started_fast"]:
            self.costs.mark(pc)
            self.costs.live.select(self.current["mode"] + "/checked decode")

    def close(self, origin, low, high, memo_miss):
        fast = origin["lane"] == "fast"
        if fast:
            route = "fast"
        elif origin["started_fast"]:
            route = "retry memo miss" if memo_miss else "retry form or guard"
        else:
            route = "direct work pending" if origin["pending"] else "direct ineligible"
        retired = int(origin["retired"])
        mode = origin["mode"]
        self.forms[mode, origin["form"].strip(), route].update(
            retired=retired, attempts=1, clocks_min=low, clocks_max=high)
        if retired:
            opcode = origin["opcode"]
            if opcode in PORTS:
                self.traffic[mode][f"io {opcode:02x}"] += 1
            word = origin["form"].strip()
            op, _, args = word.partition(" ")
            if mode == "PM32-CPL0" and op in ("cli", "sti", "pushfd", "popfd"):
                self.traffic[mode][op] += 1
            if (op in ("lss", "lds", "les", "lfs", "lgs") or
                    (op in ("mov", "pop") and args.split(",")[0] in ("ds", "es", "ss", "fs", "gs"))):
                self.traffic[mode]["segment load instruction"] += 1
        n = self.position()
        live = sum(self.mapping_ends.values())
        if live:
            row = self.rebuild[mode]
            row.update(retired=retired*live, clocks_min=low*live, clocks_max=high*live)
        if retired:
            self.mapping_ends.pop(n, None)
        if self.pending_mappings:
            self.mapping_ends[n+32] += self.pending_mappings
            self.pending_mappings = 0
        self.current = None

    def attach(self, scope, active):
        def point(pc, callback):
            def observed(machine, where, size, unused):
                if active():
                    callback(machine, where, size)
            address = 0x10100 + pc
            scope.hook_add(UC_HOOK_CODE, observed, begin=address, end=address)

        def at(name, callback, split=False):
            names = [name]
            if split:
                names.extend(name.replace("v2_", prefix, 1) for prefix in ("v2_complex_", "v2_checked_"))
            pcs = {self.symbols[n]["PC"] for n in names if n in self.symbols}
            assert pcs, name
            for pc in pcs:
                point(pc, callback)

        def count(event, *_):
            self.traffic[self.mode()][event] += 1

        def mapping(*_):
            count("mapping changed")
            self.pending_mappings += 1

        def sample(*_):
            self.samples += 1
            mask = self.sticky(self.sample_runs, False)
            n = self.position()
            if self.sample_spans and self.sample_spans[-1][0] == mask:
                self.sample_spans[-1][2] = n
                self.sample_spans[-1][3] += 1
            else:
                self.sample_spans.append([mask, n, n, 1])

        def pending_return(*_):
            if self.read("work_pending"):
                self.pending_returns[self.mode()] += 1

        def flat_entry(*_):
            self.eligible[self.read("flat32_eligible")] += 1

        def control_store(machine, *_):
            if machine.reg_read(UC_X86_REG_SI) == self.labels["v2_cr3"]:
                row = self.traffic[self.mode()]
                row["CR3 write"] += 1
                new = machine.reg_read(UC_X86_REG_AX) | machine.reg_read(UC_X86_REG_DX) << 16
                row["CR3 same"] += new == self.read("cr3", 4)

        def gate(*_):
            count(GATES[self.read("ve_kind")])

        def bitmap(*_):
            opcode = self.current["opcode"] if self.current else None
            count(f"bitmap {opcode:02x}" if opcode is not None else "bitmap outside decode")

        def walk(machine, access, address, size, value, unused):
            if active():
                count("page walk")

        def gate_attempt(*_):
            self.gate_attempt = True

        def gate_commit(*_):
            if self.gate_attempt:
                count("call gate transfer")
                self.gate_attempt = False

        at("v2_checked_clock_sample", sample)
        at("v2_recheck_work.done", pending_return, True)
        at("v2_flat32_entry", flat_entry)
        at("v2_control_register.store", control_store, True)
        at("v2_vm_gate_vector", gate, True)
        at("v2_vm_io_permission.tss_valid", bitmap, True)
        at("v2_protected_far_call.gate16", gate_attempt, True)
        at("v2_protected_far_call.gate_frame_written", gate_commit, True)
        at("v2_mapping_changed", mapping)
        for name in ("tlb_flush", "scalar_clear", "outer_iret", "outer_retf16", "v86_iret"):
            at("v2_" + name, partial(count, name), True)
        address = self.data + self.labels["v2_page_walks"]
        scope.hook_add(UC_HOOK_MEM_WRITE, walk, begin=address, end=address)

        # The harness implements the outer interrupt services in Python. Time
        # from each actual INT opcode to its native continuation on this host.
        def host_enter(vector, machine, where, size):
            if size == 2:
                self.host[vector]["calls"] += 1
                self.host_call = (where+2, vector, perf_counter_ns())

        def host_return(machine, where, size):
            if self.host_call and self.host_call[0] == where:
                _, vector, start = self.host_call
                elapsed = perf_counter_ns()-start
                self.host[vector].update(returned=1, hosted_wall_ns=elapsed)
                self.host_call = None

        for vector in HOST:
            needle = bytes((0xcd, vector))
            pc = self.costs.raw.find(needle)
            while pc >= 0:
                point(pc, partial(host_enter, vector))
                point(pc+2, host_return)
                pc = self.costs.raw.find(needle, pc+2)

    def report(self):
        for mode in self.pending_returns.keys() | self.reasons.keys():
            # The blocked-debt return has its own RET outside .done.
            counts = self.reasons[mode]
            assert self.pending_returns[mode] == sum(counts.values()) - counts["blocked with due"], mode
        return dict(traffic=self.traffic, pending_exits=self.reasons, flat_entry=self.eligible,
                    sample_spans=self.sample_spans, sample_bit_order=STICKY,
                    samples=self.samples, sample_streak={k:v[1] for k,v in self.sample_runs.items()},
                    boundary_streak={k:v[1] for k,v in self.streaks.items()},
                    boundary_violations=self.violations, post_mapping=self.rebuild,
                    truncated_mapping_windows=sum(self.mapping_ends.values())+self.pending_mappings,
                    host_interrupts={f"{v:02x}": self.host[v] for v in HOST},
                    forms=[dict(mode=m, form=f, route=r, **v) for (m,f,r),v in self.forms.items()])
