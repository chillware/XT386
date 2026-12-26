"""Functional IBM CGA host device for the XT386 hosted fixture."""

from v2_video_fixture import retired_ns


APERTURE = 0xB8000
APERTURE_BYTES = 0x4000
MIRROR = APERTURE + APERTURE_BYTES
DECODE_END = MIRROR + APERTURE_BYTES
MODE3_CRTC = (0x71, 0x50, 0x5A, 0x0A, 0x1F, 6, 0x19, 0x1C, 2, 7, 6, 7, 0, 0, 0, 0)
CRTC_MASKS = (255, 255, 255, 255, 127, 31, 127, 127, 243, 31, 127, 31, 63, 255, 63, 255)
CGA_PORTS = range(0x3D0, 0x3E0)


class CgaPorts:
    planar = False

    def __init__(self, *, clock_ns=None, mirrored=True, independent_upper=False):
        self.clock_ns = clock_ns
        self.mirrored = mirrored
        self.independent_upper = independent_upper
        self.retired = lambda: 0
        self.reset()
        self.events = []
        self.access_observer = None

    def reset(self):
        self.crt = list(MODE3_CRTC) + [0] * 16
        self.crt_index = 0
        self.mode = 0x29
        self.color = 0x30
        self.light_pen = False

    def install(self, machine, layout, data):
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ

        retired_address = data + layout['arch'] + 136
        self.retired = lambda: int.from_bytes(machine.mem_read(retired_address, 4), 'little')
        machine.mem_write(0x463, b'\xd4\x03')

        def video_access(host, access, address, size, value, _unused):
            end = address + size
            if not APERTURE <= address < end <= DECODE_END:
                raise AssertionError(f'CGA host accessed an unbound aperture at {address:05X}/{size}')
            if end <= MIRROR or self.independent_upper:
                return
            start = max(address, MIRROR)
            canonical = start - APERTURE_BYTES
            length = end - start
            if access == UC_MEM_READ:
                data = bytes(host.mem_read(canonical, length)) if self.mirrored else b'\xff' * length
                host.mem_write(start, data)
            elif self.mirrored:
                data = (value & ((1 << (8 * size)) - 1)).to_bytes(size, 'little')
                host.mem_write(canonical, data[start - address:])

        machine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, video_access,
                         begin=0xA0000, end=0xBFFFF)

    def snapshot_ready(self):
        return True

    def aperture_snapshot(self, machine):
        prefix = b'\xff' * (APERTURE - 0xA0000)
        aperture = bytes(machine.mem_read(APERTURE, APERTURE_BYTES))
        if self.independent_upper:
            mirror = bytes(machine.mem_read(MIRROR, APERTURE_BYTES))
        else:
            mirror = aperture if self.mirrored else b'\xff' * APERTURE_BYTES
        return prefix + aperture + mirror

    def graphics_pixels(self, machine):
        """Return RGBI indices from the visible standard 640x200 mode."""
        assert self.mode & 0x1A == 0x1A and self.crt[1] == 40 and self.crt[6] == 100
        vram = machine.mem_read(APERTURE, APERTURE_BYTES)
        start = ((self.crt[12] << 8) | self.crt[13]) * 2
        foreground = self.color & 15
        pixels = bytearray()
        for row in range(200):
            bank = (row & 1) * 0x2000
            offset = start + (row // 2) * 80
            for column in range(80):
                byte = vram[bank + ((offset + column) & 0x1FFF)]
                pixels.extend(foreground if byte & mask else 0 for mask in (128, 64, 32, 16, 8, 4, 2, 1))
        return bytes(pixels)

    def status(self):
        """Derive functional status from programmed CRTC geometry and test time."""
        now_ns = retired_ns(self.retired()) if self.clock_ns is None else self.clock_ns()
        clocks_per_char = 8 if self.mode & 1 else 16
        line_chars = self.crt[0] + 1
        row_lines = (self.crt[9] & 31) + 1
        frame_lines = (self.crt[4] + 1) * row_lines + self.crt[5]
        char_time = now_ns * 14_318_180 // (1_000_000_000 * clocks_per_char)
        line, column = divmod(char_time, line_chars)
        line %= frame_lines
        blank = column >= min(self.crt[1], line_chars - 1) or line >= self.crt[6] * row_lines
        retrace = self.crt[7] * row_lines <= line < self.crt[7] * row_lines + 16
        return 4 | int(blank) | (2 if self.light_pen else 0) | (8 if retrace else 0)

    def read(self, port, size):
        assert size == 1 and port in CGA_PORTS, (port, size)
        if port < 0x3D8:
            value = self.crt[self.crt_index] if port & 1 else self.crt_index
        elif port == 0x3DA:
            value = self.status()
        else:
            self.light_pen_strobe(port)
            value = 255
        self.record('IN', port, value)
        return value

    def write(self, port, size, value):
        assert size == 1 and port in CGA_PORTS and 0 <= value <= 255, (port, size, value)
        if port < 0x3D8 and not port & 1:
            self.crt_index = value & 31
        elif port < 0x3D8 and self.crt_index < len(CRTC_MASKS):
            self.crt[self.crt_index] = value & CRTC_MASKS[self.crt_index]
        elif port == 0x3D8:
            self.mode = value
        elif port == 0x3D9:
            self.color = value
        else:
            self.light_pen_strobe(port)
        self.record('OUT', port, value)

    def light_pen_strobe(self, port):
        if port == 0x3DB:
            self.light_pen = False
        elif port == 0x3DC:
            self.light_pen = True

    def record(self, direction, port, value):
        if self.access_observer is not None:
            self.access_observer(direction, port, 1, value)
        if len(self.events) < 4096:
            self.events.append([direction, port, value])
