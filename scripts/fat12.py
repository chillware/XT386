"""Bounded FAT12 floppy-image editor. No raw devices or sector I/O APIs.

Only in-memory bytearrays are modified; callers create a new regular file.
Root-directory, 8.3 files only. Intentionally rejects hard disks and FAT16/32.
"""
import struct


class Fat12:
    def __init__(self, data):
        self.data = bytearray(data)
        if len(data) not in (360 * 1024, 720 * 1024, 1200 * 1024, 1440 * 1024):
            raise ValueError("Only standard FAT12 floppy images are accepted")
        self.bps = struct.unpack_from("<H", data, 11)[0]
        self.spc = data[13]
        self.reserved = struct.unpack_from("<H", data, 14)[0]
        self.nfats = data[16]
        self.entries = struct.unpack_from("<H", data, 17)[0]
        total = struct.unpack_from("<H", data, 19)[0]
        self.spf = struct.unpack_from("<H", data, 22)[0]
        if (self.bps != 512 or self.spc not in (1, 2, 4, 8) or not self.reserved
                or self.nfats != 2 or not self.spf or not self.entries
                or total * self.bps != len(data) or data[510:512] != b"\x55\xaa"):
            raise ValueError("Invalid/unsupported floppy BPB")
        self.root = (self.reserved + self.nfats * self.spf) * self.bps
        self.first_data = self.root + ((self.entries * 32 + 511) // 512) * 512
        self.cluster_size = self.spc * self.bps
        self.cluster_count = (len(data) - self.first_data) // self.cluster_size
        if not 1 <= self.cluster_count < 4085:
            raise ValueError("Not FAT12")
        self.fat = self.reserved * self.bps
        size = self.spf * self.bps
        if data[self.fat:self.fat+size] != data[self.fat+size:self.fat+2*size]:
            raise ValueError("FAT copies disagree")

    def get(self, cluster):
        offset = self.fat + cluster * 3 // 2
        word = int.from_bytes(self.data[offset:offset+2], "little")
        return (word >> 4 if cluster & 1 else word) & 0xfff

    def set(self, cluster, value):
        for copy in range(self.nfats):
            offset = self.fat + copy * self.spf * self.bps + cluster * 3 // 2
            word = int.from_bytes(self.data[offset:offset+2], "little")
            word = ((word & 15) | value << 4) if cluster & 1 else ((word & 0xf000) | value)
            self.data[offset:offset+2] = word.to_bytes(2, "little")

    def chain(self, cluster):
        seen = set()
        while 2 <= cluster < 0xff8:
            if cluster in seen or cluster >= self.cluster_count + 2:
                raise ValueError("Invalid FAT chain")
            seen.add(cluster)
            yield cluster
            cluster = self.get(cluster)
        if cluster < 0xff8 and seen:
            raise ValueError("Unterminated FAT chain")

    @staticmethod
    def name83(name):
        fields = name.upper().split(".")
        if len(fields) > 2 or not 1 <= len(fields[0]) <= 8 or (len(fields) == 2 and len(fields[1]) > 3):
            raise ValueError("Expected 8.3 filename")
        return (fields[0].ljust(8) + (fields[1] if len(fields) == 2 else "").ljust(3)).encode("ascii")

    def directory(self):
        for offset in range(self.root, self.root + self.entries * 32, 32):
            if self.data[offset] == 0:
                return
            if self.data[offset] != 0xe5 and self.data[offset+11] != 0x0f:
                yield offset, bytes(self.data[offset:offset+11])

    def read(self, name):
        key = self.name83(name)
        for offset, entry in self.directory():
            if entry == key:
                cluster = struct.unpack_from("<H", self.data, offset + 26)[0]
                size = struct.unpack_from("<I", self.data, offset + 28)[0]
                chunks = []
                for c in self.chain(cluster):
                    start = self.first_data + (c - 2) * self.cluster_size
                    chunks.append(self.data[start:start+self.cluster_size])
                result = bytes(b"".join(chunks)[:size])
                if len(result) != size:
                    raise ValueError("Truncated file")
                return result
        raise FileNotFoundError(name)

    def write(self, name, content):
        key = self.name83(name)
        offset = next((o for o, n in self.directory() if n == key), None)
        if offset is not None:
            if self.data[offset+11] & 0x18:
                raise ValueError("Cannot replace directories or volume labels")
            for c in list(self.chain(struct.unpack_from("<H", self.data, offset+26)[0])):
                self.set(c, 0)
        else:
            offset = next((o for o in range(self.root, self.root+self.entries*32, 32)
                           if self.data[o] in (0, 0xe5)), None)
        if offset is None:
            raise ValueError("Root directory full")
        needed = (len(content) + self.cluster_size - 1) // self.cluster_size
        free = [c for c in range(2, self.cluster_count+2) if self.get(c) == 0][:needed]
        if len(free) != needed:
            raise ValueError("Floppy full")
        for i, cluster in enumerate(free):
            self.set(cluster, free[i+1] if i+1 < len(free) else 0xfff)
            start = self.first_data + (cluster-2) * self.cluster_size
            self.data[start:start+self.cluster_size] = content[i*self.cluster_size:(i+1)*self.cluster_size].ljust(self.cluster_size, b"\0")
        entry = bytearray(32)
        entry[:11] = key
        entry[11] = 0x20
        struct.pack_into("<H", entry, 26, free[0] if free else 0)
        struct.pack_into("<I", entry, 28, len(content))
        self.data[offset:offset+32] = entry

    def remove(self, name):
        """Unlink only this in-memory owned image's ordinary root file."""
        key = self.name83(name)
        offset = next((o for o, n in self.directory() if n == key), None)
        if offset is None:
            raise FileNotFoundError(name)
        if self.data[offset+11] & 0x18:
            raise ValueError("Cannot remove directories or volume labels")
        # Validate the complete chain before changing either FAT or the entry.
        chain = list(self.chain(struct.unpack_from("<H", self.data, offset+26)[0]))
        for cluster in chain:
            self.set(cluster, 0)
        self.data[offset] = 0xe5
