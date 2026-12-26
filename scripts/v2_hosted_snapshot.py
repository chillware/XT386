"""Private debugging snapshots for the hosted XT386 test fixture.

The archive contains a Unicorn CPU context, native RAM (including the product
and its resident frames), mutable DOS files, and explicit fixture state. It
belongs to the exact pinned build and workload. Restored runs are debugging
only and may never be counted as cold acceptance runs.
"""

import ctypes
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import pickle
import re
import shutil
from zipfile import ZIP_STORED, ZipFile

from unicorn import uc_version


RAM_BYTES = 1024 * 1024
PAYLOAD_LIMIT = 128 * 1024**2


class _PrimitiveState(pickle.Unpickler):
    """Fixture state consists only of primitive values and containers."""

    def find_class(self, module, name):
        raise pickle.UnpicklingError(f"Unexpected snapshot object {module}.{name}")

    def persistent_load(self, identifier):
        raise pickle.UnpicklingError(f"Unexpected external snapshot reference {identifier!r}")


class HostedSnapshots:
    def __init__(self, directory, *, resume=None, save_driver=None, load_driver=None,
                 large_disk=False):
        self.directory = Path(directory)
        self.resume = Path(resume) if resume is not None else None
        self.save_driver = save_driver
        self.load_driver = load_driver
        self.schedule = None
        self.capture = None
        if type(large_disk) is not bool:
            raise ValueError("Invalid large-disk snapshot option")
        self.payload_limit = 160 * 1024**2 if large_disk else PAYLOAD_LIMIT
        if (save_driver is None) != (load_driver is None):
            raise ValueError("The fixture driver needs both save and restore callbacks")

    def request(self, name):
        """Save before the next safe native instruction, after the current API hook."""
        if not re.fullmatch(r"[a-z0-9-]{1,48}", name):
            raise ValueError("Invalid snapshot name")
        if self.schedule is None:
            raise RuntimeError("Snapshot request outside the hosted run")
        self.schedule(name)

    def write(self, name, machine, pc, retired, identity, fixture, files, exact_retired=None):
        if not re.fullmatch(r"[a-z0-9-]{1,48}", name):
            raise ValueError("Invalid snapshot name")
        context = machine.context_save()
        driver = self.save_driver() if self.save_driver is not None else None
        payload = {
            "context.bin": bytes(context),
            "ram.bin": bytes(machine.mem_read(0, RAM_BYTES)),
            "fixture.bin": pickle.dumps((fixture, driver), protocol=5),
        }
        file_names = sorted(files)
        payload.update({f"file-{i}.bin": bytes(files[name]) for i, name in enumerate(file_names)})
        size = sum(map(len, payload.values()))
        if size > self.payload_limit:
            raise ValueError("Hosted snapshot payload exceeds the approved fixture size")
        if shutil.disk_usage(self.directory).free <= 20 * 1024**3 + size + 65536:
            raise OSError("Hosted snapshot does not fit above the free-space reserve")
        manifest = dict(version=1, engine=list(uc_version()), identity=identity,
                        native_pc=pc, published_retired=retired, exact_retired=exact_retired, files=file_names,
                        members={key: [len(data), sha256(data).hexdigest()]
                                 for key, data in payload.items()})
        destination = self.directory / f"{name}.xtstate"
        with ZipFile(destination, "x", compression=ZIP_STORED) as out:
            for key, data in payload.items():
                out.writestr(key, data)
            out.writestr("manifest.json", json.dumps(manifest, sort_keys=True))
        return manifest

    def load(self, machine, identity):
        with ZipFile(self.resume) as source:
            names = source.namelist()
            if len(names) != len(set(names)) or source.getinfo("manifest.json").file_size > 65536:
                raise ValueError("Invalid hosted snapshot index")
            manifest = json.loads(source.read("manifest.json"))
            if (manifest["version"] != 1 or manifest["engine"] != list(uc_version())
                    or manifest["identity"] != identity):
                raise ValueError("Snapshot does not match the pinned kernel, fixture and inputs")
            file_names = manifest["files"]
            backing_banks = identity.get("backing_banks", 8)
            if backing_banks not in (8, 64):
                raise ValueError("Invalid snapshot backing layout")
            if len(file_names) > backing_banks+2 or len(file_names) != len(set(file_names)):
                raise ValueError("Invalid fixture file index")
            expected = {"context.bin", "ram.bin", "fixture.bin"}
            expected.update(f"file-{i}.bin" for i in range(len(file_names)))
            if set(names) != expected | {"manifest.json"} or set(manifest["members"]) != expected:
                raise ValueError("Unexpected snapshot members")
            if sum(source.getinfo(key).file_size for key in expected) > self.payload_limit:
                raise ValueError("Hosted snapshot exceeds the fixture size limit")
            payload = {key: source.read(key) for key in expected}
            if any([len(data), sha256(data).hexdigest()] != manifest["members"][key]
                   for key, data in payload.items()):
                raise ValueError("Hosted snapshot byte identity changed")
        context = machine.context_save()
        pc = manifest["native_pc"]
        if len(payload["ram.bin"]) != RAM_BYTES or len(payload["context.bin"]) != context.size:
            raise ValueError("Snapshot machine dimensions changed")
        if type(pc) is not int or not 0 < pc < 0xfffff:
            raise ValueError("Invalid native snapshot resume address")
        fixture_state, driver_state = _PrimitiveState(BytesIO(payload["fixture.bin"])).load()
        if self.load_driver is None and driver_state is not None:
            raise ValueError("Snapshot requires the original stateful input driver")
        files = {name: payload[f"file-{i}.bin"] for i, name in enumerate(file_names)}
        machine.mem_write(0, payload["ram.bin"])
        ctypes.memmove(context.context, payload["context.bin"], context.size)
        machine.context_restore(context)
        machine.ctl_flush_tb()
        if self.load_driver is not None:
            self.load_driver(driver_state)
        return pc, fixture_state, files
