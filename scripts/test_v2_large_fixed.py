"""Cold literal INT 13h tests for a 256 x 16 x 63 fixed disk."""

import argparse
import hashlib
import json
from mmap import mmap
from pathlib import Path
import struct
import time

from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def request(ax, cx, dx, bx):
    return b"".join(bytes((0xB8 + n,)) + struct.pack("<H", value)
                    for n, value in enumerate((ax, cx, dx, bx))) + b"\xcd\x13"


def main():
    started = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "rom", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(exist_ok=False)
    exe, rom = args.exe.read_bytes(), args.rom.read_bytes()
    cfg = b"RAM_MB=8\r\nHDD0=FIXED.IMG\r\n"
    disk = args.out / "fixed.img"
    payload = bytes(((i // 512) * 53 + i * 19 + 11) & 255 for i in range(1024))
    source = 131603968             # C254/H15/S63, then C255/H0/S1
    destination = 132119552        # last two sectors of exactly 126 MiB
    size = 132120576
    with disk.open("xb") as file:
        file.truncate(size)
        file.seek(source)
        file.write(payload)

    report = {"complete": False, "binary_sha256": hashlib.sha256(exe).hexdigest(), "cases": []}
    try:
        for name, calls, registers, flags, retired in (
            ("parameters", request(0x0800, 0, 0x0080, 0x1234),
             [0, 0xff3f, 0x0f01, 0x1234], 2, 19),
            ("capacity", request(0x1500, 0, 0x0080, 0x1234),
             [0x0300, 3, 0xf000, 0x1234], 2, 19),
            ("cross-cylinder-and-end",
             request(0x0202, 0xfe3f, 0x0f80, 0x9000) +
             request(0x0302, 0xff3e, 0x0f80, 0x9000) +
             request(0x0202, 0xff3e, 0x0f80, 0xa000) +
             request(0x0402, 0xff3f, 0x0f80, 0xa000),
             [0x0400, 0xff3f, 0x0f80, 0xa000], 3, 70),
        ):
            code = b"\xfa" + calls + b"\xf4"
            sector = code.ljust(510, b"\0") + b"\x55\xaa"
            floppy = sector + bytes(737280 - 512)
            cold = owned_removable_firmware(initial(sector, rom, 9))
            cold[0x475] = 1
            expected_ram = bytearray(cold)
            expected_ram[0x474] = 4 if flags & 1 else 0
            end = 0x7c00 + len(code)
            struct.pack_into("<6H", expected_ram, 0x7bf4, flags, registers[0], 0, end-1, 0, flags)
            if name == "cross-cylinder-and-end":
                expected_ram[0x9000:0x9400] = payload
                expected_ram[0xa000:0xa400] = payload
            expected = literal(registers + [0x7c00, 0, 0, 0], flags=flags, ip=end, retired=retired)
            assert 0 < 60 - (time.monotonic() - started)
            with disk.open("r+b") as file, mmap(file.fileno(), 0) as mapped:
                receipt = run(exe, floppy, initial_RAM=cold, host_clock=lambda: 0,
                              observer=lambda *_: None, observer_points=("start",),
                              profile_budget=True, full_install=True,
                              extra_files={"XT386.CFG": cfg, "FIXED.IMG": mapped},
                              writable_files=("FIXED.IMG",), native_guard=16000000, seconds=15)
                mapped.flush()
            io = receipt["file_io"]["FIXED.IMG"]
            report["cases"].append(dict(name=name, expected=expected, actual=receipt["state"], io=io))
            assert receipt["state"] == expected, (name, receipt["state"], expected)
            assert receipt["effective_RAM"] == expected_ram and receipt["scratch"] == bytes(8388608)
            assert receipt["native_completed"] and receipt["exit_code"] == 0 and receipt["stop"] == 1
            assert not receipt["handles"] and not receipt["allocations"] and not receipt["scratch_exists"]
            assert receipt["INT09_restored"] and receipt["INT24_restored"] and receipt["input_unchanged"]
            assert receipt["pending"] == receipt["ISR"] == receipt["shadow"] == 0
            transfer = name == "cross-cylinder-and-end"
            assert (io["read"], io["write"], io["commit"]) == ((2048, 1024, 1) if transfer else (0, 0, 0)), io
            with disk.open("rb") as file:
                file.seek(destination-512)
                assert file.read() == bytes(512) + (payload if transfer else bytes(1024))
                file.seek(source)
                assert file.read(1024) == payload
            report["cases"][-1]["pass"] = True
            print(f"PASS {name}", flush=True)
        report["complete"] = True
    finally:
        report["seconds"] = time.monotonic() - started
        (args.out/"result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
