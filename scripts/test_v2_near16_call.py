"""Cold near CALL proof with independent final state and RAM expectations."""

import argparse
from pathlib import Path
import struct
import subprocess

from unicorn import UC_HOOK_CODE

from build_v2 import layout
from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_code_map import code_symbols
from v2_harness import run


CASES = (
    ("resident", 0x2210, 0x1f00, "", True),
    ("stack-source-alias", 0x2210, 0x2212, "", True),
    ("code-stack-alias", 0x2210, 0x7d82, "", True),
    ("split-source", 0x1fff, 0x2200, "", False),
    ("split-stack", 0x2210, 0x2001, "", False),
    ("segment-prefix", 0x2210, 0x1f00, "es:", False),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "rom", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--require-fast", action="store_true")
    args = parser.parse_args()
    args.out.mkdir()
    exe = args.exe.read_bytes()
    rom = args.rom.read_bytes()
    symbols = code_symbols(args.exe.with_name("native.map").read_text(), layout(exe[32:]))
    gate = symbols.get("v2_tight_near_memory_commit")
    if args.require_fast:
        assert gate
    for name, operand, sp, prefix, eligible in CASES:
        assembly = f"""
cpu 386
bits 16
org 7c00h
    cli
    mov sp,{sp}
    mov ax,callee
    push ax
    pop bx
    mov [{operand}],ax
    mov ax,[{operand}]
    call word [{prefix}{operand}]
resume:
    hlt
end:
callee:
    mov bx,0beefh
    ret
db 'NEAR16-ORACLE'
dw resume,end,callee
times 510-($-$$) db 0
dw 0aa55h
"""
        asm = args.out / (name + ".asm")
        sector = args.out / (name + ".sector")
        asm.write_text(assembly, encoding="ascii")
        subprocess.run([str(ROOT / "tools/nasm-2.16.03/nasm.exe"), "-f", "bin",
                        str(asm), "-o", str(sector)], check=True, timeout=10)
        code = sector.read_bytes()
        resume, final_ip, callee = struct.unpack_from("<HHH", code, code.index(b"NEAR16-ORACLE") + 13)
        cold = owned_removable_firmware(initial(code, rom, 18))
        ram = bytearray(cold)
        struct.pack_into("<H", ram, operand, callee)
        struct.pack_into("<H", ram, sp - 2, resume)
        expected = literal([callee, 0, 0, 0xbeef, sp, 0, 0, 0], ip=final_ip, retired=11)
        seen = []

        def observe(machine, *_):
            if gate:
                address = 0x10100 + gate["PC"]
                machine.hook_add(UC_HOOK_CODE, lambda *_: seen.append(True), begin=address, end=address)

        actual = run(exe, code.ljust(1474560, b"\0"), initial_RAM=cold, host_clock=lambda: 0,
                     seconds=5, native_guard=10000000, observer=observe, observer_points=("start",))
        assert actual["state"] == expected, (name, actual["state"], expected)
        assert actual["effective_RAM"] == ram, name
        assert actual["stop"] == 1 and actual["exit_code"] == 0 and actual["native_completed"], name
        assert not any(actual[k] for k in ("handles", "allocations", "scratch_exists")), name
        assert actual["INT09_restored"] and actual["INT24_restored"] and actual["input_unchanged"], name
        if args.require_fast:
            assert len(seen) == int(eligible), (name, len(seen), eligible)
        print("PASS", name, "fast commits", len(seen), flush=True)


if __name__ == "__main__":
    main()
