"""Cold literal flat-CS32 LOOP-family counts, targets and unchanged flags."""

import argparse
import struct
import subprocess
from pathlib import Path

from unicorn import UC_HOOK_CODE

from build_v2 import layout
from common import ROOT
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_code_map import code_symbols
from v2_harness import run


# Encoding, initial ECX, CMP result zero, final ECX, branch taken.
CASES = (
    ("loop-low", "e2", 2, False, 1, True),
    ("loop-ends", "e2", 1, True, 0, False),
    ("loop-high", "e2", 0x10000, False, 0xffff, True),
    ("loop-wrap", "e2", 0, True, 0xffffffff, True),
    ("loopne-yes", "e0", 2, False, 1, True),
    ("loopne-no", "e0", 2, True, 1, False),
    ("loope-yes", "e1", 2, True, 1, True),
    ("loope-no", "e1", 2, False, 1, False),
    ("loope-zero", "e1", 1, True, 0, False),
    ("jecxz-zero", "e3", 0, False, 0, True),
    ("jecxz-high", "e3", 0x10000, True, 0x10000, False),
    ("jcxz-prefix", "67e3", 0x10000, False, 0x10000, True),
    ("loop-cx-prefix", "67e2", 0x10001, False, 0x10000, False),
    ("loop-next-page", "e2", 2, True, 1, True, 0x7fbc, 0x8002),
    ("loop-split-instruction", "e2", 2, False, 1, True, 0x7fff, 0x8010),
)


def test_case(out, exe, rom, symbols, case, require_fast):
    name, encoding, initial_count, zero, final_count, taken, *address = case
    cmp_operand = "eax" if zero else "1"
    opcode = ",".join(str(byte) for byte in bytes.fromhex(encoding))
    instruction = f"db {opcode}\n    db taken-($+1)\n    hlt"
    changed_ram = {}
    if address:
        origin, target = address
        displacement = target - (origin + 2)
        branch = int(encoding, 16) | displacement << 8
        instruction = (f"mov word [{origin}],{branch}\n"
                       f"    mov byte [{origin + 2}],0f4h\n"
                       f"    mov byte [{target}],0f4h\n"
                       f"    jmp {origin}")
        changed_ram = {origin: struct.pack("<HB", branch, 0xf4), target: b"\xf4"}
    source = f"""cpu 386
bits 16
org 7c00h
    cli
    lgdt [gdt_ptr]
    mov eax,11h
    mov cr0,eax
    jmp dword 8:entry
bits 32
entry:
    mov ax,16
    mov ss,ax
    mov esp,17000h
    mov eax,3
    mov ecx,{initial_count}
    cmp eax,{cmp_operand}
    stc
    std
    {instruction}
fallthrough_end:
taken:
    hlt
taken_end:
align 8
gdt: dq 0
db 0ffh,0ffh,0,0,0,09ah,0cfh,0
db 0ffh,0ffh,0,0,0,092h,0cfh,0
gdt_ptr: dw 23
dd gdt
db 'LOOP-LIT'
dw fallthrough_end,taken_end,gdt
times 510-($-$$) db 0
dw 0aa55h
"""
    asm, sector_file = out / f"{name}.asm", out / f"{name}.sector"
    asm.write_text(source, encoding="ascii")
    subprocess.run([str(ROOT / "tools/nasm-2.16.03/nasm.exe"), "-f", "bin",
                    str(asm), "-o", str(sector_file)], check=True, timeout=10)
    sector = sector_file.read_bytes()
    fallthrough_end, taken_end, gdt = struct.unpack_from("<3H", sector, sector.index(b"LOOP-LIT") + 8)
    if address:
        fallthrough_end, taken_end = origin + 3, target + 1
    expected = literal([3, final_count, 0, 0, 0x17000, 0, 0, 0],
                       flags=0x447 if zero else 0x403,
                       ip=taken_end if taken else fallthrough_end, retired=19 if address else 15)
    expected.update(segments=[0, 8, 16, 0, 0, 0],
                    limits=[0xffff, 0xffffffff, 0xffffffff, 0xffff, 0xffff, 0xffff],
                    attributes=[1, 0xc1, 0xc1, 1, 1, 1], cr0=0x11,
                    tables=[[23, gdt], [0x3ff, 0]])
    cold = owned_removable_firmware(initial(sector, rom, 18))
    ram = bytearray(cold)
    ram[gdt + 13] = 0x9b
    ram[gdt + 21] = 0x93
    for offset, data in changed_ram.items():
        ram[offset:offset + len(data)] = data
    fast_path = symbols.get("v2_flat32_loop")
    hits = []

    def observe(machine, *_):
        if fast_path:
            address = 0x10100 + fast_path["PC"]
            machine.hook_add(UC_HOOK_CODE, lambda *_: hits.append(True), begin=address, end=address)

    actual = run(exe, sector.ljust(1474560, b"\0"), initial_RAM=cold, host_clock=lambda: 0,
                 seconds=5, native_guard=10000000, observer=observe, observer_points=("start",))
    assert actual["state"] == expected, (name, actual["state"], expected)
    assert actual["effective_RAM"] == ram, name
    assert actual["native_completed"] and actual["stop"] == 1 and actual["exit_code"] == 0, name
    assert not (actual["handles"] or actual["allocations"] or actual["scratch_exists"]), name
    assert actual["INT09_restored"] and actual["INT24_restored"] and actual["input_unchanged"], name
    if require_fast:
        checked = encoding.startswith("67") or name == "loop-split-instruction"
        assert len(hits) == (0 if checked else 1), (name, hits)
    print(f"PASS {name}, fast entries {len(hits)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("exe", "rom", "out"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--require-fast", action="store_true")
    parser.add_argument("--only", nargs="+", choices=[case[0] for case in CASES])
    args = parser.parse_args()
    args.out.mkdir()
    exe, rom = args.exe.read_bytes(), args.rom.read_bytes()
    symbols = code_symbols(args.exe.with_name("native.map").read_text(), layout(exe[32:]))
    for case in CASES:
        if args.only is None or case[0] in args.only:
            test_case(args.out, exe, rom, symbols, case, args.require_fast)


if __name__ == "__main__":
    main()
