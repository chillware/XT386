"""Exercise port 64h reset pulses by observing which real boot sector executes."""
import argparse
import json
from pathlib import Path

from v2_harness import run


def boot_sector(code):
    assert len(code) < 510
    return bytes(code).ljust(510, b"\0") + b"\x55\xaa"


def run_case(executable, name, output, expected, rom=None):
    # Read sector two into 0000:8000 and replace sector one with it. The
    # running sector remains at 0000:7c00 until the controller resets the CPU.
    program = bytearray.fromhex(
        "fa 31c0 8ec0 bb0080 ba8000 b90200 b80102 cd13"
    )
    read_carry = len(program)
    program.extend(b"\x72\x00")
    program.extend(bytes.fromhex("b90100 b80103 cd13"))
    write_carry = len(program)
    program.extend(b"\x72\x00")
    if name == "protected-32":
        # Enter a flat D=1 code segment before the exact Windows OUT.
        program.extend(bytes.fromhex("0f0116 387d 0f20c0 0c01 0f22c0"))
        entry = 0x7c00 + len(program) + 5
        program.extend(b"\xea" + entry.to_bytes(2, "little") + b"\x08\x00")
    program.extend(output)
    if name == "keyboard-data-port":
        program.extend(bytes.fromhex("e460 3cfe 7504"))  # RESEND on idle keyboard or fall into error
    program.extend(bytes.fromhex("b8adde f4"))  # fall-through
    failure = len(program)
    program.extend(bytes.fromhex("b8ad0b f4"))  # INT 13h error
    for branch in (read_carry, write_carry):
        program[branch + 1] = failure - branch - 2

    if name == "protected-32":
        program.extend(bytes(0x138 - len(program)))
        program.extend(bytes.fromhex("0f00 407d0000 0000"))  # GDTR, then alignment
        program.extend(bytes(8) + bytes.fromhex("ffff 000000 9a cf 00"))
    if name == "string-byte":
        program.extend(bytes(0x150 - len(program)))
        program.append(0xfe)
    replacement = boot_sector(bytes.fromhex("fa b8efbe f4"))
    disk = (boot_sector(program) + replacement).ljust(1024 * 1024, b"\0")
    result = run(executable, bytes(737280), command_tail=b"", host_clock=lambda: 0,
                 seconds=30, native_guard=8000000,
                 extra_files={**({r"C:\TOOLS\GLABIOS.ROM": rom} if rom else {}),
                              "XT386.CFG": b"HDD0=FIXED.IMG\r\n", "FIXED.IMG": disk},
                 writable_files=("FIXED.IMG",))
    io = result["file_io"]["FIXED.IMG"]
    ax = result["state"]["registers"][0] & 0xffff
    row = dict(name=name, stop=result["stop"], exit=result["exit_code"], AX=ax,
               read=io["read"], write=io["write"])
    assert result["native_completed"] and result["INT24_restored"] and result["INT09_restored"], row
    assert not result["handles"] and not result["allocations"] and not result["scratch_exists"], row
    assert io["write"] == 512 and result["extra_files"]["FIXED.IMG"] == replacement + disk[512:], row
    if expected == "reset":
        assert (row["stop"], row["exit"], ax, io["read"]) == (1, 0, 0xbeef, 1536), row
        assert result["state"]["retired"] == 3 and result["state"]["registers"][2] == 0x80, row
    elif expected == "continue":
        assert (row["stop"], row["exit"], ax, io["read"]) == (1, 0, 0xdead, 1024), row
    else:
        assert (row["stop"], row["exit"], io["read"]) == (2, 2, 1024), row
    return row


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--exe", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--rom", type=Path)
    args = p.parse_args()
    rom = args.rom.read_bytes() if args.rom else None
    args.out.mkdir(parents=True, exist_ok=False)
    exe = args.exe.read_bytes()
    cases = [(f"pulse-{value:02x}", bytes((0xb0, value, 0xe6, 0x64)), "reset")
             for value in range(0xf0, 0x100, 2)]
    cases.extend([
        ("protected-32", bytes.fromhex("b0fe e664"), "reset"),
        ("string-byte", bytes.fromhex("ba6400 be507d 6e"), "reset"),
        ("dx-out", bytes.fromhex("ba6400 b0fe ee"), "reset"),
        ("unread-response", bytes.fromhex("b020 e664 b0fe e664"), "reset"),
        ("no-pulses", bytes.fromhex("b0ff e664"), "continue"),
        ("a20-only-pulse", bytes.fromhex("b0fd e664"), "frontier"),
        ("keyboard-data-port", bytes.fromhex("b0fe e660"), "continue"),
    ])
    rows = [run_case(exe, *case, rom=rom) for case in cases]
    (args.out / "result.json").write_text(json.dumps(rows, indent=2) + "\n")
    print(f"PASS {len(rows)} keyboard-controller reset and neighboring port cases")


if __name__ == "__main__":
    main()

