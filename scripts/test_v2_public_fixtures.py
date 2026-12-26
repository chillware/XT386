"""Run the public v2 fixture checks used for a performance keep decision."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import subprocess
import sys
import time

from common import ROOT


def fixture_commands(args):
    """Yield each independently runnable fixture and its exact profile."""
    standalone = ["--exe", args.standard, "--rom", args.rom]
    for name, options in (
        ("ports", []),
        ("v86-bitmap", ["--v86"]),
        ("aperture", ["--aperture"]),
        ("aperture-gc-alias", ["--aperture", "--gc-alias"]),
        ("probe", ["--native-probe"]),
        ("device-unavailable", ["--fixture-boundary"]),
    ):
        yield "vga-" + name, "test_v2_vga_io", [*standalone, *options]

    for name, options in (
        ("rom", []),
        ("rom-mode-family", ["--mode-family"]),
        ("rom-graphics-routing", ["--graphics-routing"]),
        ("rom-continuation", ["--adapter-continuation"]),
        ("rom-palette", ["--palette-entry"]),
    ):
        yield "vga-" + name, "test_v2_vga_rom", [*standalone, *options]

    vga_pair = ["--before", args.checked_vga, "--after", args.standard, "--rom", args.rom]
    for name, options in (
        ("repeat", []), ("repeat-modes", ["--extended-modes"]),
        ("scalar-stores", ["--scalar-stores"]),
    ):
        yield "vga-" + name, "test_v2_vga_repeat", [*vga_pair, *options]

    for name in ("vga_aperture_fixture", "vga_crtc_fixture", "vga_switch_sense",
                 "vga_timebase", "video_fixture"):
        yield name.replace("_", "-"), "test_v2_" + name, None

    for name in ("graphics_latches", "graphics_snapshot", "host_ui"):
        yield "host-abi-" + name.replace("_", "-"), "test_v2_" + name, [
            "--exe", args.standard, "--map", args.standard.with_name("native.map")]

    video = [*standalone, "--reference", args.reference, "--vga", args.vga]
    for name, options in (
        ("exit", []), ("latches", ["--latch-check"]), ("pointer", ["--pointer-read"]),
        ("menu", ["--menu"]), ("menu-stale-snapshot", ["--menu", "--stale-snapshot"]),
        ("menu-shutdown", ["--menu", "--menu-shutdown"]),
        ("menu-refuse-latch", ["--menu-refusal", "latch"]),
        ("menu-refuse-disk", ["--menu-refusal", "disk"]),
    ):
        yield "graphics-" + name, "test_v2_graphics_exit", [*video, *options]

    for name in ("video_status", "menu_integration", "empty_isa"):
        yield name.replace("_", "-"), "test_v2_" + name, standalone
    yield "crtc-both-banks", "test_v2_crtc", [
        "--exe", args.stored_crtc, "--rom", args.rom, "--both-banks", "--removable-firmware", "--cold-int68"]

    for name in ("flat32_group_stack", "protected_segment_reload"):
        yield name.replace("_", "-"), "test_v2_" + name, standalone
    yield "flat32-group-shifts", "test_v2_flat32_group_stack", [*standalone, "--shifts"]
    pair = ["--before", args.reference, "--after", args.standard, "--rom", args.rom]
    yield "flat32-kernel-table", "test_v2_flat32_kernel_memory", [*pair, "--table-forms"]
    yield "flat32-kernel-register-cmp", "test_v2_flat32_kernel_memory", [*pair, "--register-cmp"]

    for profile in ("standard", "single"):
        candidate = ["--exe", getattr(args, profile), "--rom", args.rom]
        yield profile + "-raw-keyboard", "test_v2_raw_keyboard", candidate
        yield profile + "-removable-bios", "test_v2_floppy_media", [*candidate, "--extent-verify", "--cold-int68"]
        yield profile + "-cga-host", "test_v2_cga_host", ["--exe", getattr(args, profile)]
        yield profile + "-cga-open-bus", "test_v2_cga_open_bus", ["--exe", getattr(args, profile)]
        yield profile + "-fixed-chs", "test_v2_fixed_boot", [*candidate, "--explicit-chs"]
        exact = [*candidate, "--checked", args.checked]
        for name in ("real_scalar_limit", "real_segment_memory", "push_memory16", "segment_source_gp"):
            yield profile + "-" + name.replace("_", "-"), "test_v2_" + name, exact


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("standard", "single", "checked", "checked-vga", "reference", "stored-crtc", "rom", "vga", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--deadline-epoch", type=float, required=True)
    args = parser.parse_args()
    deadline = time.monotonic() + args.deadline_epoch - time.time()
    if deadline <= time.monotonic():
        parser.error("The absolute fixture deadline has passed")

    planned = list(fixture_commands(args))
    assert len(planned) == len({name for name, _, _ in planned})
    pins = {path.resolve() for path in (
        args.standard, args.single, args.checked, args.checked_vga, args.reference, args.stored_crtc, args.rom, args.vga,
        *(path.with_name("native.map") for path in (args.standard, args.checked_vga, args.reference)),
        Path(__file__), *(ROOT / "scripts" / (script + ".py") for _, script, _ in planned),
    )}
    hashes = {str(path): digest(path) for path in sorted(pins)}
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=False)
    summary = dict(complete=False, fixtures=len(planned), passed=0,
                   source_pins=hashes, deadline_epoch=args.deadline_epoch, results=[])

    def save():
        (args.out / "result.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    save()
    for name, script, options in planned:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        folder = args.out / name
        argv = [sys.executable, str(ROOT / "scripts" / (script + ".py"))]
        if options is not None:
            argv.extend(map(str, [*options, "--out", folder]))
        row = dict(name=name, fixture=script, status="running")
        summary["results"].append(row)
        save()
        with folder.with_suffix(".stdout").open("xb") as stdout, folder.with_suffix(".stderr").open("xb") as stderr:
            try:
                run = subprocess.run(argv, cwd=ROOT, stdout=stdout, stderr=stderr, timeout=remaining)
                row.update(exit_code=run.returncode, status="pass" if run.returncode == 0 else "fail")
            except subprocess.TimeoutExpired:
                row["status"] = "timed out"
        if row["status"] == "pass":
            summary["passed"] += 1
        save()
        print(f"{row['status']} {name}", flush=True)

    summary["source_bookends"] = all(digest(Path(path)) == value for path, value in hashes.items())
    summary["complete"] = len(summary["results"]) == len(planned)
    save()
    print(f"{summary['passed']}/{len(planned)} public fixture invocations passed", flush=True)
    return int(summary["passed"] != len(planned) or not summary["source_bookends"])


if __name__ == "__main__":
    raise SystemExit(main())
