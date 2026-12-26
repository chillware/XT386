"""Round-trip the real hosted executor at a count and a pending keyboard reply."""

import argparse
from hashlib import sha256
import json
from mmap import mmap
from pathlib import Path
import subprocess
import time

from common import ROOT
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from v2_hosted_snapshot import HostedSnapshots
from v2_vga_ports_fixture import VgaPorts, ibm_vga_options


def main():
    started = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("out", "exe", "rom", "vga"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--menu-disk",action="store_true")
    parser.add_argument("--restore-only",type=Path)
    parser.add_argument("--exact-fast",action="store_true")
    args = parser.parse_args()
    args.out.mkdir()
    source = (ROOT / "src/guest/vga_graphics_exit.asm").read_text()
    check = """    xor ah,ah
    int 16h
    cmp ax,1c0dh
    jne bad
"""
    if args.menu_disk:
        check = """    xor ax,ax
    mov es,ax
    mov bx,9000h
    mov word [es:bx],0beefh
    mov ax,0301h
    mov cx,2
    mov dx,80h
    int 13h
    jc bad
    mov cx,2000h
pause_for_menu:
    nop
    loop pause_for_menu
    mov ax,0201h
    mov cx,2
    mov dx,80h
    int 13h
    jc bad
    cmp word [es:bx],0beefh
    jne bad
"""
    if args.exact_fast:
        check = """    mov cx,2000h
fast_interval:
    nop
    loop fast_interval
""" + check
    public_program = args.out / "snapshot.asm"
    public_program.write_text(source.replace("    xor eax,eax", check + "    xor eax,eax", 1))
    boot_file = args.out / "boot.sector"
    if args.restore_only is None:
        subprocess.run([str(ROOT / "tools/nasm-2.16.03/nasm.exe"), "-f", "bin",
                        str(public_program), "-o", str(boot_file)], timeout=10, check=True)
        boot = boot_file.read_bytes()
    else:
        boot = args.restore_only.with_name("boot.sector").read_bytes()
    assert len(boot) == 512 and boot[-2:] == b"\x55\xaa"
    media = boot.ljust(1474560, b"\0")
    exe = args.exe.read_bytes()
    firmware = args.rom.read_bytes()
    vga = args.vga.read_bytes()

    def execute(resume=None,exact=False):
        card = VgaPorts(planar=True, clock_ns=lambda:256*card.retired()*1000000000//1193182)
        options = ibm_vga_options(vga)
        options["host_video_device"] = card
        cold = owned_removable_firmware(initial(boot, firmware, 18))
        offered = []

        def restore_driver(prior):
            offered[:] = prior

        snapshots = HostedSnapshots(args.out, resume=resume,
                                   save_driver=lambda:list(offered), load_driver=restore_driver)

        def keyboard(machine, _layout):
            if args.menu_disk:
                ready=b"1 Insert floppy" in bytes(machine.mem_read(0xb8000,4000))[::2]
            else:
                ready=card.gc[6]&1
            if not offered and ready:
                offered.append(card.retired())
                if resume is None and not exact:
                    snapshots.request("keyboard")
                return [0x011b if args.menu_disk else 0x1c0d]
            return []

        def pit(_machine, _layout):
            return 100*65536+256*card.retired()

        def exact_observer(machine,_pc,_size,metadata,read_backing):
            from v2_code_map import code_symbols,tight_bias_offset
            from v2_sampled_census import install
            map_text=args.exe.with_name("native.map").read_text()
            data=bytearray(cold)
            cover=options["host_video_rom"]
            data[0xc0000:0xc0000+len(cover)]=cover
            state={"_map_text":map_text}
            count=12001
            def at_target(cpu,address,actual):
                snapshots.capture("exact-12001",cpu,address,actual)
            install(machine,metadata,code_symbols(map_text,metadata),tight_bias_offset(exe),
                    data,read_backing,state,lambda:None,started+80,
                    target=count,width=1,period=count+1,offset=count-1,coarse=True,
                    memo_causes=False,snapshot_at_target=at_target)

        def emulation(**extra):
            resumed = []
            if exact:
                extra.update(profile_budget=True,observer=exact_observer,
                             observer_memory=True,observer_points=("start",),retain_incomplete=True)
            if resume is not None:
                def observe_resumed(machine,pc,_size,metadata,read_backing):
                    native_ip = machine.reg_read(UC_X86_REG_CS)*16 + machine.reg_read(UC_X86_REG_IP)
                    assert native_ip == 0x10100+pc
                    resumed.append(card.retired())
                from unicorn.x86_const import UC_X86_REG_CS, UC_X86_REG_IP
                extra.update(observer=observe_resumed,observer_memory=True,observer_points=("resume",))
            result = run(exe, media, initial_RAM=cold, host_pit_clock=pit, keyboard_policy=keyboard,
                         debug_snapshots=snapshots, snapshot_retired=7 if resume is None and not exact else None,
                         host_video_snapshot=True, seconds=min(30, 80-(time.monotonic()-started)),
                         native_guard=100000000, **options, **extra)
            if resume is not None:
                assert len(resumed)==1 and resumed[0]>0
            return result
        if args.menu_disk:
            name="cold" if resume is None else resume.stem
            with (args.out / f"{name}.hdd").open("x+b") as file:
                file.write(boot.ljust(65536,b"\0"))
                file.flush()
                with mmap(file.fileno(),0) as disk:
                    result = emulation(
                        command_tail=b"",profile_budget=True,full_install=True,
                        observer=lambda *_:None,observer_points=("start",),
                        extra_files={"XT386.CFG":b"RAM_MB=8\r\nHDD0=FIXED.IMG\r\n","FIXED.IMG":disk},
                        writable_files=("FIXED.IMG",),creatable_files=("XT386.UI$",),
                        outer_irq9_packets=((40,1,12),))
        else:
            result = emulation()
        return result, bytes(card.vram), offered

    fields = ("state", "system", "effective_RAM", "scratch", "screen", "report",
              "PIC8259", "pending", "ISR", "shadow", "file_io", "extra_files", "handles", "allocations",
              "stop", "exit_code", "native_completed")

    def fingerprints(result, planes, keys):
        def bytes_record(value):
            assert isinstance(value,(bytes,bytearray))
            return [len(value),sha256(value).hexdigest()]
        return {key:sha256(json.dumps(value,sort_keys=True,default=bytes_record).encode()).hexdigest()
                for key,value in dict(VGA=planes,keys=keys,**{k:result.get(k)for k in fields}).items()}

    if args.restore_only is not None:
        baseline=json.loads(args.restore_only.with_name("result.json").read_text(encoding="utf-8"))
        assert baseline["complete"]
        observed=execute(args.restore_only)
        differing=[key for key,value in fingerprints(*observed).items() if value!=baseline["fingerprints"][key]]
        (args.out/"result.json").write_text(json.dumps(dict(complete=not differing,differences=differing),indent=2)+"\n")
        assert observed[0]["restored_debug_snapshot"] and not differing
        print("PASS restart in a separate process from the hosted snapshot")
        return

    baseline, planes, keys = execute()
    report = dict(complete=False, exe=sha256(exe).hexdigest(), media=sha256(media).hexdigest(),
                  saved=baseline["debug_snapshots"], baseline_stop=baseline["stop"],
                  count=baseline["state"]["retired"], keys=keys, restores=[],
                  fingerprints=fingerprints(baseline,planes,keys))

    def publish():
        (args.out / "result.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")

    publish()
    assert baseline["native_completed"] and baseline["exit_code"] == 0 and baseline["stop"] == 1
    assert baseline["state"]["registers"][0] == 0xbeef and keys
    if args.menu_disk:
        assert baseline["extra_files"]["FIXED.IMG"][512:514]==b"\xef\xbe"
        assert baseline["file_io"]["XT386.UI$"]["write"]==baseline["file_io"]["XT386.UI$"]["read"]==262144
    assert {entry["name"] for entry in report["saved"]} == {"retired-7","keyboard"}
    assert next(entry for entry in report["saved"] if entry["name"]=="retired-7")["published_retired"]==7
    for name in ("retired-7","keyboard"):
        actual, actual_planes, actual_keys = execute(args.out / f"{name}.xtstate")
        differences = [field for field in fields if actual.get(field) != baseline.get(field)]
        report["restores"].append(dict(name=name, differences=differences, stopped=actual["stop"],
                                       keys=actual_keys, VGA_equal=actual_planes==planes))
        publish()
        assert not differences and actual_planes==planes and actual_keys==keys
        assert actual["restored_debug_snapshot"]
    if args.exact_fast:
        boundary,_,_=execute(exact=True)
        [saved]=boundary["debug_snapshots"]
        report["exact_fast"]=saved
        publish()
        assert saved["published_retired"]<saved["exact_retired"]==12001 and not boundary["native_completed"]
        assert fingerprints(*execute(args.out/"exact-12001.xtstate"))==report["fingerprints"]
    report["complete"]=True
    publish()
    print("PASS real hosted CPU, all effective RAM/backing, VGA, keyboard reply and cleanup after both restores")


if __name__ == "__main__":
    main()
