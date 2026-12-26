"""Cold literal bank-boundary contents and DOS transport failure controls."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from common import ROOT
from build_v2 import layout
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


BOOT = """cpu 386
bits 16
org 7c00h
cli
mov al,2
out 92h,al
lgdt [gdtr]
mov eax,11h
mov cr0,eax
jmp dword 8:pm
bits 32
pm:
mov ax,10h
mov ds,ax
mov edi,100000h
store:
mov [edi],edi
add edi,1000h
cmp edi,800000h
jb store
mov edi,100000h
verify:
cmp [edi],edi
jne broken
add edi,1000h
cmp edi,800000h
jb verify
mov ebx,42414e4bh
hlt
broken:
mov ebx,4641494ch
hlt
align 8,db 0
gdt: dq 0,00cf9a000000ffffh,00cf92000000ffffh
gdtr: dw 23
dd gdt
times 510-($-$$) db 0
dw 0aa55h
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after", "rom", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir()
    asm, binary = (args.out / name for name in ("boot.asm", "boot.bin"))
    asm.write_text(BOOT, encoding="ascii")
    subprocess.run([ROOT/"tools/nasm-2.16.03/nasm.exe", "-f", "bin", "-o", binary, asm],
                   cwd=ROOT, check=True, timeout=8)
    sector=binary.read_bytes()
    cold=owned_removable_firmware(initial(sector,args.rom.read_bytes(),18))
    image=sector.ljust(1474560,b"\0")
    before,after=(exe.read_bytes() for exe in (args.before,args.after))
    bank_count=layout(after[32:]).get("backing_banks",8)
    if bank_count==64:
        assert before.count(b"V2BK0001")==1 and after.count(b"V2BK0002")==1
    else:
        assert b"V2BK0001" not in before and after.count(b"V2BK0001")==1
    names=tuple(f"XT386.${i:02X}" for i in range(bank_count))
    part_bytes=8388608//bank_count
    hashes=lambda raw: hashlib.sha256(raw).hexdigest()
    report=dict(BEFORE_SHA256=hashes(before),AFTER_SHA256=hashes(after),cases=[])

    def save():
        (args.out/"result.json").write_text(json.dumps(report,indent=2)+"\n",encoding="ascii")

    def execute(binary, **options):
        options.setdefault("extra_files",{})
        return run(binary,image,initial_RAM=cold,host_clock=lambda:0,
                   seconds=30,native_guard=36000000,**options)

    def tracked(name,got):
        report["cases"].append(dict(name=name,passes=False,state=got["state"],
            stop=got["stop"],native_error=got["native_error"],exit_code=got["exit_code"],
            report=got["report"],
            memory_counters=got["memory_counters"],
            file_failures=got["file_failures"],provider_failures=got["provider_failures"],
            live=got["handles"],parts=got.get("backing_part_lengths"),
            effective_SHA256=hashes(got["effective_RAM"]),scratch_SHA256=hashes(got["scratch"]) if got["scratch"] else None))
        save()

    def pass_case():
        report["cases"][-1]["passes"]=True
        print("PASS",report["cases"][-1]["name"],flush=True)
        save()

    def clean(got):
        assert got["native_completed"] and got["input_unchanged"] and got["INT24_restored"]
        assert not got["handles"] and not got["allocations"] and not got["scratch_exists"]

    def equal(old,got):
        for name in ("state","effective_RAM","scratch","paging","pending","ISR","shadow",
                     "provider_failures","native_error","stop","exit_code"):
            assert got[name]==old[name],name

    old=execute(before)
    new=execute(after)
    tracked("full physical bank span",new)
    clean(new)
    equal(old,new)
    assert new["stop"]==1 and new["exit_code"]==0
    assert new["state"]["registers"][3]==0x42414e4b
    clean_state=new["state"]
    clean_ram_hash=hashes(new["effective_RAM"])
    assert new["memory_counters"]["backing_fills"]>1024
    # Firmware, the GDT accessed bits and other low-page writes may spill too.
    assert new["memory_counters"]==old["memory_counters"]
    assert new["memory_counters"]["dirty_spills"]>=1792
    for address in range(0x100000,0x800000,4096):
        assert new["effective_RAM"][address:address+4096]==struct.pack("<I",address)+bytes(4092)
        assert new["scratch"][address:address+4096]==struct.pack("<I",address)+bytes(4092)
    pass_case()

    for operation, error in (("read",None),("write",5)):
        fault=dict(operation=operation,position=0x200000,partial=17,error=error)
        old=execute(before,fail=fault)
        new=execute(after,fail=fault)
        tracked(operation+" partial transfer at bank boundary",new)
        clean(new)
        equal(old,new)
        assert new["exit_code"]==1 and new["stop"]==3 and new["provider_failures"][0]["actual_partial_bytes"]==17
        assert new["provider_failures"][0]["position"]==0x200000
        pass_case()

    collision=execute(after,fail="collision")
    tracked("last bank collides with foreign file",collision)
    clean(collision)
    assert collision["exit_code"]==0 and collision["foreign_file"]==b"FOREIGN_UNTOUCHED"
    assert collision["state"]==clean_state and hashes(collision["effective_RAM"])==clean_ram_hash
    assert collision["backing_part_lengths"]=={n.replace("XT386","XT387"):part_bytes for n in names}
    pass_case()

    # A complete disk image may have the default scratch filename, and a
    # second namespace can already belong to another invocation.
    existing={names[-1]:image, "XT387.$00":b"previous session"}
    preserved=execute(after,extra_files=existing)
    tracked("two occupied bank sets preserve the entire original disk",preserved)
    clean(preserved)
    assert preserved["exit_code"]==0 and preserved["extra_files"]==existing
    assert all(preserved["readonly_files_unchanged"].values())
    assert preserved["state"]==clean_state and hashes(preserved["effective_RAM"])==clean_ram_hash
    assert set(preserved["backing_part_lengths"])=={n.replace("XT386","XT388") for n in names}
    pass_case()

    for operation,error,partial,want in (("create",4,None,4),("write",None,0,0xff01)):
        got=execute(after,file_fail=dict(name="XT386.$03",operation=operation,call=1,error=error,partial=partial))
        tracked("bank three "+operation+" failure",got)
        clean(got)
        assert got["exit_code"]!=0 and f"DOSERR={want:04X}" in got["report"] and len(got["file_failures"])==1
        pass_case()

    got=execute(after,file_fail=dict(name="XT386.$03",operation="close",call=1,error=6,partial=None))
    tracked("one failed close leaves only the original handle",got)
    assert got["native_completed"] and len(got["file_failures"])==1
    assert list(got["handles"].values())==["XT386.$03"]
    assert got["scratch_exists"] and not got["allocations"] and got["INT24_restored"]
    assert got["exit_code"]!=0 and "CLEANUPERR=0006" in got["report"]
    pass_case()
    if bank_count==64:
        got=execute(after,fail="handle-resize")
        tracked("JFT resize failure before any scratch ownership",got)
        clean(got)
        assert got["exit_code"]!=0 and "DOSERR=0008" in got["report"]
        assert not any(got["backing_part_lengths"].values())
        pass_case()
    report["complete"]=True
    save()


if __name__=="__main__":
    main()
