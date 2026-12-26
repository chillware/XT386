"""Check the release console and diagnostic file independently through outer DOS."""
import argparse
import json
from pathlib import Path

from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ("exe","rom","out"):
        parser.add_argument("--"+arg,type=Path,required=True)
    args=parser.parse_args()
    args.out.mkdir(parents=True,exist_ok=False)
    binary=args.exe.read_bytes()
    rom=args.rom.read_bytes()
    rows=[]
    header=b"XT386 diagnostic log\r\n"

    def check(label,code=b"\xfa\xf4",command=b"CASE.BIN",**options):
        boot=code.ljust(510,b"\0")+b"\x55\xaa"
        fixture=owned_removable_firmware(initial(boot,rom,18))
        options.setdefault("extra_files",{})
        result=run(binary,boot.ljust(1474560,b"\0"),initial_RAM=fixture,
                   command_tail=command,seconds=25,capture_diagnostic_log=True,**options)
        assert result["native_completed"],label
        rows.append(dict(case=label,stdout=result["stdout"],status=result["exit_code"],
                         stop=result["stop"],log_bytes=len(result["diagnostic_log"])))
        (args.out/"observations.json").write_text(json.dumps(rows,indent=2))
        return result

    clean=check("CLI and HLT")
    assert clean["stdout"]=="Guest halted with interrupts disabled.\r\n"
    log=clean["diagnostic_log"]
    assert log.startswith(header+b"STATUS=0000\r\nSTOP=0001\r\n")
    assert not clean["handles"] and not clean["allocations"]
    verbose=check("verbose floppy",command=b"/vErBoSe CASE.BIN")
    assert verbose["stdout"]==clean["stdout"]+verbose["diagnostic_log"][len(header):].decode("ascii")
    assert verbose["state"]==clean["state"]
    appended=check("append known log",extra_files={"XT386.LOG":log},writable_files=("XT386.LOG",))
    assert appended["diagnostic_log"]==log+b"\r\n"+log[len(header):]
    kept=check("preserve unrelated file",extra_files={"XT386.LOG":b"foreign disk contents"},writable_files=("XT386.LOG",))
    assert kept["diagnostic_log"]==b"foreign disk contents" and "Could not save XT386.LOG" in kept["stdout"]
    assert kept["exit_code"]==0 and not kept["handles"]
    missing=check("missing floppy",command=b"MISSING.IMG")
    assert missing["exit_code"]==1 and missing["stdout"].startswith("Host DOS error 0002h.")
    assert b"DOSERR=0002\r\n" in missing["diagnostic_log"]
    unsupported=check("unsupported guest port",b"\xba\xe0\x03\xee")
    assert unsupported["exit_code"]==2 and unsupported["stdout"].startswith("Unsupported guest operation at ")
    state=unsupported["state"]
    location=f"{state['segments'][1]:04X}:{state['EIP']:08X}"
    assert location in unsupported["stdout"] and f"stop {unsupported['stop']:04X}h" in unsupported["stdout"]
    assert b"STATUS=0002\r\n" in unsupported["diagnostic_log"]
    unknown=check("unknown config line",extra_files={"XT386.CFG":b"; comment\r\n\nREADOUT=ON\r  TYPO=1\r\n"})
    assert unknown["stdout"]=="Check XT386.CFG. Unknown setting on line 4\r\n"
    assert unknown["exit_code"]==1 and b"DOSERR=FF03\r\n" in unknown["diagnostic_log"]
    fault=check("short report write",file_fail=dict(name="XT386.LOG",operation="write",call=2,error=None,partial=3))
    assert "Could not save XT386.LOG" in fault["stdout"] and fault["diagnostic_log"]==header+b"STA"
    assert fault["exit_code"]==0 and not fault["handles"]
    (args.out/"result.json").write_text(json.dumps(dict(passed=len(rows),cases=rows),indent=2))
    print(f"PASS {len(rows)} exit and log cases")


if __name__=="__main__":
    main()
