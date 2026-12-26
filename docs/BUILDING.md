# Building and testing

You need Windows (64-bit) and Python 3.13.

## Build

```powershell
py -3.13 scripts/bootstrap.py --release
py -3.13 scripts/package_v2_release.py --out dist
```

The first command downloads the assembler and the GLaBIOS file and checks them. The second creates `dist/XT386.ZIP`. The same source always gives the same ZIP.

## Test

```powershell
$rom = 'tools/roms/machines/glabios/GLABIOS_0.4.0_8X.ROM'
py -3.13 -m pip install -r requirements-host.txt
py -3.13 scripts/build_v2.py --rom $rom --out build/v2
py -3.13 scripts/test_v2_fixed_boot.py --exe build/v2/XT386.EXE --rom $rom --out build/check-disk --explicit-chs
py -3.13 scripts/test_v2_raw_keyboard.py --exe build/v2/XT386.EXE --rom $rom --out build/check-keyboard
```

The tests run the real `XT386.EXE` inside an emulated 8086 on your PC. The Windows installations can't be repeated from this repository alone, because they need the original disks.

## Changes

- Never patch DOS or Windows.
- The host is an XT: 8088 instructions, 640 KB, no expanded memory.
- A bug fix needs a test that fails without it.
- To claim a speed gain, compare the same guest work before and after.
