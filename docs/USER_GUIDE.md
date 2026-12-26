# User guide

- [Set up](#set-up)
- [The menu](#the-menu)
- [Changing floppies](#changing-floppies)
- [Install MS-DOS 6.22](#install-ms-dos-622)
- [Install Windows for Workgroups 3.11](#install-windows-for-workgroups-311)
- [Install Windows 95](#install-windows-95)
- [Shut down](#shut-down)
- [Settings](#settings)
- [Using 86Box](#using-86box)
- [Problems](#problems)

"The host" is the real XT. "The guest" is the 386 PC that XT386 emulates.

## Set up

1. Put these lines in the host's `CONFIG.SYS` and restart:
   ```
   FILES=74
   BUFFERS=2
   ```
2. Unpack `XT386.ZIP` into its own folder. Keep `GLABIOS.ROM` beside `XT386.EXE`.
3. Create the guest's hard disk. This one is 126 MB, enough for DOS and both versions of Windows:
   ```
   XT386 /NEWDISK C.IMG 126
   ```
   Other sizes: 1 to 64, or a multiple of 63 up to 504.
4. Put your floppy images in a folder called `DISKS`. They must end in `.IMG`. The menu sorts them by name, so use names like `DOS1.IMG` and `W95-01.IMG`.
5. To use a mouse, load a DOS mouse driver on the host. Without one, set `COM1=NONE` and `MOUSE_HOST=NONE` in `XT386.CFG`.

**For more speed:** free as much of the host's 640 KB as you can. XT386 uses it to avoid going to the disk. The small [SvarCOM](https://www.ibiblio.org/pub/micro/pc-stuff/freedos/files/repositories/1.4/html/en/util/svarcom/20250517.5/index.html) command interpreter helps. So does a FAT16 disk with 32 KB clusters.

## The menu

Press **Ctrl+Alt+Esc**. The guest pauses while the menu is open.

| Key | Action |
|---|---|
| 1 | Insert a floppy |
| 2 | Eject the floppy |
| 3 | Reset the guest |
| 4 | Clean shutdown: close XT386 and return to DOS |
| 5 | Show the settings |
| Esc | Return to the guest |

The menu does not open while the Windows 95 logo is on a VGA screen. Wait for the logo to go away.

## Changing floppies

1. Open the menu, choose **1** and pick the disk.
2. **Wait one to five minutes** back in the guest. Longer on a slower XT.
3. Confirm in Setup.

If you confirm too soon, Setup asks again or says a file is missing. Check the disk number, wait, and choose **OK** or **Retry**.

## Install MS-DOS 6.22

About 15 hours.

1. Start with `XT386 DISKS\DOS1.IMG`.
2. Accept Setup's suggestions. Leave disk 1 in when it restarts.
3. Change disks when asked.
4. At the end, eject the floppy and let Setup restart.

From now on, run `XT386` with nothing after it to start from the hard disk.

## Install Windows for Workgroups 3.11

About two and a half days.

1. Insert disk 1 and run `A:\SETUP`. On CGA, run `A:\SETUP /I`.
2. **CGA only:** choose **Custom Setup**. Change **Display** to **Other** and insert Microsoft's CGA driver disk for Windows 3.1, from the Windows Driver Library. Choose **CGA**. Setup asks for this disk again later.
3. If you use a mouse, choose **Microsoft, or IBM PS/2**.
4. Change disks when asked. You can leave **Product Number** blank.
5. At the end, eject the floppy and choose **Restart Computer**.
6. Type `WIN`.

## Install Windows 95

Ten to twelve days, then more than two days for the first start. These steps are for the full version on thirteen floppies.

**On CGA,** follow the [CGA9x guide](https://github.com/chillware/cga9x/blob/main/INSTALL.md) instead.

**On VGA:**

1. At the DOS prompt, insert disk 1 and run `A:\SETUP`.
2. If Setup finds an older Windows, press Esc to carry on from DOS.
3. Choose **Custom**. For Solitaire, open **Accessories > Details** and tick **Games**.
4. Leave every optional hardware box empty.
5. Choose **No** to a startup disk. If **Cannot Write to Disk** appears, choose **Continue**.
6. Change disks when asked.
7. At **Finishing Setup**, eject the floppy, then choose **Finish**.
8. On the first start, accept the time zone. If **Windows Startup** offers help with performance, choose **No**.

The screen can stay still for hours. That is normal.

## Shut down

Shut down Windows first, or return to the DOS prompt. Then open the menu and choose **4**.

Switching off without this is like a power cut on any PC. It can damage files on the guest's disk.

## Settings

Edit `XT386.CFG` before you start XT386.

| Setting | Values | Default |
|---|---|---|
| `RAM_MB` | Guest memory, 1 to 8 | 8 |
| `HDD0` | The guest's hard disk image | none |
| `HDD0_CHS` | Cylinders, heads and sectors of an imported image, such as `966,16,17`. Not needed for `/NEWDISK` images. | |
| `FLOPPY_DIR` | Folder with the floppy images | current folder |
| `COM1` | `MOUSE`, `UART` or `NONE` | `NONE` |
| `MOUSE_HOST` | `INT33` or `NONE` | `NONE` |
| `READOUT` | `ON` or `OFF`: the speed display on text screens | `ON` |

`XT386 /VERBOSE` prints a full report when XT386 closes.

## Using 86Box

XT386 was tested in [86Box](https://86box.net) 6.0 with this machine:

| Part | Choice |
|---|---|
| Machine | IBM XT |
| Processor | 8088 at 16 MHz |
| Memory | 640 KB |
| Display | IBM CGA or VGA |
| Mouse | Microsoft Serial Mouse on COM1 |
| Hard disk | XT-IDE, 256 MB, FAT16 with 32 KB clusters |
| System | FreeDOS 1.4 with SvarCOM and CuteMouse |

Fast-forward makes the wait bearable. On the test PC, a complete run took about three days.

## Problems

| What you see | What to do |
|---|---|
| `Unsupported guest operation at …` | XT386 can't emulate what the program did. Please [open an issue](https://github.com/chillware/XT386/issues) and attach `XT386.LOG`. |
| `Host DOS error …` | Check the file names, free disk space and `FILES=74`. |
| `Host DOS error 0008h` | Free more of the 640 KB and try again. |
| `Unsupported display adapter` | XT386 needs a CGA or VGA card. |
| `Put the original GLaBIOS 0.4.0 GLABIOS.ROM beside XT386.EXE.` | The file is missing or changed. Copy it from the ZIP again. |
| `XT386 scratch files found.` | They were left by a crash or power cut. Delete the files it names while XT386 is closed. Keep your `.IMG` files. |
| Garbled screen during Windows 95 Setup on CGA | The [CGA9x guide](https://github.com/chillware/cga9x/blob/main/INSTALL.md) has the fix. |

Please don't attach copies of DOS or Windows to an issue.
