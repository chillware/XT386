# XT386

**Windows 95 on an IBM PC XT.**

XT386 is a 386 PC emulator for the 8088. It is a DOS program that lets an XT with 640 KB of memory install and run MS-DOS 6.22, Windows for Workgroups 3.11 and Windows 95, straight from the original disks.

It is extremely slow. It works.

https://github.com/user-attachments/assets/ad65b1f2-4113-4143-99f7-c8ac6a9a80ed

| VGA | CGA |
|---|---|
| <img src="docs/solitaire-vga.png" width="400" alt="Windows 95 Solitaire on VGA"> | <img src="docs/solitaire-cga.png" width="400" alt="Windows 95 Solitaire on CGA"> |

## How slow?

| From a blank hard disk | CGA | VGA |
|---|---:|---:|
| Install MS-DOS 6.22 | 15 hours | 15 hours |
| Install Windows 3.11 | 2.4 days | 2.3 days |
| Install Windows 95 | 12 days | 10.4 days |
| First start, one Solitaire move, shut down | 2.7 days | 2.3 days |
| **Everything** | **17 days 17 hours** | **15 days 17 hours** |

That is about 9,000 guest instructions per second. The times are for a 16 MHz 8088 emulated in [86Box](https://86box.net). A stock 4.77 MHz XT will be slower.

**Nobody has run it on a real XT yet.** If you try, please [open an issue](https://github.com/chillware/XT386/issues) and tell me how it went.

## What you need

- A PC with an 8088 or 8086, 640 KB of memory, and a CGA or VGA card. 86Box works too.
- About 150 MB of free hard disk space.
- DOS 3.3 or later. FreeDOS 1.4 is tested.
- Your own DOS and Windows installation disks, as image files. None are included.
- For Windows 95 on CGA, the [CGA9x](https://github.com/chillware/cga9x) display driver.

## Get started

1. Download `XT386.ZIP` from [Releases](https://github.com/chillware/XT386/releases) and unpack it on the XT.
2. Add `FILES=74` to `CONFIG.SYS` and restart.
3. Create a hard disk for the emulated PC:
   ```
   XT386 /NEWDISK C.IMG 126
   ```
4. Put your floppy images in a folder called `DISKS`.
5. Start from the first DOS disk:
   ```
   XT386 DISKS\DOS1.IMG
   ```

**Ctrl+Alt+Esc** opens the menu, where you change floppies and shut down.

The [user guide](docs/USER_GUIDE.md) covers the full installation, settings and problems.

## What it doesn't do

There is no sound, network, CD-ROM or maths coprocessor. Only the three systems above are tested. If a program needs something XT386 can't emulate, it stops and says where. See the [known limits](docs/LIMITS.md).

## How it works

An 8088 cannot run 386 code, so XT386 reads each 386 instruction and carries it out with 8088 instructions. Windows sees 8 MB of memory. Most of it lives on the hard disk, and XT386 swaps 4 KB pieces in and out as they are needed. [More detail](docs/HOW_IT_WORKS.md)

## How it was made

I don't write code. OpenAI's Codex wrote it, Anthropic's Claude reviewed it, and I set the goals and the rules. It took 61 days. The main rule was no patching: DOS and Windows run exactly as they shipped.

## Licence

XT386 is [MIT licensed](LICENSE). It comes with the GLaBIOS firmware, a separate file under the GPL. See [credits and third-party software](THIRD_PARTY.md).

Not affiliated with Microsoft.
