XT386 - a 386 PC emulator for the 8088
======================================

XT386 lets an XT with 640 KB install and run MS-DOS 6.22, Windows for
Workgroups 3.11 and Windows 95 from the original disks. It is
extremely slow. Windows 95 takes ten to twelve days to install on a
16 MHz 8088. It has not been tried on a real XT yet.

You supply your own DOS and Windows disks as image files.

GET STARTED
-----------

1. Add these lines to CONFIG.SYS and restart:

     FILES=74
     BUFFERS=2

2. Create the guest's hard disk:

     XT386 /NEWDISK C.IMG 126

3. Put your floppy images in a folder called DISKS. They must end
   in .IMG.

4. No mouse driver loaded? Set COM1=NONE and MOUSE_HOST=NONE in
   XT386.CFG.

5. Start from the first DOS disk:

     XT386 DISKS\DOS1.IMG

6. After DOS is installed, run XT386 with nothing after it.

THE MENU
--------

Press Ctrl+Alt+Esc to change floppies, reset or shut down.

After changing a floppy, wait one to five minutes before you confirm
in Setup. Wait longer on a slower XT. If Setup asks again, wait and
choose OK or Retry.

To finish, shut down Windows first. Then open the menu and choose
4 Clean shutdown.

IF IT STOPS
-----------

"Unsupported guest operation" means the program needs something XT386
does not emulate. Please report it and include XT386.LOG.

"Host DOS error" usually means a wrong file name, a full disk or a
missing FILES=74 line. Error 0008h means too little free memory.

FILES
-----

  XT386.EXE     The emulator
  GLABIOS.ROM   The guest's BIOS. Keep it beside XT386.EXE.
  XT386.CFG     Settings
  LICENSE.TXT   XT386 licence (MIT)
  GPL3.TXT      GLaBIOS licence
  SOURCE.TXT    Where to get the GLaBIOS source
  SHA256.TXT    Checksums

Full guide, Windows on CGA, and problem reports:
https://github.com/chillware/XT386

Not affiliated with Microsoft.
