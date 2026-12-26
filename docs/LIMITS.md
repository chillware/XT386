# Known limits

XT386 stops with a message when a program needs something it doesn't emulate. Save your work before trying new software.

**Not there at all:** sound, network, CD-ROM, a second hard disk, a maths coprocessor.

**Not tested:** a real XT, a second emulator, and any guest system other than MS-DOS 6.22, Windows for Workgroups 3.11 and Windows 95.

**On CGA:** Windows 95 can't open an MS-DOS Prompt window with the CGA9x driver.

## For programmers

These can stop XT386:

- **Timers.** Timer 0 supports binary modes 2 and 3, with counts other than one. Timer 1 can't be programmed. Timer 2 supports binary modes 0 to 5, low byte then high byte. The speaker makes no sound.
- **CMOS clock.** Read-only. The calendar starts on 1 January 2000, and there are no clock interrupts. Only addresses 00h–0Eh, 15h–18h, 30h and 31h are there.
- **Ports.** Use byte access below port 100h. Port 92h supports only the A20 bit. Some keyboard controller commands are missing.
- **Serial port.** Don't change its settings while it is sending. The mouse runs at 1200 baud with 7 data bits.
- **Protected mode.** 16-bit call gates work. 32-bit call gates, task gates and hardware task switches don't. Some returns to rings 1 and 2, and some exception frames, are missing. A fault while entering the double-fault handler stops XT386, where a real PC would reset.
- **Interrupt table.** Keep the real-mode interrupt table in RAM.
