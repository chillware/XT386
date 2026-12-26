# How it works

XT386 is one DOS program, written in 8086 assembly. The source is in [`src/v2`](../src/v2).

## The processor

XT386 reads the guest's 386 instructions one at a time and carries each one out in 8088 code. There are two routes:

- **The fast path** handles everyday instructions, such as moves, arithmetic and jumps. It remembers which memory addresses it has already checked.
- **The checked path** handles everything else, such as interrupts and privilege changes.

Both must give exactly the same result, and the tests compare them.

XT386 covers the parts of the 386 that DOS and Windows use here: real mode, protected mode, virtual 8086 mode and paging. When it meets something it doesn't know, it stops and says so. It never guesses.

On average, each guest instruction takes about 1,700 to 1,850 clock ticks of the 8088.

## Memory

Windows sees 8 MB. The XT has 640 KB, and XT386 needs about 180 KB of that for itself.

The guest's memory is kept in files on the hard disk. The free part of the 640 KB holds the 4 KB pieces used most recently, 98 of them on the test machine. When Windows touches a piece that isn't there, XT386 fetches it from disk and writes back an old one if it changed.

This is why free memory matters so much for speed.

## The rest of the PC

| Part | What the guest gets |
|---|---|
| BIOS | GLaBIOS 0.4.0, with XT386's own disk, video, keyboard, memory and timer services |
| Hard disk | One image file, up to 504 MB |
| Floppy drive | Image files, 1.44 MB or Microsoft's DMF format |
| Display | The host's own CGA or VGA card |
| Keyboard | The host's keyboard |
| Mouse | A serial mouse, driven by the host's DOS mouse driver |

## Time

A PC's timer ticks 18 times a second. At this speed the guest would do nothing but answer it. XT386 spaces the ticks out so they take about a twentieth of the guest's time. The guest's clock runs slow as a result.
