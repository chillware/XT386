"""Cold CGA host fixture for all seven BIOS modes and exact menu restore."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from build_v2 import layout
from common import ROOT
from v2_cga_ports_fixture import APERTURE, APERTURE_BYTES, MIRROR, CgaPorts
from v2_harness import run
from v2_hosted_pit_clock import HostedPitClock, PHASE_DENOMINATOR


SOURCE = '''cpu 386
bits 16
org 7c00h
boot:
cli
xor ax,ax
mov ds,ax
xor bx,bx
mov ax,0e54h
int 10h
mov ax,0b800h
mov es,ax
cmp byte [es:0],54h
jne fail
.modes:
mov ax,bx
int 10h
cmp [449h],bl
jne fail
inc bx
cmp bx,7
jne .modes
mov ax,0a000h
mov es,ax
mov dword [es:0fffh],11223344h
cmp dword [es:0fffh],-1
jne fail
inc byte [es:17h]
cmp byte [es:17h],0ffh
jne fail
mov ax,0b800h
mov es,ax
mov word [es:0],0b1e2h
{alias_check}
mov word [es:4000h],0abcdh
cmp word [es:0],{canonical_read:#x}
jne fail
mov dx,3d0h
mov eax,560f120eh
out dx,eax
in eax,dx
cmp eax,560f560fh
jne fail
mov dx,3d6h
in ax,dx
cmp ax,560fh
jne fail
mov dx,3dch
mov dword [600h],76543210h
mov si,600h
cld
outsd
mov dx,3dah
in al,dx
test al,2
jz fail
inc dx
in al,dx
dec dx
in al,dx
test al,2
jnz fail
push ds
pop es
mov di,604h
mov dx,3dch
insd
cmp dword [604h],-1
jne fail
mov dx,3dah
in al,dx
test al,2
jz fail
inc dx
out dx,al
dec dx
in al,dx
test al,2
jnz fail
mov dx,3c4h
mov ax,4321h
out dx,ax
in al,dx
cmp al,0ffh
jne fail
mov ax,{mode}
int 10h
mov ax,0b800h
mov es,ax
mov bx,2
.pass:
xor di,di
mov ax,0741h
mov cx,8192
cld
rep stosw
dec bx
jnz .pass
{upper_initialize}
mov dx,3d6h
mov ax,260fh
out dx,ax
mov word [es:100h],1f5ah
mov word [es:3ffeh],2e59h
mov cx,2048
.wait:
nop
loop .wait
{upper_verify}
hlt
fail:
ud2
times 510-($-$$) db 0
dw 0aa55h
'''


def check(executable, out, mode, *, mirrored=True, independent_upper=False):
    source = out / f'mode-{mode}.asm'
    binary = source.with_suffix('.bin')
    alias_check = 'cmp word [es:4000h],0b1e2h\njne fail' if mirrored else 'cmp word [es:4000h],-1\njne fail'
    upper_initialize = 'mov di,4000h\nmov ax,350ch\nmov cx,8192\nrep stosw'
    upper_verify = 'mov di,4000h\nmov ax,350ch\nmov cx,8192\nrepe scasw\njne fail'
    source.write_text(SOURCE.format(
        mode=mode, alias_check='' if independent_upper else alias_check,
        canonical_read=0xABCD if mirrored and not independent_upper else 0xB1E2,
        upper_initialize=upper_initialize if independent_upper else '',
        upper_verify=upper_verify if independent_upper else '',
    ), encoding='ascii')
    subprocess.run([str(ROOT / 'tools/nasm-2.16.03/nasm.exe'), '-f', 'bin', '-o', str(binary), str(source)],
                   check=True, timeout=10)
    sector = binary.read_bytes()
    assert len(sector) == 512
    clock = HostedPitClock(57_669, 0, 100 * 65_536)
    device = CgaPorts(clock_ns=lambda: clock.nanoseconds(device.retired()), mirrored=mirrored,
                      independent_upper=independent_upper)
    opened = False
    saw_menu = False
    allocation = []

    def observe_start(_machine, _pc, _size, metadata):
        allocation.append(metadata['DOS_allocation'])

    def open_menu(machine, _layout):
        nonlocal opened
        if not opened and bytes(machine.mem_read(APERTURE + 0x3FFE, 2)) == b'\x59\x2e':
            opened = True
            return 1, 12
        return None

    def menu_key(machine, _layout):
        nonlocal saw_menu
        if b'1 Insert floppy' in bytes(machine.mem_read(APERTURE, 4000))[::2]:
            if independent_upper and not saw_menu:
                machine.mem_write(MIRROR, bytes(APERTURE_BYTES))
            saw_menu = True
            return (0x011B,)
        return ()

    result = run(executable, sector + bytes(737280 - len(sector)),
                 host_video_device=device, host_video_snapshot=True,
                 host_pit_clock=lambda *_: clock.stamp(device.retired()),
                 outer_irq9_policy=open_menu, keyboard_policy=menu_key,
                 outer_frame_paragraphs=0x6500, compact_outer_layout=True,
                 profile_budget=True, observer=observe_start, observer_points=('start',),
                 extra_files={'XT386.CFG': b'RAM_MB=8\r\n'}, creatable_files=('XT386.UI$',),
                 seconds=25, native_guard=80_000_000)
    (out / f'mode-{mode}-report.txt').write_text(result['report'], encoding='ascii')
    row = dict(mode=mode, stop=result['stop'], native_error=result['native_error'],
               state=result['state'], exit_code=result['exit_code'], opened=opened, saw_menu=saw_menu,
               file_io=result['file_io']['XT386.UI$'], card_mode=device.mode, card_color=device.color,
               card_crtc=device.crt, video_events=device.events,
               hosted_PIT_clock=dict(vars(clock), rate_denominator=PHASE_DENOMINATOR))
    (out / f'mode-{mode}-result.json').write_text(json.dumps(row, indent=2) + '\n', encoding='utf-8')
    expected = bytearray(b'\x41\x07' * 8192)
    expected[0x100:0x102] = b'\x5a\x1f'
    expected[-2:] = b'\x59\x2e'
    assert result['native_completed'] and result['stop'] == 1 and result['exit_code'] == 0, row
    assert allocation == [layout(executable[32:])['DOS_allocation']]
    assert 'DISPLAY_HOST=0001' in result['report'] and 'FRAME_COUNT=0064' in result['report']
    assert opened and saw_menu and result['screen'] == expected, row
    assert result['file_io']['XT386.UI$']['read'] == result['file_io']['XT386.UI$']['write'] == 2 * APERTURE_BYTES
    assert result['extra_files'] == {'XT386.CFG': b'RAM_MB=8\r\n'}
    assert result['INT09_restored'] and result['INT24_restored'] and result['input_unchanged']
    assert result['outer_DTA_restored'] and not result['handles'] and not result['allocations']
    assert not result['scratch_exists'] and not result['outer_keyboard_remaining']
    assert device.mode == (0x29 if mode == 3 else 0x1E)
    assert device.color == (0x30 if mode == 3 else 0x3F)
    assert device.crt[1] == (80 if mode == 3 else 40) and device.crt_index == 15 and device.crt[15] == 0x26
    for direction, first, values in (('OUT', 0x3D0, (0x0E, 0x12, 0x0F, 0x56)),
                                      ('OUT', 0x3DC, (0x10, 0x32, 0x54, 0x76)),
                                      ('IN', 0x3DC, (0xFF,) * 4)):
        expected_cycles = [[direction, first + i, value] for i, value in enumerate(values)]
        assert any(device.events[i:i + 4] == expected_cycles for i in range(len(device.events)))
    print(f'PASS CGA mode {mode}, exact 32 KiB menu transfer', flush=True)
    return sha256(result['screen']).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    executable = args.exe.read_bytes()
    ega = run(executable, bytes(737280), host_ega=True)
    (args.out / 'ega-report.txt').write_text(ega['report'], encoding='ascii')
    assert ega['native_completed'] and ega['state']['retired'] == 0 and ega['exit_code'] == 1
    assert 'Unsupported display adapter. Select a CGA or VGA host and restart XT386.' in ega['stdout']
    assert 'DOSERR=FF03' in ega['report'] and 'DISPLAY_HOST=0000' in ega['report']
    assert not ega['handles'] and not ega['allocations'] and not ega['scratch_exists']
    print('PASS EGA is refused before guest execution', flush=True)
    screens = {mode: check(executable, args.out, mode) for mode in (3, 6)}
    clone = args.out / 'unmirrored'
    clone.mkdir()
    clone_screen = check(executable, clone, 3, mirrored=False)
    assert clone_screen == screens[3]
    independent = args.out / 'independent'
    independent.mkdir()
    independent_screen = check(executable, independent, 6, independent_upper=True)
    assert independent_screen == screens[6]
    receipt = dict(complete=True, executable_SHA256=sha256(executable).hexdigest(), screen_SHA256=screens,
                   clone_screen_SHA256=clone_screen, independent_screen_SHA256=independent_screen)
    (args.out / 'result.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
