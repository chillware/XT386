"""Cold V86 BIOS callback after the keyboard packet has been consumed.

Real guest code installs its own page tables and return frame. The test calls
the owned firmware with PUSHF / CALL FAR, and checks the complete guest state
and RAM. The real-time native Windows witness remains a separate test.
"""
import argparse
import hashlib
import json
import struct
import subprocess
import time
from pathlib import Path

from common import ROOT
from v2_harness import run
from build_v2 import layout
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware, expected_removable_ram
from v2_v86_execution_cases import BASE
from v2_v86_interrupt_cases import make
from v2_code_map import code_symbols
from unicorn import UC_HOOK_CODE


def main():
    started = time.monotonic()
    parser = argparse.ArgumentParser()
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument("--cold-int68", action="store_true", help="Expect the standalone POST vector at INT 68h")
    args = parser.parse_args()
    args.out.mkdir(exist_ok=False)
    exe = args.exe.read_bytes()
    rom = args.rom.read_bytes()
    memory = layout(exe[32:])
    map_text = args.exe.with_name('native.map').read_text()
    symbols = code_symbols(map_text, memory)
    latch_fields = ('v2_clock_pending', 'v2_irq_inservice', 'v2_keyboard_phase',
                    'v2_keyboard_output_full', 'v2_keyboard_read')
    labels = {q[2]: int(q[1], 16) for line in map_text.splitlines()
              if len(q := line.split()) == 3 and q[2] in latch_fields}
    assert labels.keys() == set(latch_fields)
    record = dict(complete=False, EXE_SHA256=hashlib.sha256(exe).hexdigest(), cases=[])

    def save():
        (args.out/'result.json').write_text(json.dumps(record, indent=2) + '\n')

    def build(source, target):
        proc = subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'), '-f', 'bin',
                               '-o', str(target), str(source)],
                              capture_output=True, timeout=10)
        assert proc.returncode == 0, proc.stderr.decode()

    for name, pg, flags, success in (
        ('empty-callback-physical', False, 0x23046, True),
        ('empty-callback-paged', True, 0x23446, True),
        ('empty-callback-pending-tick', True, 0x23046, True),
        ('empty-callback-master-ISR-closed', True, 0x23046, False),
        ('empty-callback-IF1-closed', True, 0x23246, False),
        ('consumed-callback-make', True, 0x23046, True),
        ('consumed-callback-break', True, 0x23046, True),
        ('unread-callback-make', True, 0x23046, False),
        ('pending-callback-break', True, 0x23046, False),
    ):
        assert time.monotonic()-started < 75
        regs = BASE.copy()
        regs[4] = 0x12341800
        frame = 0x1800
        insns = '9c9ab0ff00f0cd21'
        entries = {0xa004:0x1007, 0xa3fc:0xff007} if pg else {}
        _, code, expected, changes, _, meta = make(
            name, build, args.out, literal, pg=pg, flags=flags,
            initial_regs=regs, regs=regs, selectors=[0]*6, insn=insns,
            entries=entries, fault=not success)
        sector = bytes.fromhex(code)+b'\x55\xaa'
        cold = owned_removable_firmware(initial(sector,rom,9))
        wanted = expected_removable_ram(cold, args.cold_int68)
        changes[frame-8] = struct.pack('<4H', regs[0]&65535, 0x506, 0, flags&65535)
        if success:
            expected['retired'] += 8
            kernel_frame=0x30fdc if pg else 0x6fdc
            for offset,value in enumerate(struct.pack('<I', regs[4])):
                changes[kernel_frame+12+offset]=bytes([value])
        else:
            expected['retired'] += 3
            expected['registers'][4] = regs[4]-8
            expected['segments'][1] = 0xf000
            expected['bases'][1] = 0xf0000
            expected['EIP'] = 0xffb1
            if pg:
                for at, entry in ((0xa004,0x1067),(0xa3fc,0xff027)):
                    changes[at] = struct.pack('<I',entry)
        if success and pg:
            for at, entry in ((0xa004,0x1067),(0xa3fc,0xff027)):
                changes[at] = struct.pack('<I',entry)
        for at, value in changes.items():
            wanted[at:at+len(value)] = value

        pending = int(name.endswith('pending-tick'))
        in_service = int(name.endswith('ISR-closed'))
        phase, full, read = {
            'consumed-callback-make': (2, 0, 1),
            'consumed-callback-break': (4, 0, 1),
            'unread-callback-make': (2, 1, 0),
            'pending-callback-break': (3, 1, 0),
        }.get(name, (0, 0, 0))
        latch = {field: value for field, value in (
            ('v2_clock_pending', pending), ('v2_irq_inservice', in_service),
            ('v2_keyboard_phase', phase), ('v2_keyboard_output_full', full),
            ('v2_keyboard_read', read),
        ) if value}
        offered = []

        def observe(machine, *_):
            if not latch:
                return
            site=0x10100+symbols['v2_keyboard_event_service']['PC']

            def publish_fixture_state(machine, *_):
                # Explicit modeled device-latch seam, separate from the cold
                # guest frame and CPU oracle. No request is cleared here.
                assert not offered
                data=0x10100+memory['data_file_offset']
                for field, value in latch.items():
                    assert machine.mem_read(data+labels[field],1)[0]==0
                    machine.mem_write(data+labels[field],bytes([value]))
                    offered.append(field)

            machine.hook_add(UC_HOOK_CODE,publish_fixture_state,begin=site,end=site)

        guest = run(exe, sector+bytes(737280-512), initial_RAM=cold,
                    host_clock=lambda:0, seconds=8, native_guard=32000000,
                    observer=observe, observer_points=('start',))
        row = dict(name=name, PASS=False, expected=expected, actual=guest['state'],
                   stop=guest['stop'], keyboard=guest['keyboard_event'],
                   pending=guest['pending'], ISR=guest['ISR'], modeled_latches=offered)
        record['cases'].append(row)
        save()
        assert guest['state'] == expected, row
        assert guest['effective_RAM'] == wanted, [(i,x,y) for i,(x,y) in enumerate(zip(guest['effective_RAM'],wanted)) if x!=y][:16]
        assert guest['screen'] == wanted[0xb8000:0xbc000] and guest['scratch'] == bytes(8388608)
        assert guest['keyboard_event'] == dict(phase=phase,data=0,word=0,frontier=0,rejected_word=0,IRQs=0)
        assert (guest['pending'],guest['ISR'],guest['shadow']) == (pending,in_service,0)
        assert guest['native_completed'] and guest['stop'] == (1 if success else 2)
        assert guest['exit_code'] == (0 if success else 2)
        assert not guest['handles'] and not guest['allocations'] and not guest['scratch_exists']
        assert guest['INT24_restored'] and guest['INT09_restored'] and guest['input_unchanged']
        row['PASS'] = True
        print('PASS', name, flush=True)
    # A V86 monitor may chain to the BIOS with IOPL below three. The ROM
    # marker is private firmware. A monitor-owned port traps the real BIOS IN.
    for iopl in (0, 1, 2):
        for owned in (True, False):
            name = f"low-iopl-{iopl}-" + ("firmware" if owned else "guest")
            flags = 0x20046 | (iopl << 12)
            regs = BASE.copy()
            regs[4] = 0x12341800
            # Model the flags word supplied by the V86 monitor for PUSHF.
            # A foreign INT F2 at 0000:0500 must trap at its own instruction.
            insns = "6a469ab0ff00f0" if owned else "cdf2"
            _, code, _, _, _, _ = make(
                name, build, args.out, literal, pg=True, flags=flags,
                initial_regs=regs, selectors=[0]*6, vector=13, insn=insns,
                entries={0xa004:0x1007, 0xa3f8:0xfe007, 0xa3fc:0xff007},
                prep_extra=["mov ax,1000h", "mov es,ax", "mov word [es:66h],200h",
                            "xor ax,ax", "mov es,ax"])
            sector = bytes.fromhex(code) + b'\x55\xaa'
            cold = owned_removable_firmware(initial(sector,rom,9))
            guest = run(exe, sector+bytes(737280-512), initial_RAM=cold,
                        host_clock=lambda:0, seconds=8, native_guard=32000000)
            state = guest["state"]
            frame = struct.unpack_from("<10I", guest["effective_RAM"], 0x30fd8)
            # #GP pushes error, IP, CS, flags, old ESP/SS, ES/DS/FS/GS.
            expected_frame = (0, 0xe988 if owned else 0x500, 0xf000 if owned else 0,
                              flags | 0x10000, regs[4]-(8 if owned else 0), 0,0,0,0,0)
            row = dict(name=name, PASS=False, frame=frame, expected_frame=expected_frame,
                       stop=guest["stop"], CS=state["segments"][1], EIP=state["EIP"])
            record["cases"].append(row)
            save()
            assert state["segments"][1] == 0x20 and state["EIP"] == 0x7d41, row
            assert frame == expected_frame, row
            assert guest["native_completed"] and guest["input_unchanged"]
            assert not guest["handles"] and not guest["allocations"]
            assert not guest["pending"] and not guest["ISR"] and not guest["keyboard_event"]["IRQs"]
            row["PASS"] = True
            print("PASS", name, flush=True)
    for scan, expected_tail in ((0x12, 0x20), (0x92, 0x1e)):
        name = f"virtual-keyboard-scan-{scan:02x}"
        regs = BASE.copy()
        regs[4] = 0x1800
        # Emulate exactly one IN AL,60h in the monitor. The ROM performs
        # scan translation, keyboard acknowledgement and the far return.
        handler = ["push bp", "mov bp,sp", "cmp word [bp+6],0e988h",
                   "jne .done", f"mov al,{scan}", "add word [bp+6],2",
                   "pop bp", "add sp,4", "iretd", ".done: hlt"]
        _, code, _, _, _, _ = make(
            name, build, args.out, literal, pg=True, flags=0x23046,
            initial_regs=regs, selectors=[0]*6, vector=13,
            insn="9c9ab0ff00f0f4", handler=handler,
            entries={0xa004:0x1007, 0xa3f8:0xfe007, 0xa3fc:0xff007},
            prep_extra=["mov ax,1000h", "mov es,ax", "mov word [es:66h],100h",
                        "mov byte [es:10ch],1", "xor ax,ax", "mov es,ax"])
        sector = bytes.fromhex(code) + b'\x55\xaa'
        cold = owned_removable_firmware(initial(sector,rom,9))
        guest = run(exe, sector+bytes(737280-512), initial_RAM=cold,
                    host_clock=lambda:0, seconds=8, native_guard=32000000)
        ram = guest['effective_RAM']
        head, tail, word = struct.unpack_from('<3H', ram, 0x41a)
        frame = struct.unpack_from('<10I', ram, 0x30fd8)
        row = dict(name=name, PASS=False, frame=frame, head=head, tail=tail,
                   first_word=word, state=guest['state'], stop=guest['stop'])
        record['cases'].append(row)
        save()
        assert frame[:3] == (0, 0x506, 0) and frame[4] == regs[4], row
        assert (head, tail) == (0x1e, expected_tail), row
        if scan == 0x12:
            assert word == 0x1265, row
        assert guest['native_completed'] and guest['input_unchanged']
        assert not guest['handles'] and not guest['allocations']
        assert not guest['keyboard_event']['IRQs']
        row['PASS'] = True
        print('PASS', name, flush=True)
    record.update(complete=True, seconds=time.monotonic()-started)
    save()


if __name__ == '__main__':
    main()
