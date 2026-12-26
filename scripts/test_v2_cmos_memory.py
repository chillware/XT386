"""Cold guest port access to the IBM AT CMOS diagnostic and memory bytes."""
import argparse
import hashlib
import json
from itertools import islice
from pathlib import Path
import struct

from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    parser = argparse.ArgumentParser()
    for name in ('exe', 'rom', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--size', type=int, choices=(1, 4, 8), nargs='+')
    args = parser.parse_args()
    args.out.mkdir(exist_ok=False)
    executable = args.exe.read_bytes()
    rom = args.rom.read_bytes()
    cases = []
    status = dict(complete=False, cases=cases, EXE_SHA256=hashlib.sha256(executable).hexdigest())

    def save():
        (args.out/'result.json').write_text(json.dumps(status, indent=2)+'\n')

    def check(name, size, instructions, *, eax, selector, expected_bytes=b'', stop=1, dx=0):
        instructions = [b'\xfa', b'\xfd', b'\xf9', bytes.fromhex('66b800ccbbaa'), *instructions]
        code = b''.join(instructions)
        sector = code.ljust(510, b'\0') + b'\x55\xaa'
        cold = owned_removable_firmware(initial(sector, rom, 9))
        expected_ram = bytearray(cold)
        expected_ram[0x500:0x500+len(expected_bytes)] = expected_bytes
        expected = literal([eax, 0, dx, 0, 0x7c00, 0, 0, 0], flags=0x403,
                           ip=0x7c00+len(code)-(len(instructions[-1]) if stop==2 else 0),
                           retired=len(instructions)-(stop==2))
        guest = run(executable, sector+bytes(737280-512), initial_RAM=cold,
                    host_clock=lambda:0, seconds=8, native_guard=32000000,
                    extra_files={'XT386.CFG':f'RAM_MB={size}\r\n'.encode('ascii')})
        row = dict(name=name, PASS=False, expected=expected, actual=guest['state'],
                   NMI_control_raw=guest['NMI_control_raw'], stop=guest['stop'], report=guest['report'])
        cases.append(row)
        save()
        assert guest['state']==expected and guest['stop']==stop, row
        if guest['effective_RAM'] != expected_ram:
            row['RAM_differences'] = list(islice(
                ((i, actual, wanted) for i,(actual,wanted) in enumerate(zip(guest['effective_RAM'], expected_ram))
                 if actual != wanted), 32))
            save()
        assert guest['NMI_control_raw']==selector and guest['effective_RAM']==expected_ram, row.get('RAM_differences')
        assert guest['screen']==expected_ram[0xb8000:0xbc000]
        assert not any(guest['scratch']) and (guest['pending'],guest['ISR'],guest['shadow'])==(0,0,0)
        assert guest['native_completed'] and guest['exit_code']==(0 if stop==1 else 2)
        assert not guest['handles'] and not guest['allocations'] and not guest['scratch_exists']
        assert guest['INT09_restored'] and guest['INT24_restored'] and guest['input_unchanged']
        row['PASS']=True
        print('PASS',name,flush=True)

    for size in args.size or (8,4,1):
        ops=[]
        indices=(0x17,0x98,0x15,0x96,0x30,0xb1,0x97)
        for offset, index in enumerate(indices):
            ops += [bytes((0xb0,index)),b'\xe6\x70',b'\xe4\x71',
                    b'\xa2'+struct.pack('<H',0x500+offset)]
        ops += [b'\xba\x71\x00', b'\xec', b'\xf4']
        high = 4*(size-1)
        check(f'{size}MiB memory bytes',size,ops,eax=0xaabbcc00,selector=0x97,dx=0x71,
              expected_bytes=bytes((0,high,0x80,2,0,high,0)))
    ops=[]
    for offset, (index,value) in enumerate(((0x15,0x40),(0x96,1),(0x97,0xff),(0x18,0x33))):
        ops += [bytes((0xb0,index)),b'\xe6\x70',bytes((0xb0,value)),b'\xe6\x71',
                b'\xe4\x71',b'\xa2'+struct.pack('<H',0x500+offset)]
    for offset,index in enumerate((0xb0,0x31),start=4):
        ops += [bytes((0xb0,index)),b'\xe6\x70',b'\xe4\x71',b'\xa2'+struct.pack('<H',0x500+offset)]
    check('configuration-writes-leave-POST-memory',8,ops+[b'\xf4'],eax=0xaabbcc1c,
          selector=0x31,expected_bytes=bytes((0x40,1,0xff,0x33,0,0x1c)))
    # IBM PC AT Technical Reference, Sep 1985, System Board pp. 1-59–60.
    # The CMOS diagnostic RAM byte starts clear after a healthy POST.
    check('healthy diagnostic byte through both NMI masks',8,
          [bytes.fromhex(op) for op in ('b00e','e670','e471','a20005','b08e','e670',
                                       'ba7100','ec','a20105','f4')],
          eax=0xaabbcc00,selector=0x8e,dx=0x71,expected_bytes=b'\0\0')
    check('diagnostic writes retain all CMOS RAM bits',8,
          [bytes.fromhex(op) for op in ('b08e','e670','ba7100','b0ff','ee','b097',
                                       'e670','ec','a20005','b00e','e670','e471','a20105','f4')],
          eax=0xaabbccff,selector=0x0e,dx=0x71,expected_bytes=b'\0\xff')
    check('RTC seconds at reset',8,[bytes.fromhex('b080'),b'\xe6\x70',b'\xe4\x71',b'\xf4'],
          eax=0xaabbcc00,selector=0x80)
    for name, selector, instruction in [
            ('CMOS-shutdown-byte-unmodeled',0x0f,b'\xe4\x71'),
            ('CMOS-POST-write-unmodeled',0xb0,b'\xe6\x71'),
            ('CMOS-word-read-unmodeled',0x97,b'\xe5\x71')]:
        check(name,8,[bytes((0xb0,selector)),b'\xe6\x70',instruction],
              eax=0xaabbcc00|selector,selector=selector,stop=2)
    status['complete']=True
    save()


if __name__=='__main__':
    main()
