"""Cold no-argument fixed-disk boot-device and BIOS inventory literals."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from v2_harness import run
from test_v2_core import literal,owned_firmware
from test_bios_post import initial
from test_v2_floppy_media import removable_firmware

def explicit_geometry(args):
    executable = args.exe.read_bytes()
    # Save AH=08h geometry in SI/DI, then read C0/H15/S17 and C1/H0/S1.
    code = bytes.fromhex('fa31c08ec0b80008ba8000cd1389ce89d7b80202b91100ba800fbb0090cd13f4')
    sector = code.ljust(510, b'\0') + b'\x55\xaa'
    disk = bytearray(2 * 16 * 17 * 512)
    disk[:512] = sector
    payload = bytes((i * 19 + i // 512) & 255 for i in range(1024))
    disk[271 * 512:273 * 512] = payload
    disk = bytes(disk)
    cold = removable_firmware(owned_firmware(initial(sector, args.rom.read_bytes(), 9)))
    cold[0x475] = 1
    binding = b'HDD0=FIXED.IMG\r\n'
    key = b'HDD0_CHS='
    rows = []
    cases = (
        ('explicit-16x17', b'hdd0_chs= 2 , 16, 17 ; declared\r\n' + binding, True),
        ('length-mismatch', binding + key + b'3,16,17\r\n', False),
        ('zero-cylinders', binding + key + b'0,16,17\r\n', False),
        ('oversize-cylinders', binding + key + b'1025,16,17\r\n', False),
        ('oversize-heads', binding + key + b'2,17,17\r\n', False),
        ('oversize-sectors', binding + key + b'2,16,64\r\n', False),
        ('duplicate', binding + (key + b'2,16,17\r\n') * 2, False),
        ('malformed', binding + key + b'2,16,17x\r\n', False),
        ('no-binding', key + b'2,16,17\r\n', False),
    )
    for name, config, succeeds in cases:
        result = run(executable, bytes(737280), command_tail=b'',
                     initial_RAM=cold if succeeds else None, host_clock=lambda: 0,
                     seconds=15, native_guard=4_000_000,
                     extra_files={'XT386.CFG': config, 'FIXED.IMG': disk}, writable_files=('FIXED.IMG',))
        row = dict(name=name, stop=result['stop'], exit_code=result['exit_code'],
                   state=result['state'], file_io=result['file_io']['FIXED.IMG'], report=result['report'])
        rows.append(row)
        (args.out / 'result.json').write_text(json.dumps(dict(complete=False, cases=rows), indent=2) + '\n')
        assert result['native_completed'] and result['INT24_restored'] and result['INT09_restored'], row
        assert not result['handles'] and not result['allocations'] and not result['scratch_exists'], row
        assert result['extra_files']['FIXED.IMG'] == disk and result['input_unchanged'], row
        if succeeds:
            assert (result['stop'], result['exit_code']) == (1, 0), row
            assert result['state']['registers'][6:8] == [0x0111, 0x0F01] and not result['state']['EFLAGS'] & 1, row
            assert result['effective_RAM'][0x9000:0x9400] == payload, row
            assert row['file_io']['read'] == 1536 and row['file_io']['write'] == 0, row
        else:
            assert (result['stop'], result['exit_code']) == (0, 1) and 'DOSERR=FF03' in result['report'], row
            assert result['state']['retired'] == 0 and row['file_io']['read'] == 0, row
        print('PASS declared CHS', name, flush=True)
    (args.out / 'result.json').write_text(json.dumps(dict(complete=True, cases=rows), indent=2) + '\n')


def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--read-next',action='store_true',help='Read the next fixed sector using the known post-boot file position')
    p.add_argument('--explicit-chs',action='store_true',help='Verify declared image geometry and configuration errors')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    if a.explicit_chs:
        explicit_geometry(a)
        return
    code=bytes.fromhex('fab80102b90200bb0090cd13f4' if a.read_next else 'fab8efbef4')
    sector=code.ljust(510,b'\0')+b'\x55\xaa'
    payload=bytes((i*53+19)&255 for i in range(512)) if a.read_next else b''
    disk=(sector+payload).ljust(1048576,b'\0');cfg=b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n';unused=bytes(737280)
    cold=removable_firmware(owned_firmware(initial(sector,a.rom.read_bytes(),9)));cold[0x475]=1
    expected=literal([0xbeef,0,0x80,0,0x7c00,0,0,0],ip=0x7c05,retired=3)
    wanted_RAM=bytearray(cold)
    if a.read_next:
        wanted_RAM[0x9000:0x9200]=payload
        struct.pack_into('<6H',wanted_RAM,0x7bf4,2,1,0,0x7c0c,0,2)
        expected=literal([1,2,0x80,0x9000,0x7c00,0,0,0],ip=0x7c0d,retired=18)
    r=dict(complete=False,expected=expected,binary_SHA256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),bound=30)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    save()
    try:
        g=run(a.exe.read_bytes(),unused,command_tail=b'',initial_RAM=cold,host_clock=lambda:0,seconds=15,native_guard=4000000,extra_files={'XT386.CFG':cfg,'FIXED.IMG':disk},writable_files=('FIXED.IMG',))
        r['actual']={k:g[k]for k in('state','report','file_io','handles','allocations','stop','exit_code')};save()
        for n in('effective_RAM','scratch','screen'):
            if g[n]is not None:(a.out/(n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
        assert g['native_completed']and g['state']==expected,(g['state'],expected)
        assert g['effective_RAM']==wanted_RAM and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        fixed_io=g['file_io']['FIXED.IMG']
        assert fixed_io['read']==(1024 if a.read_next else 512) and g['extra_files']=={'XT386.CFG':cfg,'FIXED.IMG':disk}
        if a.read_next:
            assert fixed_io['seek']==2,fixed_io  # Measure size, seek to boot. No sector-two seek.
        assert g['exit_code']==0 and g['stop']==1 and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
        r['complete']=True;print('PASS cold noargs fixed80h boot,DL80/BDA475/empty installedA/fullCPU8MiBRAM',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
