"""Check the release firmware boundary through the product's actual DOS file calls."""
import argparse
import json
from pathlib import Path

from v2_harness import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('exe', 'reference', 'rom', 'out'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    rom = args.rom.read_bytes()
    binary = args.exe.read_bytes()
    # Load words from both firmware pages. Each must be supplied by DOS reads.
    boot = bytes.fromhex('b800f08ed8a100e08b1e00f0faf4')
    image = (boot.ljust(510,b'\0')+b'\x55\xaa').ljust(1474560,b'\0')
    path = r'C:\TOOLS\GLABIOS.ROM'
    common = dict(command_tail=b'CASE.BIN', seconds=30, capture_diagnostic_log=True)
    reference = run(args.reference.read_bytes(),image,extra_files={},**common)
    assert reference['exit_code']==0 and reference['stop']==1
    old = {'XT386.$07':b'bank seven', 'XT386.UI$':b'menu copy', 'XT387.$00':b'next bank',
           'XT385.UI$':b'out of range', 'XT388.$XA':b'lookalike', 'XT389.TXT':b'unrelated'}
    rows = []
    for name, files in (
        ('valid sibling',{path:rom}),
        ('older scratch sets',{path:rom, **old}),
        ('only current directory',{'GLABIOS.ROM':rom}),
        ('missing',{}),
        ('short',{path:rom[:-1]}),
        ('overlong',{path:rom+b'\0'}),
        ('altered outside tables',{path:rom[:900]+bytes([rom[900]^1])+rom[901:]}),
    ):
        result = run(binary,image,extra_files=files,**common)
        assert result['native_completed'] and result['input_unchanged'],name
        assert not result['handles'] and not result['allocations'] and not result['scratch_exists'], name
        assert result['INT24_restored'] and result['INT09_restored'],name
        assert all(result['readonly_files_unchanged'].values()),name
        if name in ('valid sibling', 'older scratch sets'):
            assert result['state']==reference['state'] and result['exit_code']==0,name
            assert result['file_io'][path]['read']>=16384,name
            assert result['outer_DTA_restored']
            lines = result['stdout'].splitlines()
            assert lines[-1:] == ['Guest halted with interrupts disabled.']
            notice = ' scratch files found. Files left by a stopped XT386 are safe to delete.'
            assert sorted(lines[:-1]) == ([n+notice for n in ('XT386','XT387')] if name=='older scratch sets' else [])
        else:
            assert result['exit_code']==1 and result['state']['retired']==0,name
            assert result['stdout']=='Put the original GLaBIOS 0.4.0 GLABIOS.ROM beside XT386.EXE.\r\n',name
            assert not result['diagnostic_log'] and result['frame_allocation'] is None,name
        rows.append(dict(case=name,status=result['exit_code'],retired=result['state']['retired'],
                         rom_io=result['file_io'].get(path)))
    if b'V2RP0001' in binary:
        exe_path = r'C:\TOOLS\XT386.EXE'
        marker = binary.index(b'V2RP0001')
        expected_size = int.from_bytes(binary[marker+8:marker+10],'little')
        assert 0 < expected_size <= 1536
        intact = run(binary,image,extra_files={path:rom},**common)
        assert intact['file_io'][exe_path]['read']==expected_size
        assert intact['diagnostic_log'].startswith(b'XT386 diagnostic log\r\nSTATUS=0000\r\nSTOP=0001\r\n')
        assert b'FETCH_POLICY=REREAD_CURRENT\r\n' in intact['diagnostic_log']
        rows.append(dict(case='complete report overlay',bytes_read=expected_size))

        user_log = b'Owned by another program.'
        corrupt = run(binary,image,extra_files={path:rom,'XT386.LOG':user_log},
                      writable_files=('XT386.LOG',),
                      file_fail=dict(name=exe_path,operation='read',call=1,error=None,partial=expected_size-1),
                      **common)
        assert corrupt['exit_code']==0 and corrupt['state']==intact['state'] and not corrupt['handles']
        assert corrupt['extra_files']['XT386.LOG']==user_log
        assert corrupt['stdout'].splitlines()==[
            'Guest halted with interrupts disabled.',
            'Could not save XT386.LOG. Check disk space, write access and any existing file.',
        ]
        rows.append(dict(case='short report overlay',bytes_read=expected_size-1))
    (args.out/'result.json').write_text(json.dumps(rows,indent=2))
    print(f'PASS {len(rows)} firmware cases')


if __name__=='__main__':
    main()
