"""Observe native heartbeat draws and guest state with each readout setting."""
import argparse
import json
from pathlib import Path
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('exe','rom','out'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    args.out.mkdir(parents=True,exist_ok=False)
    body=bytes.fromhex('fab90000e2fee2fef4')
    sector=body.ljust(510,b'\0')+b'\x55\xaa'
    image=sector.ljust(737280,b'\0')
    cold=owned_removable_firmware(initial(sector,args.rom.read_bytes(),9))
    exe=args.exe.read_bytes()
    rows=[]
    reference=None
    for name,config,draws in [('absent',None,2),('on',b'READOUT=ON\r\n',2),
            ('off',b'readout= off ; hide speed\r\n',0),('invalid',b'READOUT=MAYBE\r\n',None),
            ('duplicate',b'READOUT=OFF\r\nREADOUT=ON\r\n',None)]:
        result=run(exe,image,initial_RAM=cold,extra_files={} if config is None else {'XT386.CFG':config},
                   seconds=30,native_guard=128000000)
        assert result['native_completed'] and not result['handles'] and not result['allocations']
        fields=dict(line.split('=',1) for line in result['report'].splitlines() if '=' in line)
        actual=int(fields['HEARTBEATS'],16)
        if draws is None:
            assert result['exit_code']==1 and fields['DOSERR']=='FF03' and result['state']['retired']==0
        else:
            assert (actual,result['stop'],result['exit_code'])==(draws,1,0)
            observed=(result['state'],result['screen'],result['effective_RAM'])
            if reference is None:
                reference=observed
            else:
                assert observed==reference
        rows.append(dict(case=name,draws=actual,exit_code=result['exit_code']))
    (args.out/'result.json').write_text(json.dumps(dict(passed=len(rows),cases=rows),indent=2))
    print('PASS five readout settings and exact guest endpoints')

if __name__=='__main__':
    main()
