"""Cold native-DOS command utility literals:no guest,overwrite or sparse-hole credit."""
import time
START=time.monotonic()
import argparse,json,hashlib,gzip
from pathlib import Path
from v2_harness import run

def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--rom',type=Path);a=p.parse_args();assert not a.out.exists();a.out.mkdir();cfg=b'INVALID=must-not-open-config\r\n'
    rows=[];r=dict(complete=False,binary_SHA256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),cases=rows,original_bound=120)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    save()
    try:
        cases=[('create1MiB',b' /NEWDISK NEW.IMG 1',None,None,0,1048576),('create126MiB',b' /NEWDISK NEW.IMG 126',None,None,0,132120576),('case-insensitive',b' /newdisk new.img 1',None,None,0,1048576),('collision',b' /NEWDISK NEW.IMG 1',b'FOREIGN_UNTOUCHED',None,80,0)]
        for name,tail in(('zero',b' /NEWDISK NEW.IMG 0'),('65MiB',b' /NEWDISK NEW.IMG 65'),('nonnumeric',b' /NEWDISK NEW.IMG X'),('missing-size',b' /NEWDISK NEW.IMG'),('trailing-arg',b' /NEWDISK NEW.IMG 1 EXTRA')):cases.append((name,tail,None,None,0xff03,0))
        for name,operation,error,partial,wanted,size in(('denied','create',5,None,5,0),('write-error','write',6,31,6,4127),('write-short','write',None,31,0xff02,4127),('commit-error','commit',7,None,7,1048576),('close-error','close',8,None,8,1048576)):
            cases.append((name,b' /NEWDISK NEW.IMG 1',None,dict(name='NEW.IMG',operation=operation,call=2 if operation=='write'else 1,error=error,partial=partial),wanted,size))
        for name,tail,existing,fault,error,size in cases:
            assert time.monotonic()-START<120
            extras={'XT386.CFG':cfg}
            if a.rom:
                extras[r'C:\TOOLS\GLABIOS.ROM']=a.rom.read_bytes()
            if existing is not None:extras['NEW.IMG']=existing
            g=run(a.exe.read_bytes(),bytes(737280),seconds=15,native_guard=16000000,command_tail=tail,extra_files=extras,creatable_files=('NEW.IMG',),file_fail=fault)
            row=dict(name=name,PASS=False,expected_error=error,expected_new_length=size,report=g['report'],state=g['state'],file_io=g['file_io'],faults=g['file_failures']);rows.append(row)
            new=g['extra_files'].get('NEW.IMG');row['actual_new_length']=None if new is None else len(new)
            if new is not None:(a.out/(name+'-new.gz')).write_bytes(gzip.compress(new,mtime=0))
            save();assert g['native_completed']and g['exit_code']==int(bool(error))and f'DOSERR={error:04X}\r\n'in g['report']
            if error==0xff03:
                assert '1-64 MiB or a multiple of 63 up to 504 MiB' in g['stdout']
            assert g['state']['retired']==0 and not g['allocations']and not g['handles']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
            assert g['extra_files']['XT386.CFG']==cfg and g['file_io']['XT386.CFG']==dict(read=0,write=0,seek=0,commit=0)
            if fault and size:
                assert g['file_io']['NEW.IMG']['write'] == size
                assert new is None, (name, 'partial file survived', len(new))
                assert g['deleted_images'] == {'NEW.IMG': (size, True)}
            else:
                assert new==(existing if existing is not None else(bytes(size)if size else None))
                assert not g['deleted_images']
            assert len(g['file_failures'])==int(fault is not None)
            row['PASS']=True;save();print('PASS native command NEWDISK',name,flush=True)
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
