"""Cold outer-DOS disk-file ownership failures,not guest/CPU success proof."""
import time
START=time.monotonic()
import argparse,hashlib,json
from pathlib import Path
from v2_harness import run

CFG=b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n'

def cases():
    for name,cfg in(
        ('unknown-key',b'UNKNOWN=1\r\n'),('unsupported-RAM',b'RAM_MB=16\r\n'),
        ('duplicate-disk',CFG+b'HDD0=OTHER.IMG\r\n'),('empty-path',b'HDD0= \r\n'),
        ('path-too-long',b'HDD0='+b'A'*128+b'\r\n'),('oversize-config',b';'+b'A'*1023),
        ('embedded-NUL',CFG+b'\0UNKNOWN=1\r\n'),
        ('duplicate-RAM',CFG+b'RAM_MB=4\r\n'),
        ('duplicate-COM1',CFG+b'COM1=UART\r\nCOM1=NONE\r\n'),
        ('unknown-COM1',CFG+b'COM1=UNRECOGNIZED\r\n'),
        ('empty-COM1',CFG+b'COM1= \r\n'),
        ('COM1-trailing-token',CFG+b'COM1=UART EXTRA\r\n'),
        ('duplicate-MOUSE_HOST',CFG+b'COM1=MOUSE\r\nMOUSE_HOST=NONE\r\nMOUSE_HOST=INT33\r\n'),
        ('unknown-MOUSE_HOST',CFG+b'COM1=MOUSE\r\nMOUSE_HOST=UNKNOWN\r\n'),
        ('empty-MOUSE_HOST',CFG+b'COM1=MOUSE\r\nMOUSE_HOST= \r\n'),
        ('backend-without-mouse',CFG+b'MOUSE_HOST=INT33\r\nCOM1=UART\r\n'),
        ('MOUSE_HOST-trailing-token',CFG+b'COM1=MOUSE\r\nMOUSE_HOST=NONE EXTRA\r\n'),
        ('zero-RAM',b'RAM_MB=0\r\n'),
        ('nine-RAM',b'RAM_MB=9\r\n'),
        ('RAM-trailing-token',b'RAM_MB=8 EXTRA\r\n'),
        ('duplicate-folder',b'FLOPPY_DIR=FIRST\r\nFLOPPY_DIR=SECOND\r\n'),
        ('empty-folder',b'FLOPPY_DIR= \r\n'),
        ('folder-too-long',b'FLOPPY_DIR='+b'A'*128+b'\r\n'),
        ('folder-control-byte',b'FLOPPY_DIR=BAD\x01PATH\r\n')):
        yield name,cfg,65536,None,0xff03,True
    for name,size in(('empty-disk',0),('partial-cylinder',65537)):
        yield name,CFG,size,None,0xff03,True
    yield 'missing-disk',CFG,None,None,2,True
    yield 'readonly-disk',CFG,65536,None,5,False
    for name,operation,call,error,partial,expected in(
        ('config-open-denied','open',1,5,None,5),
        ('config-size-error','seek',1,6,None,6),
        ('config-rewind-error','seek',2,7,None,7),
        ('config-read-error','read',1,8,4,8),
        ('config-short-read','read',1,None,4,0xff02),
        ('config-close-error','close',1,9,None,9)):
        yield name,CFG,65536,dict(name='XT386.CFG',operation=operation,call=call,error=error,partial=partial),expected,True
    yield 'disk-size-error',CFG,65536,dict(name='FIXED.IMG',operation='seek',call=1,error=10,partial=None),10,True

def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    assert not a.out.exists();a.out.mkdir();exe=a.exe.read_bytes();image=bytes.fromhex('faf4').ljust(510,b'\0')+b'\x55\xaa';image+=bytes(737280-512)
    result=dict(complete=False,binary_SHA256=hashlib.sha256(exe).hexdigest(),cases=[],original_bound=60)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    save()
    try:
        for name,cfg,size,fault,error,writable in cases():
            assert time.monotonic()-START<60
            extras={'XT386.CFG':cfg}
            if size is not None:extras['FIXED.IMG']=bytes(size)
            g=run(exe,image,seconds=10,native_guard=4000000,extra_files=extras,writable_files=('FIXED.IMG',)if writable and size is not None else(),file_fail=fault)
            row=dict(name=name,PASS=False,expected_error=error,report=g['report'],state=g['state'],exit=g['exit_code'],handles=g['handles'],allocations=g['allocations'],faults=g['file_failures']);result['cases'].append(row);save()
            assert g['native_completed']and g['exit_code']==1
            assert f'DOSERR={error:04X}\r\n'in g['report']and 'STATUS=0001\r\n'in g['report']
            assert g['state']['retired']==0 and not g['handles']and not g['allocations']
            assert g['extra_files']==extras and g['input_unchanged']and g['INT24_restored']and not g['scratch_exists']
            assert len(g['file_failures'])==int(fault is not None)
            row['PASS']=True;save();print('PASS cold file ownership',name,flush=True)
        result['complete']=True
    except BaseException as e:result['error']=repr(e);raise
    finally:result['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
