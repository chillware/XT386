"""Literal late fixed-file errors and BIOS CHS/range errors,full CPU/RAM/disk."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from v2_harness import run
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware as owned_firmware
from test_bios_post import initial

def main():
    p=argparse.ArgumentParser();p.add_argument('--exe',type=Path,required=True);p.add_argument('--rom',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--extent-verify',action='store_true',help='Check the raw-image extent-only verification policy')
    p.add_argument('--batched',action='store_true',help='Use literal partial/error results at the actual batched DOS boundary')
    a=p.parse_args()
    assert not a.out.exists();a.out.mkdir();exe=a.exe.read_bytes();rom=a.rom.read_bytes();cfg=b'RAM_MB=8\r\nHDD0=FIXED.IMG\r\n';disk=bytes(1048576)
    rows=[];result=dict(complete=False,binary_SHA256=hashlib.sha256(exe).hexdigest(),cases=rows,original_bound=120)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    def check(name,code,source,expected,changes,wanted_disk,fault=None,native_error=0,unreached_read=False):
        assert time.monotonic()-START<120
        sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+source+bytes(737280-512-len(source));cold=owned_firmware(initial(sector,rom,9));cold[0x475]=1;ram=bytearray(cold)
        for at,raw in changes.items():ram[at:at+len(raw)]=raw
        g=run(exe,image,initial_RAM=cold,host_clock=lambda:0,seconds=30,native_guard=32000000,extra_files={'XT386.CFG':cfg,'FIXED.IMG':disk},writable_files=('FIXED.IMG',),file_fail=fault)
        row=dict(name=name,PASS=False,expected=expected,actual={k:g[k]for k in('state','stop','native_error','report','file_io','file_failures','handles','allocations','pending','ISR','shadow')});rows.append(row)
        for n in('effective_RAM','scratch'):(a.out/(name+'-'+n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
        (a.out/(name+'-disk.gz')).write_bytes(gzip.compress(g['extra_files']['FIXED.IMG'],mtime=0));save()
        assert g['state']==expected,(name,g['state'],expected)
        assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000],name
        assert g['extra_files']=={'XT386.CFG':cfg,'FIXED.IMG':wanted_disk},name
        # A returned emulator stop uses outer product status2;loader failure
        # status1 is a different boundary. The native error stays separately5/etc.
        assert g['native_completed']and g['exit_code']==(2 if native_error else 0)and g['native_error']==native_error and g['stop']==(3 if native_error else 1)
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        assert g['pending']==g['ISR']==g['shadow']==0 and len(g['file_failures'])==int(fault is not None and not unreached_read)
        if unreached_read:assert g['file_io']['FIXED.IMG']['read']==0
        row['PASS']=True;save();print('PASS cold fixed transfer error',name,flush=True)
    save()
    try:
        for name,ax,cx,dx,bx,error in(
            ('zero-count',0x0200,1,0x80,0x9000,1),('count129',0x0281,1,0x80,0x9000,1),
            ('sector0',0x0201,0,0x80,0x9000,4),('sector33',0x0301,33,0x80,0x9000,4),
            ('head4',0x0201,1,0x480,0x9000,4),('cylinder16',0x0201,0x1001,0x80,0x9000,4),
            ('end-of-media',0x0202,0x0f20,0x380,0x9000,4),('buffer-limit',0x0201,1,0x80,0xff00,9),
            ('fixed-floppy-media-probe',0x1800,0x7fa0,0x8d80,0x0cee,1),
            ('verify-ignores-buffer',0x0401,1,0x80,0xffff,0)):
            code=b'\xfa'+b''.join(bytes((0xb8+i,))+struct.pack('<H',v)for i,v in enumerate((ax,cx,dx,bx)))+bytes.fromhex('cd13f4');out_ax=error<<8 if error else 1;flags=2|int(bool(error))
            expected=literal([out_ax,cx,dx,bx,0x7c00,0,0,0],flags=flags,ip=0x7c00+len(code),retired=19)
            extent=a.extent_verify and ax==0x0401
            fault=dict(name='FIXED.IMG',operation='read',call=1,error=8,partial=128) if extent else None
            check(name,code,b'',expected,{0x474:bytes([error]),0x7bf4:struct.pack('<6H',flags,out_ax,0,0x7c00+len(code)-1,0,flags)},disk,
                  fault=fault,unreached_read=extent)
        code=bytes.fromhex('fab80302b90200ba0000bb0090cd13b80303b91f00ba8000bb0090cd13b80304cd13b80302bb00a0cd13f4');source=bytes((i*37+11)&255 for i in range(1536))
        errors=(
            ('write2-error-prefix','write',2,5,128,5,640,0,0x0303,0x9000,23,0x7c1d),
            ('write2-short-prefix','write',2,None,128,0xff02,640,0,0x0303,0x9000,23,0x7c1d),
            ('write2-seek-error','seek',3,6,None,6,512,0,0x0303,0x9000,23,0x7c1d),
            ('write1-commit-error','commit',1,7,None,7,512,0,0x0303,0x9000,23,0x7c1d),
            ('verify2-read-error','read',2,8,128,8,1536,0,0x0403,0x9000,37,0x7c22),
            ('readback2-short','read',5,None,128,0xff02,1536,512,0x0203,0xa000,52,0x7c2a))
        if a.batched:
            assert a.extent_verify
            errors=(
                ('batch-write-error-prefix','write',1,5,640,5,640,0,0x0303,0x9000,23,0x7c1d),
                ('batch-write-short-prefix','write',1,None,640,0xff02,640,0,0x0303,0x9000,23,0x7c1d),
                ('batch-write-seek-error','seek',2,6,None,6,0,0,0x0303,0x9000,23,0x7c1d),
                ('batch-write-commit-error','commit',1,7,None,7,1536,0,0x0303,0x9000,23,0x7c1d),
                ('batch-read-short-prefix','read',1,None,640,0xff02,1536,512,0x0203,0xa000,52,0x7c2a),
                ('batch-read-error-unknown-count','read',1,8,640,8,1536,0,0x0203,0xa000,52,0x7c2a),
            )
        for name,operation,call,error,partial,expected_error,written,loaded,request,bx,retired,return_ip in errors:
            if a.extent_verify and name=='verify2-read-error':continue  # covered by the isolated no-read fixture above
            if a.extent_verify and name=='readback2-short':call=2
            expected=literal([request,31,128,bx,0x7bfa,0,0,0],ip=0xfe00,retired=retired);expected['segments'][1]=0xf000;expected['bases'][1]=0xf0000
            wanted=bytearray(disk);wanted[15360:15360+written]=source[:written]
            changes={0x9000:source,0x7bf4:struct.pack('<6H',2,3,0,return_ip,0,2)}
            if loaded:changes[0xa000]=source[:loaded]
            fault=dict(name='FIXED.IMG',operation=operation,call=call,error=error,partial=partial)
            check(name,code,source,expected,changes,bytes(wanted),fault,expected_error)
        if a.batched:
            # Make the destination frame resident and distinguish restoration
            # from zero-fill or replaying the contents of the input image.
            warm=bytes.fromhex('bf00a0 b98001 b8adde f3ab b91f00')
            # The short sector's tail must restore a distinct prior pattern.
            direct_code=code[:0x22]+warm+code[0x22:]
            for name,error,loaded in (('direct-read-short-restore',None,512),('direct-read-error-restore',8,0)):
                return_ip=0x7c2a+len(warm)
                expected=literal([0x0203,31,128,0xa000,0x7bfa,0,0,0xa300],ip=0xfe00,retired=57)
                expected['segments'][1]=0xf000;expected['bases'][1]=0xf0000
                prior=bytes.fromhex('adde')*384+bytes(1536-768)
                changes={0x9000:source,0xa000:source[:loaded]+prior[loaded:],0x7bf4:struct.pack('<6H',2,3,0,return_ip,0,2)}
                wanted=bytearray(disk);wanted[15360:16896]=source
                fault=dict(name='FIXED.IMG',operation='read',call=1,error=error,partial=640)
                check(name,direct_code,source,expected,changes,bytes(wanted),fault,8 if error else 0xff02)
        result['complete']=True
    except BaseException as e:result['error']=repr(e);raise
    finally:result['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
