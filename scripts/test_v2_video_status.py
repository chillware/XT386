"""Literal outer video input bytes and cold guest state,not raster timing."""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess
from pathlib import Path
from common import ROOT
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from test_v2_core import literal
from v2_harness import run
from v2_v86_execution_cases import make,BASE

def main():
 p=argparse.ArgumentParser()
 for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False);blob=a.exe.read_bytes();rom=a.rom.read_bytes();H=lambda b:hashlib.sha256(b).hexdigest();rows=[]
 pins={str(x):H(x.read_bytes())for x in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',*sorted((ROOT/'src/v2').glob('*')))if x.is_file()}
 def save(done=False):(a.out/'result.json').write_text(json.dumps(dict(complete=done,cases=rows,source_pins=pins,source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()),seconds=time.monotonic()-START),indent=2)+'\n')
 regs=[0xaabb1234,0xccdd0100,0xeeff03da,0x11223344,0x12347c00,0x33445566,0x778899aa,0xbbcc9000]
 code=b'\xfa'+b''.join(bytes([0x66,0xb8+i])+struct.pack('<I',v)for i,v in enumerate(regs))+bytes.fromhex('68d7089decaae2fcf4');sector=code.ljust(510,b'\0')+b'\x55\xaa'
 cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold);ram[0x7bfe:0x7c00]=bytes.fromhex('d708');ram[0x9000:0x9100]=bytes(range(256));calls=[]
 def port(port,size):assert(port,size)==(0x3da,1);value=len(calls);calls.append(value);assert value<256;return value
 want=literal(regs.copy(),flags=0x8d7,ip=0x7c00+len(code),retired=780);want['registers'][0]=0xaabb12ff;want['registers'][1]=0xccdd0000;want['registers'][7]=0xbbcc9100
 save();g=run(blob,sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,host_video_input=port,seconds=10,native_guard=8000000)
 row=dict(name='all256-real-host-input-bytes',PASS=False,expected=want,actual=g['state'],input_calls=calls,report=g['report']);rows.append(row);save()
 assert g['state']==want and calls==list(range(256))
 assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
 assert g['stop']==1 and g['native_error']==0 and not g['pending']and not g['ISR']and not g['shadow']
 assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
 row['PASS']=True;save();print('PASS all256 raw video status bytes/fullCPU/RAM/cleanup',flush=True)
 def assemble(source,target):
  with target.with_suffix('.stdout').open('xb')as stdout,target.with_suffix('.stderr').open('xb')as stderr:
   c=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(target),str(source)],cwd=ROOT,stdout=stdout,stderr=stderr);row=dict(scope='publicguestassembly',PID=c.pid);rows.append(row);save();row.update(numeric_wait=c.wait(timeout=15),forced=False,EOF=True);save();assert row['numeric_wait']==0
 for pg in(False,True):
  for deny in(False,True):
   # Load DX through a real guest instruction;the template's initialDX is
   # BASE,so the denied instruction must stop after that retired MOV.
   regs=BASE.copy();regs[2]=0x556603da
   if not deny:regs[0]=0xaabbccf9
   name,raw,want,changes,extra,meta=make(f'video-{pg}-{deny}',['mov dx,3dah']+([]if deny else['in al,dx']),regs,0x20002,literal,assemble,a.out,pg=pg,vm_flags=0x20002,tss=True,port=0x3da,bitmap=4 if deny else 0,touches=((16,False),)if pg else(),terminal='in al,dx'if deny else'db 0fh,0bh',retired_body=1 if deny else 2,ip=0x503 if deny else None,stop=5,diag=(13 if deny else 6,0,0))
   sector=bytes.fromhex(raw).ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold)
   ram[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')  # Cold firmware INT 68h vector.
   for at,value in changes.items():ram[at:at+len(value)]=value
   calls=[]
   def port(p,s):assert(p,s)==(0x3da,1);calls.append(p);return 0xf9
   g=run(blob,sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,host_video_input=port,seconds=10,native_guard=16000000)
   row=dict(name=name,PASS=False,expected=want,actual=g['state'],input_calls=calls,report=g['report']);rows.append(row);save()
   assert g['state']==want and g['effective_RAM']==ram and g['screen']==ram[0xb8000:0xbc000]
   assert g['stop']==meta['stop'] and g['protected_diagnostic']==dict(zip(('vector','error','reason'),meta['diagnostic']))
   assert len(calls)==int(not deny)and not g['pending']and not g['ISR']and not g['shadow']
   assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
   row['PASS']=True;save();print('PASS',name,flush=True)
 # Actual guest stores prepare all256 values;no hidden data injection.
 regs=[0xaabb1234,0xccdd0100,0xeeff03d9,0x11223344,0x12347c00,0x33445566,0x77889000,0xbbcc9000]
 code=bytes.fromhex('fa31c0bf0090b90001aafec0e2fb')+b''.join(bytes([0x66,0xb8+i])+struct.pack('<I',v)for i,v in enumerate(regs))+bytes.fromhex('68d7089daceee2fcf4');sector=code.ljust(510,b'\0')+b'\x55\xaa'
 cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold);ram[0x9000:0x9100]=bytes(range(256));ram[0x7bfe:0x7c00]=bytes.fromhex('d708');calls=[]
 def output(p,s,value):assert(p,s)==(0x3d9,1);calls.append(value)
 want=literal(regs.copy(),flags=0x8d7,ip=0x7c00+len(code),retired=1551);want['registers'][0]=0xaabb12ff;want['registers'][1]=0xccdd0000;want['registers'][6]=0x77889100
 g=run(blob,sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,host_video_output=output,seconds=10,native_guard=16000000)
 row=dict(name='all256-real-host-output-bytes',PASS=False,actual=g['state'],expected=want,output_calls=calls,report=g['report']);rows.append(row);save()
 assert g['state']==want and calls==list(range(256))and g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
 assert g['stop']==1 and g['native_error']==0 and not g['pending']and not g['ISR']and not g['shadow']
 assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
 row['PASS']=True;save();print('PASS all256 raw video control bytes/fullCPU/RAM/cleanup',flush=True)
 for pg in(False,True):
  for deny in(False,True):
   regs=BASE.copy();regs[2]=0x556603d9
   name,raw,want,changes,extra,meta=make(f'video-output-{pg}-{deny}',['mov dx,3d9h']+([]if deny else['out dx,al']),regs,0x20002,literal,assemble,a.out,pg=pg,vm_flags=0x20002,tss=True,port=0x3d9,bitmap=2 if deny else 0,touches=((16,False),)if pg else(),terminal='out dx,al'if deny else'db 0fh,0bh',retired_body=1 if deny else 2,ip=0x503 if deny else None,stop=5,diag=(13 if deny else 6,0,0))
   sector=bytes.fromhex(raw).ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold)
   ram[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')  # Cold firmware INT 68h vector.
   for at,value in changes.items():ram[at:at+len(value)]=value
   calls=[];g=run(blob,sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,host_video_output=output,seconds=10,native_guard=16000000)
   row=dict(name=name,PASS=False,actual=g['state'],expected=want,output_calls=calls,report=g['report']);rows.append(row);save()
   assert g['state']==want and g['effective_RAM']==ram and g['screen']==ram[0xb8000:0xbc000]and calls==([]if deny else[0xdd])
   assert g['stop']==meta['stop'] and g['protected_diagnostic']==dict(zip(('vector','error','reason'),meta['diagnostic']))
   assert not g['pending']and not g['ISR']and not g['shadow']
   assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
   row['PASS']=True;save();print('PASS',name,flush=True)
 save(True)

if __name__=='__main__':main()
