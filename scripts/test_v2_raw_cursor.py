"""Selected original GLaBIOS AH03 raw-index contract, not a universal BIOS rule.

All256 input bytes are checked against actual retained ROM execution. Cold
public v2 cases compare literal full architecture/RAM, not v1's old BH guard.
"""
import time
START=time.monotonic()
import argparse,hashlib,json,struct
from pathlib import Path
from common import ROOT
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from test_v2_core import literal
from v2_harness import run
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16
from unicorn.x86_const import *

def main():
 p=argparse.ArgumentParser()
 for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
 rom=a.rom.read_bytes();blob=a.exe.read_bytes();H=lambda b:hashlib.sha256(b).hexdigest()
 assert H(rom)=='21ad46a0bcf85261c283f9b00d5871984c0c1aabcc8a76d59d1d59bf11ec840d'
 assert rom[0x104b:0x104d]==bytes.fromhex('faf1')
 assert rom[0x11fa:0x120b]==bytes.fromhex('928ac79897d1e7928b9550008b0e6000c3')
 pins={str(x):H(x.read_bytes())for x in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',*sorted((ROOT/'src/v2').glob('*')))if x.is_file()};rows=[]
 def save(done=False):(a.out/'result.json').write_text(json.dumps(dict(complete=done,scope=__doc__,cases=rows,source_pins=pins,source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()),seconds=time.monotonic()-START),indent=2)+'\n')
 save()
 # Execute the unmodified original dispatcher through its actual IRET. The
 # literal index uses signed BH and DS0040 offset wrap, not unsigned BH*2.
 u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(0xfe000,rom)
 seed=bytes((i*13+(i>>8)*31+7)&255 for i in range(0x10000));u.mem_write(0x400,seed)
 def at(page):return ((0x50+2*(page if page<128 else page-256))&65535)+0x400
 for page in range(256):
  assert time.monotonic()-START<90
  for reg,v in((UC_X86_REG_CS,0xf000),(UC_X86_REG_DS,0x2345),(UC_X86_REG_ES,0x3456),(UC_X86_REG_SS,0x2000),(UC_X86_REG_SP,0xff00),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_AX,0x30d),(UC_X86_REG_BX,page*256+0x7e),(UC_X86_REG_CX,0xaabb),(UC_X86_REG_DX,0xccdd),(UC_X86_REG_DI,0x7654)):u.reg_write(reg,v)
  u.mem_write(0x2ff00,struct.pack('<HHH',0x7000,0,0x8d7));u.emu_start(0xff066,0x7000,count=80)
  assert u.reg_read(UC_X86_REG_IP)==0x7000 and u.reg_read(UC_X86_REG_SP)==0xff06
  assert u.reg_read(UC_X86_REG_CX)==int.from_bytes(seed[0x60:0x62],'little')
  assert u.reg_read(UC_X86_REG_DX)==int.from_bytes(seed[at(page)-0x400:at(page)-0x400+2],'little')
  assert [u.reg_read(r)for r in(UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_DI,UC_X86_REG_EFLAGS)]==[0x30d,page*256+0x7e,0x2345,0x3456,0x7654,0x8d7]
 rows.append(dict(name='unmodified-original-ROM-dispatch-all256-BH',PASS=True));save()
 for page in(0,7,8,0x2b,0x57,0x7f,0x80,0xd7,0xd8,0xff):
  regs=[0xaabb030d,0xccdd2222,0xeeff3333,0x1122007e+(page<<8),0x12347c00,0x33445566,0x778899aa,0xbbccddee]
  # initial_RAM is a comparison template,not guest-state injection. Establish
  # each input by real public guest stores before loading the seed registers.
  store=(bytes.fromhex('b800108ec026c706')+struct.pack('<H',at(page)-0x10000)+bytes.fromhex('fdbeb800008ec0')if at(page)>=65536 else bytes.fromhex('c706')+struct.pack('<H',at(page))+bytes.fromhex('fdbe'))
  code=bytes.fromhex('fa66c706cc0020fe00f0')+store+bytes.fromhex('c70660041234')+b''.join(bytes([0x66,0xb8+i])+struct.pack('<I',v)for i,v in enumerate(regs))+bytes.fromhex('68d7089dcd33f4')
  sector=code.ljust(510,b'\0')+b'\x55\xaa';cold=owned_removable_firmware(initial(sector,rom,9))
  cold[0xcc:0xd0]=bytes.fromhex('20fe00f0');cold[at(page):at(page)+2]=bytes.fromhex('fdbe');cold[0x460:0x462]=bytes.fromhex('1234')
  want=literal(regs.copy(),flags=0x8d7,ip=0x7c00+len(code),retired=23 if at(page)>=65536 else 19);want['registers'][1]=0xccdd3412;want['registers'][2]=0xeeff3412 if page==8 else 0xeeffbefd
  ram=bytearray(cold);ram[0x7bfa:0x7c00]=struct.pack('<HHH',0x7c00+len(code)-1,0,0x8d7)
  g=run(blob,sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=4000000)
  row=dict(name=f'cold-raw-query-BH{page:02x}',PASS=False,expected=want,actual=g['state'],report=g['report']);rows.append(row);save()
  assert g['state']==want,(row['name'],g['state'],want)
  assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)and g['screen']==ram[0xb8000:0xbc000]
  assert g['stop']==1 and g['native_error']==0 and not g['pending']and not g['ISR']and not g['shadow']
  assert g['native_completed']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
  row['PASS']=True;save();print('PASS',row['name'],flush=True)
 save(True)

if __name__=='__main__':main()
