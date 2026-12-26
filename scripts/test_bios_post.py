import argparse,gzip,hashlib,json,struct

from common import ROOT

from test_clock_masked import platform
from test_extended_memory import BIOS16

def owned_firmware(e, memory_entry=False):
 # Independent literal boot-template expectation for the existing selected
 # BIOS13/BIOS10 entry profile. Never copied from the executing blob or RAM.
 e[0x40:0x44]=bytes.fromhex('20fe00f0');e[0x4c:0x50]=bytes.fromhex('00fe00f0')
 e[0xffe00:0xffe17]=bytes.fromhex('cdf35589e5509c5883e00136836606fe36094606585dcf')
 e[0xffe20:0xffe29]=bytes.fromhex('fbcdf4cf')+b'XT10V'
 if memory_entry:
  e[0x54:0x58]=bytes.fromhex('40fe00f0')
  e[0xffe40:0xffe57]=bytes.fromhex('cdf55589e5509c5883e04136836606be36094606585dcf')
 return e

def initial(sector,rom,spt):
 e=platform(sector)+bytearray(7*1048576);e[0xfe000:0x100000]=rom
 # Standalone POST gives the debugger notification an IRET at F000:FF80.
 # This is the expected cold image, never an input to the executing guest.
 struct.pack_into('<HH',e,0x68*4,0xff80,0xf000)
 offsets=struct.unpack_from('<31H',rom,0x1ee3)
 # Source0.4.0 INT_IRQ default vector is FF23. It collides with our owned
 # IRQ program, so the declared profile maps these defaults to a frontier.
 assert {i for i,o in enumerate(offsets) if o==0xff23}=={0,1,3,4,6,7,10,11,12,13,15}
 for i,o in enumerate(offsets):struct.pack_into('<HH',e,i*4,0xffd0 if o==0xff23 else o,0xf000)
 e[0xfefcb]=spt;e[0x20:0x24]=bytes.fromhex('00ff00f0');e[0x70:0x74]=bytes.fromhex('80ff00f0');e[0x24:0x28]=bytes.fromhex('b0ff00f0');e[0x58:0x5c]=bytes.fromhex('90ff00f0')
 irq=(ROOT/'src/bios_irq.bin').read_bytes();e[0xfff00:0xfff00+len(irq)]=irq;e[0xfff80]=0xcf;e[0xfff90:0xfffaf]=BIOS16;e[0xfffb0:0xfffb9]=bytes.fromhex('50cdf2b020e62058cf');return e
