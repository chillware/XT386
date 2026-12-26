"""Literal native state/A20/cache-expiry controls, not v2 guest execution."""
import time
START=time.monotonic()
import argparse,hashlib,json,struct,subprocess
from pathlib import Path
from common import ROOT
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_INTR
from unicorn.x86_const import *

BASE=0x10000
SHA=lambda b:hashlib.sha256(b).hexdigest()
NAMES=('boot map flush gate arch end regs segs bases limits access attrs gdtr idtr cr0 cr2 cr3 eip flags retired a20 cpl pending isr shadow physical tlb segments window length references dirty pages keys memo_refs ram_limit tlb_groups nonempty').split()


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    inputs=[ROOT/'src/v2/memory.inc',ROOT/'src/v2/state.inc',Path(__file__)]
    pins={str(p):SHA(p.read_bytes())for p in inputs}
    for p in inputs:(a.out/p.name).write_bytes(p.read_bytes())
    source='''cpu 8086
bits 16
org 100h
returned: hlt
%include "src/v2/memory.inc"
%include "src/v2/state.inc"
section .text
v2_read_page: int 0f0h
ret
v2_write_page: int 0f0h
ret
section .data
abi db 'V2ST0002'
dw v2_cpu_boot_state,v2_map_physical,v2_tlb_flush,v2_set_a20
dw v2_arch_begin,v2_arch_end,v2_regs,v2_segments,v2_segment_bases,v2_segment_limits
dw v2_segment_access,v2_segment_attributes,v2_gdtr,v2_idtr,v2_cr0,v2_cr2,v2_cr3
dw v2_eip,v2_eflags,v2_retired,v2_a20,v2_cpl
dw v2_clock_pending,v2_irq_inservice,v2_interrupt_shadow
dw v2_physical_frames,v2_tlb_frames,v2_segment_frames,v2_window_frame,v2_window_length
dw v2_frame_reference,v2_frame_dirty,v2_frame_pages
dw v2_segment_page_keys,v2_segment_references
dw v2_ram_limit_hi
dw v2_tlb_frame_groups,v2_tlb_nonempty
section .bss
; The production direct-fetch state is normally supplied by the CPU core.
; This native-only helper must bind it too,not omit the invalidation stores.
v2_direct_frame resw 1
v2_direct_safe_end resw 1
v2_buffer_safe_end resw 1
v2_fetch_window resb 15
'''
    asm,binary=a.out/'helper.asm',a.out/'helper.COM';asm.write_text(source)
    argv=[str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(binary),str(asm)]
    with (a.out/'build.stdout').open('xb')as out,(a.out/'build.stderr').open('xb')as err:
        child=subprocess.Popen(argv,cwd=ROOT,stdout=out,stderr=err);build=dict(PID=child.pid,argv=argv)
        (a.out/'build.json').write_text(json.dumps(build));build['numeric_wait']=child.wait(timeout=30)
        (a.out/'build.json').write_text(json.dumps(build))
    assert build['numeric_wait']==0
    blob=binary.read_bytes();abi=dict(zip(NAMES,struct.unpack_from('<'+str(len(NAMES))+'H',blob,blob.index(b'V2ST0002')+8)))
    assert abi['end']-abi['arch']==142
    rows=[]
    def passed(name):
        rows.append(dict(case=name,PASS=True));(a.out/'result.json').write_text(json.dumps(dict(complete=False,cases=rows)));print('PASS',name,flush=True)
    def fresh():
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576)
        u.mem_write(BASE,b'\xa5'*65536);u.mem_write(BASE+256,blob)
        for reg,value in ((UC_X86_REG_CS,BASE>>4),(UC_X86_REG_DS,BASE>>4),(UC_X86_REG_SS,BASE>>4),(UC_X86_REG_ES,0x3000),(UC_X86_REG_BP,0x789a)):
            u.reg_write(reg,value)
        def forbidden(machine,number,unused):raise AssertionError(('State helpers cannot perform native provider I/O',number))
        u.hook_add(UC_HOOK_INTR,forbidden)
        return u
    def call(u,name):
        assert time.monotonic()-START<120
        u.reg_write(UC_X86_REG_SP,0xeffe);u.reg_write(UC_X86_REG_EFLAGS,0x202);u.mem_write(BASE+0xeffe,b'\x00\x01')
        u.emu_start(BASE+abi[name],BASE+256,count=30000)
        assert (u.reg_read(UC_X86_REG_DS),u.reg_read(UC_X86_REG_SS),u.reg_read(UC_X86_REG_SP),u.reg_read(UC_X86_REG_BP))==(BASE>>4,BASE>>4,0xf000,0x789a)
        return u.reg_read(UC_X86_REG_EFLAGS)&1
    u=fresh();call(u,'boot')
    expected=bytearray(142)
    struct.pack_into('<I',expected,16,0x7c00)
    for i in range(6):struct.pack_into('<I',expected,68+i*4,65535)
    expected[92:98]=bytes([0x93,0x9b,0x93,0x93,0x93,0x93]);expected[98:104]=b'\x01'*6
    struct.pack_into('<H',expected,104,65535);struct.pack_into('<H',expected,110,1023)
    struct.pack_into('<I',expected,116,0x10);struct.pack_into('<I',expected,128,0x7c00)
    struct.pack_into('<I',expected,132,0x202);expected[140]=1
    assert bytes(u.mem_read(BASE+abi['arch'],142))==expected
    # Device acceptance state is not silently changed by the CPU-only helper.
    assert bytes(u.mem_read(BASE+abi['pending'],3))==b'\xa5'*3
    passed('exact full post-BIOS architecture/high halves/caches/tables/flags')

    for gate,raw,want in ((1,0x100008,0x100008),(0,0x100008,8),(0,0x1f0123,0xf0123),
            (0,0x300123,0x200123),(0,0x700123,0x600123),(1,0x7fffff,0x7fffff),
            (0,0x7fffff,0x6fffff),(0,0xfffff,0xfffff)):
        u=fresh();call(u,'boot');u.mem_write(BASE+abi['a20'],bytes([gate]))
        old=bytes(u.mem_read(BASE+abi['arch'],142))
        u.reg_write(UC_X86_REG_AX,raw&65535);u.reg_write(UC_X86_REG_DX,raw>>16)
        assert call(u,'map')==0 and (u.reg_read(UC_X86_REG_DX)<<16|u.reg_read(UC_X86_REG_AX))==want
        assert bytes(u.mem_read(BASE+abi['arch'],142))==old
        passed('physical gate '+str(gate)+' '+hex(raw)+' -> '+hex(want))
    for raw in (0x800000,0x900000,0xffffffff):
        u=fresh();call(u,'boot');u.mem_write(BASE+abi['a20'],b'\0');u.reg_write(UC_X86_REG_AX,raw&65535);u.reg_write(UC_X86_REG_DX,raw>>16)
        assert call(u,'map')==1 and u.reg_read(UC_X86_REG_AX)==0xfe01
        passed('physical bound '+hex(raw)+' retains explicit native frontier')

    # Native helper hardware-profile parameters,not a guest RAM patch or CPU
    # execution proof. The cold config BIOS tests cover actual parser inputs.
    for mb in(1,2,4,8):
        for gate,address in((1,mb*1048576-1),(1,mb*1048576),(0,0x100008),(1,0x100008)):
            u=fresh();call(u,'boot');u.mem_write(BASE+abi['ram_limit'],struct.pack('<H',mb*16));u.mem_write(BASE+abi['a20'],bytes([gate]))
            old=bytes(u.mem_read(BASE+abi['arch'],142));u.reg_write(UC_X86_REG_AX,address&65535);u.reg_write(UC_X86_REG_DX,address>>16)
            wanted=address if gate else address&~0x100000;outside=address>=8388608 or wanted>=mb*1048576
            assert call(u,'map')==int(outside)
            assert u.reg_read(UC_X86_REG_AX)==(0xfe01 if outside else wanted&65535)
            if not outside:assert u.reg_read(UC_X86_REG_DX)==wanted>>16
            assert bytes(u.mem_read(BASE+abi['arch'],142))==old
            passed('configured physicalRAM '+str(mb)+'MiB/A20'+str(gate)+' '+hex(address))

    for action,oldgate,request,cleared in (('flush',1,None,True),('gate',1,0,True),('gate',0,1,True),('gate',1,1,False),('gate',1,2,False)):
        u=fresh();call(u,'boot');u.mem_write(BASE+abi['a20'],bytes([oldgate]))
        u.mem_write(BASE+abi['physical'],b'\x31\x42'*2048)
        u.mem_write(BASE+abi['nonempty'],b'\1\0')
        u.mem_write(BASE+abi['tlb'],b'\x55\xaa'*8192)
        u.mem_write(BASE+abi['tlb_groups'],b'\x12\x84'*128)
        u.mem_write(BASE+abi['segments'],b'\x01\x30'*6)
        u.mem_write(BASE+abi['keys'],b'\x34\x02'*6)
        u.mem_write(BASE+abi['memo_refs'],b'\x88\x77'*6)
        u.mem_write(BASE+abi['window'],struct.pack('<HH',0x3001,15))
        u.mem_write(BASE+abi['references'],b'\x01'*128);u.mem_write(BASE+abi['dirty'],b'\x01'*128)
        u.mem_write(BASE+abi['pages'],b'\x34\x02'*128)
        u.mem_write(BASE+abi['pending'],bytes([1,3,2]))
        old=bytearray(u.mem_read(BASE+abi['arch'],142))
        if request is not None:u.reg_write(UC_X86_REG_AX,request)
        cf=call(u,action);assert cf==int(request==2)
        if request==2:assert u.reg_read(UC_X86_REG_AX)==0xfe04
        elif action=='gate':old[140]=request
        assert bytes(u.mem_read(BASE+abi['arch'],142))==old
        assert bytes(u.mem_read(BASE+abi['physical'],4096))==b'\x31\x42'*2048
        # Rights carry validity. Flush retains the other arrays and eviction hints.
        tlb=bytearray(b'\x55\xaa'*8192)
        if cleared:tlb[8192:12288]=bytes(4096)
        assert u.mem_read(BASE+abi['tlb'],16384)==tlb
        assert int.from_bytes(u.mem_read(BASE+abi['nonempty'],2),'little')==int(not cleared)
        assert bytes(u.mem_read(BASE+abi['tlb_groups'],256))==b'\x12\x84'*128
        assert bytes(u.mem_read(BASE+abi['segments'],12))==(bytes(12)if cleared else b'\x01\x30'*6)
        assert bytes(u.mem_read(BASE+abi['keys'],12))==(b'\xff'*12 if cleared else b'\x34\x02'*6)
        assert bytes(u.mem_read(BASE+abi['memo_refs'],12))==(bytes(12)if cleared else b'\x88\x77'*6)
        assert bytes(u.mem_read(BASE+abi['window'],4))==(bytes(4)if cleared else struct.pack('<HH',0x3001,15))
        assert bytes(u.mem_read(BASE+abi['references'],128))==b'\x01'*128 and bytes(u.mem_read(BASE+abi['dirty'],128))==b'\x01'*128
        assert bytes(u.mem_read(BASE+abi['pages'],256))==b'\x34\x02'*128
        assert bytes(u.mem_read(BASE+abi['pending'],3))==bytes([1,3,2])
        passed(action+' '+str(request)+' preserves RAM ownership/pending/ISR/shadow and exact invalidation')
    result=dict(complete=True,cases=rows,source_pins=pins,source_bookends=all(SHA(Path(k).read_bytes())==v for k,v in pins.items()),helper_SHA256=SHA(blob),helper_bytes=len(blob),seconds=time.monotonic()-START,qualification=__doc__)
    (a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n');assert result['source_bookends'];print(json.dumps({k:v for k,v in result.items()if k not in ('cases','source_pins')}))


if __name__=='__main__':main()
