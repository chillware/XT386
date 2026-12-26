"""Cold public stop-count endpoint/clock-curve literals;not Windows or native timing."""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess
from pathlib import Path
from common import ROOT
from build_v2 import layout
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();assert not a.out.exists()
    exe=a.exe.read_bytes();m=layout(exe[32:]);target=m['stop_at_retired']
    assert target>=4
    rows=[];record=dict(complete=False,EXE=hashlib.sha256(exe).hexdigest(),target=target,cases=rows,scope=__doc__,bound=120)
    a.out.mkdir()
    def save():(a.out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    save()
    for name,code in(('register-loop',bytes.fromhex('fa31c040ebfd')),('checked-CWD-loop',bytes.fromhex('fab8018099ebfd')),('early-HLT',bytes.fromhex('fa31c040f4'))):
        assert time.monotonic()-START<120
        boot=code.ljust(510,b'\0')+b'\x55\xaa';image=boot+bytes(737280-512)
        cold=owned_removable_firmware(initial(boot,a.rom.read_bytes(),9));machine=[None]
        def observe(u,pc,size,unused):machine[0]=(u,0x10100+m['data_file_offset']+m['arch']+136)
        def clock():return 10 if machine[0]is None else 10+int.from_bytes(machine[0][0].mem_read(machine[0][1],4),'little')//4096
        g=run(exe,image,initial_RAM=cold,observer=observe,observer_points=('step',),host_clock=clock,seconds=60,native_guard=1000000000)
        endpoint=name!='early-HLT';n=target if endpoint else 4
        increments=(n-2+1)//2 if endpoint else 1
        ax=increments&65535
        flags=2|(0x80 if ax&0x8000 else 0)|(0x40 if ax==0 else 0)|(4 if (ax&255).bit_count()%2==0 else 0)|(0x10 if ax&15==0 else 0)|(0x800 if ax==0x8000 else 0)
        ip=(0x7c04 if n&1 else 0x7c03)if name=='register-loop'else 0x7c05
        want=literal([ax,0,0,0,0x7c00,0,0,0],flags=flags,ip=ip,retired=n)
        if name=='checked-CWD-loop':want=literal([0x8001,0,0xffff,0,0x7c00,0,0,0],flags=2,ip=0x7c05 if n&1 else 0x7c04,retired=n)
        row=dict(name=name,PASS=False,actual=g['state'],expected=want,stop=g['stop'],pending=g['pending'],ISR=g['ISR'],report=g['report']);rows.append(row);save()
        assert g['state']==want,(name,g['state'],want)
        assert g['effective_RAM']==cold and g['scratch']==bytes(8388608)
        assert g['native_completed']and g['exit_code']==0 and g['stop']==(22 if endpoint else 1)
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
        stamps=min(30,n//1000000);assert f'MILLION_STAMPS={stamps:04X}\r\n'in g['report']
        for i in range(1,stamps+1):assert f'MILLION_{i}_TICKS={i*1000000//4096:08X}\r\n'in g['report']
        assert g['pending']==int(n>=4096)and g['ISR']==g['shadow']==0
        row['PASS']=True;save()
    if target<10:
        record.update(complete=True,seconds=time.monotonic()-START,flat32_scope='Target precedes the nine-instruction protected-mode setup');save()
        print('PASS exact early endpoint and real-mode controls');return
    # Independent public flat-CS32 loop: nine setup instructions,then INC/JMP.
    # Its interval must clip just like the real/V86 fast lane;the small target
    # deliberately falls between normal256-instruction sample boundaries.
    source=a.out/'flat32-loop.asm';sector=a.out/'flat32-loop.sector'
    source.write_text('''cpu 386
bits 16
org 7c00h
cli
lgdt [gdt_ptr]
mov eax,11h
mov cr0,eax
jmp dword 8:entry
bits 32
entry:
mov ax,10h
mov ds,ax
mov ss,ax
mov eax,100h
again: inc eax
jmp short again
align 8
gdt: dq 0
db 0ffh,0ffh,0,0,0,09ah,0cfh,0
db 0ffh,0ffh,0,0,0,092h,0cfh,0
gdt_ptr: dw 23
dd gdt
db 'COUNT32!'
dd again,gdt
times 510-($-$$) db 0
dw 0aa55h
''')
    with(a.out/'flat32-build.stdout').open('xb')as stdout,(a.out/'flat32-build.stderr').open('xb')as stderr:
        child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(source),'-o',str(sector)],stdout=stdout,stderr=stderr)
        record['flat32_build']=dict(PID=child.pid);save()
        record['flat32_build'].update(numeric_wait=child.wait(timeout=10),forced=False,EOF=True);save()
    assert record['flat32_build']['numeric_wait']==0
    boot=sector.read_bytes();ip,gdt=struct.unpack_from('<II',boot,boot.index(b'COUNT32!')+8)
    cold=owned_removable_firmware(initial(boot,a.rom.read_bytes(),9));ram=bytearray(cold)
    ram[gdt+13]=0x9b;ram[gdt+21]=0x93
    value=(0x100+(target-9+1)//2)&0xffffffff
    flags=2|(0x80 if value&0x80000000 else 0)|(0x40 if value==0 else 0)|(4 if (value&255).bit_count()%2==0 else 0)|(0x10 if value&15==0 else 0)|(0x800 if value==0x80000000 else 0)
    want=literal([value,0,0,0,0x7c00,0,0,0],flags=flags,ip=ip+((target-9)&1),retired=target)
    want.update(segments=[0,8,16,16,0,0],bases=[0]*6,limits=[65535]+[0xffffffff]*3+[65535]*2,attributes=[1]+[0xc1]*3+[1]*2,cr0=0x11,tables=[[23,gdt],[0x3ff,0]])
    g=run(exe,boot+bytes(737280-512),initial_RAM=cold,host_clock=lambda:10,seconds=10,native_guard=100000000,retain_incomplete=True)
    row=dict(name='flat32-register-loop',PASS=False,actual=g['state'],expected=want,stop=g['stop'],report=g['report']);rows.append(row);save()
    assert g['state']==want,(row['name'],g['state'],want)
    assert g['effective_RAM']==ram and g['scratch']==bytes(8388608)
    assert g['native_completed']and g['exit_code']==0 and g['stop']==22
    assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
    assert g['pending']==g['ISR']==g['shadow']==0
    stamps=min(30,target//1000000)
    assert f'MILLION_STAMPS={stamps:04X}\r\n'in g['report']
    for i in range(1,stamps+1):assert f'MILLION_{i}_TICKS=00000000\r\n'in g['report']
    row['PASS']=True;save()
    record.update(complete=True,seconds=time.monotonic()-START);save();print('PASS exact endpoint,curve,early stop,pending IRQ,full CPU/RAM and cleanup')


if __name__=='__main__':main()
