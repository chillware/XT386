"""Literal cold master/slave8259 command programming before Windows retry.

Intel8259A231468-003 pp9..18. CPU/RAM expectations and command values are
public literals,not a Python device implementation or candidate-derived state.
Existing two real sources are the timer and keyboard;unused inputs are quiet.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


def cases():
    # W=port/value,R=port/independent expected byte. Init phases are literal.
    init=[('w',0x20,0x11),('w',0x21,0x50),('w',0x21,4),('w',0x21,1),
          ('w',0xa0,0x11),('w',0xa1,0x58),('w',0xa1,2),('w',0xa1,1)]
    result=[('quiet-reset-banks',[('r',0x20,0),('r',0x21,0),('r',0xa0,0),('r',0xa1,0xff)],{})]
    for port in(0x21,0xa1):
        result.append((f'mask-all-bits-{port:x}',[v for value in(0,1,2,4,8,16,32,64,128,0xa5,255)for v in(('w',port,value),('r',port,value))],{'mask'+str(port>>7):255}))
    result +=[
      ('Windows-dual-remap',init+[('w',0x20,0x6b),('w',0xa0,0x6b),('r',0x20,0),('r',0xa0,0),('r',0x21,0),('r',0xa1,0)],{'vector0':0x50,'vector1':0x58,'cascade0':4,'cascade1':2,'special0':1,'special1':1,'read0':1,'read1':1,'mask1':0}),
      ('single-AEOI-ignored-vector-low', [('w',0x20,0x13),('w',0x21,0x73),('w',0x21,3),('r',0x21,0),('w',0x20,0xb),('r',0x20,0)],{'vector0':0x70,'icw1_0':0x13,'icw4_0':3,'read0':1}),
      ('OCW3-remember-and-ESMM', [('w',0xa0,0x6b),('r',0xa0,0),('w',0xa0,0x0a),('r',0xa0,0),('w',0xa0,0x4b),('r',0xa0,0)],{'special1':0,'read1':1}),
      ('OCW2-priority-and-auto-rotate', [('w',0x20,0xc3),('w',0x20,0x80),('w',0xa0,0xc5),('w',0xa0,0x80),('w',0x20,0),('r',0x20,0),('r',0xa0,0)],{'lowest0':3,'lowest1':5,'rotate1':1}),
      # Specific rotate-EOI explicitly sets the requested bottom priority,
      # even though the selected ISR bit is already clear. It is not a NOP.
      ('EOI-no-inservice-and-specific-rotation',[('w',p,c)for p in(0x20,0xa0)for c in(0x20,0x21,0x60,0xa0,0xe0,0x40)]+[('r',0x20,0),('r',0xa0,0)],{'lowest0':0,'lowest1':0}),
      ('poll-empty-once',[('w',0x20,0xc),('r',0x20,0),('r',0x20,0),('w',0xa0,0xc),('r',0xa0,0),('r',0xa0,0)],{'poll_irq0':255,'poll_irq1':255}),
      ('level-input-domain-closed',[('x',0x20,0x19)],{}),
      ('MCS85-domain-closed',[('x',0x20,0x10)],{}),
    ]
    for value in(0,0x81,9,0x11):
        result.append((f'ICW4-partial-then-closed-{value}',init[:3]+[('x',0x21,value)],{'vector0':0x50,'phase0':4}))
    return result


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--first-only',action='store_true');a=p.parse_args();a.out.mkdir(exist_ok=False)
    rows=[];d=dict(complete=False,EXE=hashlib.sha256(a.exe.read_bytes()).hexdigest(),cases=rows,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(d,indent=2)+'\n')
    configs=cases()[:1]if a.first_only else cases()
    try:
        for name,ops,changed in configs:
            assert time.monotonic()-START<120
            regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x17000,0x12345678,0xabcdef01,0x88772000]
            prefix=['cli','push word 8d7h','popf']+[f'mov {r},{v}'for r,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]
            body=[];witness=[];closed=False
            for op,port,value in ops:
                if op=='w':body +=[f'mov al,{value}',f'out {port},al'];regs[0]=(regs[0]&~255)|value
                elif op=='x':
                    body +=[f'mov al,{value}','tested:',f'out {port},al'];regs[0]=(regs[0]&~255)|value;closed=True;break
                else:body +=[f'in al,{port}','stosb'];regs[0]=(regs[0]&~255)|value;witness.append(value)
            regs[7]+=len(witness)
            text='bits 16\norg 7c00h\n'+'\n'.join(prefix+body+['hlt'])+'\nend:\ndb "PICLIT01"\ndw end,'+('tested'if closed else'end')+'\ntimes 510-($-$$)db 0\ndw 0aa55h\n'
            src=a.out/(name+'.asm');dst=a.out/(name+'.sector');src.write_text(text)
            subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],check=True,timeout=10)
            raw=dst.read_bytes();end,tested=struct.unpack_from('<2H',raw,raw.index(b'PICLIT01')+8);want=literal(regs,flags=0x8d7,ip=tested if closed else end,retired=len(prefix)+len(body)-(2 if closed else -1))
            cold=owned_removable_firmware(initial(raw,a.rom.read_bytes(),18));ram=bytearray(cold);ram[0x7bfe:0x7c00]=bytes.fromhex('d708');ram[0x2000:0x2000+len(witness)]=bytes(witness)
            g=run(a.exe.read_bytes(),raw+bytes(1474560-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=16000000)
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],RAM_equal=g['effective_RAM']==ram,PIC_expected_changes=changed,PIC=g.get('PIC8259'),report=g['report']);rows.append(row);save()
            assert g['state']==want and row['RAM_equal'],(name,want,g['state'],row['RAM_equal'])
            expected_pic={n+str(bank):0 for bank in(0,1)for n in('vector','icw1_','icw4_','cascade','phase','lowest','special','rotate','poll','poll_irq','key_hold','mask','read')}
            expected_pic.update(vector0=8,vector1=0x70,icw1_0=0x11,icw1_1=0x11,icw4_0=1,icw4_1=1,cascade0=4,cascade1=2,lowest0=7,lowest1=7,mask1=255,extra_IRR=0,slave_IRR=0,slave_ISR=0,selected_IRQ=0)
            expected_pic.update(changed);row['PIC_expected']=expected_pic;save()
            assert g['PIC8259']==expected_pic,(name,expected_pic,g['PIC8259'])
            assert g['native_completed']and g['exit_code']==(2 if closed else 0)and g['stop']==(2 if closed else 1)and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT09_restored']and g['INT24_restored']and g['input_unchanged']
            assert g['pending']==g['ISR']==g['shadow']==0
            row['PASS']=True;save()
        d['complete']=True;print('PASS',len(rows),'cold literal dual-PIC command/CPU/fullRAM cases',flush=True)
    except BaseException as e:d['error']=repr(e);raise
    finally:d['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
