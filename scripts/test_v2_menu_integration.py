"""Cold public main-loop menu/drive-change/shutdown literals.

Native host keyboard packets enter the actual owned IRQ9 handler. Outer DOS
answers file APIs only. No virtual registers, RAM or UI flag is injected.
Hosted integration is separate from the pending native desktop witness.
"""
import time
START=time.monotonic()
import argparse,json,hashlib,struct,gzip
from pathlib import Path
from build_v2 import layout
from v2_harness import run
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_bios_post import initial

def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.out.mkdir(exist_ok=False);rows=[]
    r=dict(complete=False,cases=rows,scope=__doc__,binary_SHA256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),bound=60)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    save()
    try:
        policy_called=False
        def open_menu(u,layout):
            nonlocal policy_called
            retired=0x10100+layout['data_file_offset']+layout['arch']+136
            if not policy_called and int.from_bytes(u.mem_read(retired,4),'little')==256:
                policy_called=True
                return (1,12)
            return None

        def menu_keys(u,layout):
            text=bytes(u.mem_read(0xb8000,4000))[::2]
            if b'1 Insert floppy' in text:
                return keys
            return ()

        for name in('shutdown','insert-change-read','standard-to-dmf'):
            dmf=name=='standard-to-dmf'
            prefix=bytes.fromhex('fab9ff0090e2fd') # exactly512 retirements
            code=prefix+bytes.fromhex('ebfe')if name=='shutdown'else prefix+bytes.fromhex('b8001631d2cd13a300929c5b891e0292b80102b90100bb0090cd13a304929c5b891e0692b80102b90100bb0090cd1366a10090f4')
            if dmf:
                # Observe disk change (AH06) before reading DMF sector 21.
                code=code.replace(bytes.fromhex('b90100'),bytes.fromhex('b9154f'))
            sectors=18 if dmf else 9
            size=1474560 if dmf else 737280
            sector=code.ljust(510,b'\0')+b'\x55\xaa';image=sector+bytes(size-512);cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),sectors));want=bytearray(cold)
            expected=literal([0,0,0,0,0x7c00,0,0,0],ip=0x7c07,retired=512)
            keys=(0x0534,)if name=='shutdown'else(0x0231,0x0332,0x011b)
            extras={'XT386.CFG':b'RAM_MB=8\r\nFLOPPY_DIR=.\r\n'}
            if layout(a.exe.read_bytes()[32:]).get('external_rom'):
                extras[r'C:\TOOLS\GLABIOS.ROM'] = a.rom.read_bytes()
            if name!='shutdown':
                want[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')  # Disk BIOS use materializes the firmware vector.
                extras.update({'DISKA.IMG':b'\x7e\xa1'+bytes(737278),'DISKB.IMG':b'\x7e\xb1'+bytes(737278)})
                expected=literal([0xb17e,1,0,0x9000,0x7c00,0,0,0],flags=0x46,ip=0x7c00+len(code),retired=569)
                payload=extras['DISKB.IMG'][:512]
                if dmf:
                    payload=b'\x7e\xb1'+bytes((17*i+31)&255 for i in range(2,512))
                    tail=(79*2*21+20)*512
                    extras['DISKB.IMG']=bytes(tail)+payload+bytes(21*512)
                    expected['registers'][0]=int.from_bytes(payload[:4],'little')
                    expected['registers'][1]=0x4f15
                want[0x9000:0x9200]=payload
                struct.pack_into('<4H',want,0x9200,0x600,0x47,0x600,0x47)
                struct.pack_into('<6H',want,0x7bf4,0x46,1,0,0x7c00+len(code)-5,0,0x46)
                struct.pack_into('<H',want,0x7bfe,0x47) # last PUSHF scratch slot
                # Final INT13 reuses that slot,so its caller FLAGS (CF1) is
                # replaced by the stub's actual cleared Carry Flag.
                struct.pack_into('<H',want,0x7bfe,0x46)
            policy_called=False
            requests=(dict(outer_irq9_packets=((1,1,12),)) if name=='shutdown'
                      else dict(outer_irq9_policy=open_menu))
            if name=='shutdown':
                requests['keyboard_words']=keys
            else:
                # Device pin makes the actual menu visible before BIOS words
                # are offered. Never inject a guest memory or media change.
                requests['keyboard_policy']=menu_keys
            g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,seconds=15,native_guard=16000000,extra_files=extras,**requests)
            row=dict(name=name,PASS=False,expected=expected,actual={k:v for k,v in g.items()if k not in('effective_RAM','scratch','screen','foreign_file','extra_files')});rows.append(row)
            for n in('effective_RAM','scratch','screen'):(a.out/(name+'-'+n+'.gz')).write_bytes(gzip.compress(g[n],mtime=0))
            save();assert g['state']==expected,(g['state'],expected)
            diff=[(i,x,y)for i,(x,y)in enumerate(zip(want,g['effective_RAM']))if x!=y];row['RAM_differences']=diff[:64];save()
            assert g['effective_RAM']==want and g['screen']==want[0xb8000:0xbc000],diff[:64]
            assert g['extra_files']==extras and g['native_completed']and g['exit_code']==0 and g['stop']==(20 if name=='shutdown'else 1)
            assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['outer_DTA_restored']and g['input_unchanged']
            assert g['pending']==g['ISR']==g['shadow']==0 and not g['outer_keyboard_remaining']
            assert len(g['outer_IRQ09_events'])==1 and not g['outer_IRQ09_remaining']and g['outer_IRQ09_active']is None
            row['PASS']=True;save();print('PASS cold menu integration',name,flush=True)
        for action, keys, status in (('insert', (0x0231, 0x0231, 0x011b), 6),
                                     ('eject', (0x0332, 0x011b), 0x80)):
            # Request five sectors after the menu. No data should be copied.
            code = prefix + bytes.fromhex('b80502b90100ba0000bb0090cd139c5bf4')
            sector = code.ljust(510, b'\0') + b'\x55\xaa'
            cold = owned_removable_firmware(initial(sector, a.rom.read_bytes(), 9))
            extras = {'XT386.CFG': b'RAM_MB=8\r\nFLOPPY_DIR=.\r\n',
                      'OTHER.IMG': bytes([0x55]) * 737280}
            if layout(a.exe.read_bytes()[32:]).get('external_rom'):
                extras[r'C:\TOOLS\GLABIOS.ROM'] = a.rom.read_bytes()
            policy_called = False
            g = run(a.exe.read_bytes(), sector.ljust(737280, b'\0'), initial_RAM=cold,
                    host_clock=lambda: 0, seconds=10, native_guard=16000000, extra_files=extras,
                    outer_irq9_policy=open_menu, keyboard_policy=menu_keys)
            regs = g['state']['registers']
            assert regs[0] == status << 8 and regs[3] & 1, (action, hex(regs[0]), regs[3])
            assert g['effective_RAM'][0x441] == status
            assert g['effective_RAM'][0x9000:0x9a00] == cold[0x9000:0x9a00]
            assert g['native_completed'] and g['exit_code'] == 0 and g['stop'] == 1
            assert g['extra_files'] == extras and not g['handles'] and not g['allocations']
            rows.append(dict(name=action+'-failed-read-count', PASS=True, status=status))
            print('PASS', action, 'failed five-sector read')
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
