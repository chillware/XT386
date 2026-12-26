"""Cold public CRTC register literals; no hardware forwarding or guest patches.

Every IN result is stored by the guest, then complete CPU and effective 8MiB
RAM are compared. The virtual readable register policy is explicit; this is
not a claim that every physical MC6845 register can be read on every card.
"""
import time
START = time.monotonic()
import argparse, gzip, hashlib, json, struct
from pathlib import Path
from common import ROOT
from v2_harness import run
from test_v2_core import literal, owned_firmware
from test_bios_post import initial

SHA = lambda b: hashlib.sha256(b).hexdigest()


def cases(two_banks=False):
    # Expected byte values are literals, not derived from emulator masks.
    for index, written, expected in ((10, 0xff, 0x7f), (11, 0xff, 0x1f),
                                     (12, 0xff, 0x3f), (13, 0x66, 0x66),
                                     (14, 0xff, 0x3f), (15, 0x66, 0x66)):
        yield 'register-%d' % index, [('w', 0x3d4, index),
                                     ('w', 0x3d5, written),
                                     ('r', 0x3d5, expected)]
    yield 'cursor-save-test-restore', [('w', 0x3d4, 15), ('w', 0x3d5, 0x29),
            ('r', 0x3d5, 0x29), ('w', 0x3d5, 0x66), ('r', 0x3d5, 0x66),
            ('w', 0x3d5, 0x29), ('r', 0x3d5, 0x29)]
    yield 'index-low-five-bits', [('w', 0x3d4, 0xef), ('w', 0x3d5, 0x51),
                                 ('r', 0x3d5, 0x51)]
    yield 'independent-cursor-bytes', [('w', 0x3d4, 14), ('w', 0x3d5, 0x21),
            ('w', 0x3d4, 15), ('w', 0x3d5, 0x37), ('r', 0x3d5, 0x37),
            ('w', 0x3d4, 14), ('r', 0x3d5, 0x21)]
    yield 'independent-start-and-cursor', [('w', 0x3d4, 12), ('w', 0x3d5, 0x12),
            ('w', 0x3d4, 14), ('w', 0x3d5, 0x25), ('r', 0x3d5, 0x25),
            ('w', 0x3d4, 12), ('r', 0x3d5, 0x12)]
    if not two_banks:
        yield 'absent-MDA', [('w', 0x3b4, 15), ('w', 0x3b5, 0x66),
                            ('r', 0x3b4, 0xff), ('r', 0x3b5, 0xff),
                            ('r', 0x3ba, 0xff)]
    else:
        for index,written,expected in ((10,0xff,0x7f),(11,0xff,0x1f),
                                       (12,0xff,0x3f),(13,0x51,0x51),
                                       (14,0xff,0x3f),(15,0x66,0x66)):
            yield 'mono-register-%d'%index,[('w',0x3b4,index),
                                           ('w',0x3b5,written),('r',0x3b5,expected)]
        yield 'two-bank-isolation',[('w',0x3d4,14),('w',0x3d5,0x21),
            ('w',0x3b4,15),('w',0x3b5,0x66),('w',0x3d4,15),('w',0x3d5,0x29),
            ('w',0x3b4,14),('w',0x3b5,1),('r',0x3d4,15),('r',0x3b4,14),
            ('r',0x3d5,0x29),('r',0x3b5,1),('w',0x3b4,15),('r',0x3b5,0x66),
            ('w',0x3d4,14),('r',0x3d5,0x21)]
    yield 'BIOS-shape', [('reg', 0, 0x100), ('reg', 1, 0x1f05), ('int', 0x10, 0),
            ('r', 0x3d4, 11), ('w', 0x3d4, 10), ('r', 0x3d5, 0x1f),
            ('w', 0x3d4, 11), ('r', 0x3d5, 5)], {0x460:b'\x05\x1f'}
    yield 'BIOS-active-cursor', [('reg', 0, 0x200), ('reg', 3, 0),
            ('reg', 2, 0x304), ('int', 0x10, 0), ('r', 0x3d4, 15),
            ('w', 0x3d4, 14), ('r', 0x3d5, 0),
            ('w', 0x3d4, 15), ('r', 0x3d5, 0xf4)], {0x450:b'\x04\x03'}
    yield 'BIOS-inactive-cursor', [('reg', 0, 0x200), ('reg', 3, 0x100),
            ('reg', 2, 0x205), ('int', 0x10, 0), ('r', 0x3d4, 0),
            ('w', 0x3d4, 14), ('r', 0x3d5, 0),
            ('w', 0x3d4, 15), ('r', 0x3d5, 0)], {0x452:b'\x05\x02'}
    yield 'BIOS-page-start', [('reg', 0, 0x501), ('int', 0x10, 0),
            ('w', 0x3d4, 12), ('r', 0x3d5, 8),
            ('w', 0x3d4, 13), ('r', 0x3d5, 0),
            ('w', 0x3d4, 14), ('r', 0x3d5, 8),
            ('w', 0x3d4, 15), ('r', 0x3d5, 0)], {0x44e:b'\x00\x10',0x462:b'\x01'}


def main():
    p = argparse.ArgumentParser()
    for n in ('exe', 'rom', 'out'): p.add_argument('--'+n, type=Path, required=True)
    p.add_argument('--only', nargs='+')
    p.add_argument('--both-banks', action='store_true', help='New explicit two-bank policy; old absent-MDA fixture stays version scoped')
    p.add_argument('--removable-firmware',action='store_true',help='Explicit W1 ROM parameter tables/vector inventory;old fixture stays version scoped')
    p.add_argument('--cold-int68', action='store_true', help='Require the current firmware vector after BIOS execution')
    a = p.parse_args(); due = START+120
    a.out.mkdir(parents=True, exist_ok=False)
    exe, rom = a.exe.read_bytes(), a.rom.read_bytes()
    files = [a.exe, a.rom, Path(__file__), ROOT/'scripts/v2_harness.py',
             *sorted((ROOT/'src/v2').glob('*'))]
    pins = {str(f.resolve()): SHA(f.read_bytes()) for f in files if f.is_file()}
    rows = []
    def save(complete=False):
        (a.out/'result.json').write_text(json.dumps(dict(complete=complete,
            EXE=SHA(exe), cases=rows, source_pins=pins,
            source_bookends=all(SHA(Path(k).read_bytes())==v for k,v in pins.items()),
            seconds=time.monotonic()-START, qualification=__doc__), indent=2)+'\n')
    selected = list(cases(a.both_banks))
    if a.only:
        selected = [c for c in selected if c[0] in a.only]
        assert len(selected)==len(a.only)
    for case in selected:
        name,ops=case[:2]
        assert time.monotonic()<due
        ins = [b'\xfa', bytes.fromhex('66b87856adde'),
               bytes.fromhex('66bafecaedfe'), b'\xf9']
        regs = [0xdead5678, 0, 0xfeedcafe, 0, 0x7c00, 0, 0, 0]
        changes = dict(case[2] if len(case)>2 else {}); address = 0x2000; extra_retired=0
        for kind, port, value in ops:
            if kind=='reg':
                ins.append(bytes([0xb8+port])+struct.pack('<H',value))
                regs[port]=(regs[port]&0xffff0000)|value
                continue
            if kind=='int':
                ins.append(bytes([0xcd,port])); extra_retired+=3
                changes[0x7bfa]=struct.pack('<3H',0x7c00+len(b''.join(ins)),0,3)
                continue
            ins.append(b'\xba'+struct.pack('<H',port)); regs[2]=(regs[2]&0xffff0000)|port
            if kind=='w':
                ins += [b'\xb0'+bytes([value]), b'\xee']; regs[0]=(regs[0]&~255)|value
            else:
                ins += [b'\xec', b'\xa2'+struct.pack('<H',address)]
                regs[0]=(regs[0]&~255)|value; changes[address]=bytes([value]);address+=1
        ins.append(b'\xf4'); code=b''.join(ins)
        sector=code.ljust(510,b'\0')+b'\x55\xaa'; assert len(sector)==512
        image=sector+bytes(737280-512); (a.out/(name+'.img')).write_bytes(image)
        cold=owned_firmware(initial(sector,rom,9))
        if a.removable_firmware:
            from test_v2_floppy_media import removable_firmware
            cold=removable_firmware(cold)
        expected_ram=bytearray(cold)
        if a.cold_int68 and any(kind == 'int' for kind, _, _ in ops):
            expected_ram[0x1a0:0x1a4] = bytes.fromhex('80ff00f0')
        for at,value in changes.items(): expected_ram[at:at+len(value)]=value
        expected=literal(regs,flags=3,ip=0x7c00+len(code),retired=len(ins)+extra_retired)
        g=run(exe,image,initial_RAM=cold,seconds=max(.1,min(15,due-time.monotonic())),native_guard=32000000)
        row=dict(name=name,PASS=False,expected=expected,expected_RAM_SHA256=SHA(expected_ram),
                 actual={k:v for k,v in g.items() if k not in ('effective_RAM','scratch','screen','foreign_file')})
        rows.append(row); save()
        try:
            assert g['state']==expected,(name,g['state'],expected)
            assert g['effective_RAM']==expected_ram and g['scratch']==bytes(8388608)
            assert g['screen']==expected_ram[0xb8000:0xbc000]
            assert g['stop']==1 and g['exit_code']==0
            assert g['pending']==g['ISR']==g['shadow']==0
            assert not g['allocations'] and not g['handles'] and not g['scratch_exists']
            assert g['INT24_restored'] and g['input_unchanged']
        except BaseException:
            for k in ('effective_RAM','scratch','screen'):
                (a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
            raise
        row['PASS']=True; save(); print('PASS',name,flush=True)
    save(True)


if __name__=='__main__': main()
