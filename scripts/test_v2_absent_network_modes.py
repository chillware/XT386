"""Cold literal permission-first probes for explicitly unpopulated ports."""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,os,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run
from v2_v86_execution_cases import BASE
from v2_v86_interrupt_cases import make


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only')
    inventory=p.add_mutually_exclusive_group()
    inventory.add_argument('--empty-inport',action='store_true',help='No InPort card at ports 238h to 23Fh')
    inventory.add_argument('--empty-display',action='store_true',help='No optional display receiver at 17C6h')
    inventory.add_argument('--empty-pos',action='store_true',help='Empty MCA POS and adjacent installer-probe inventory')
    inventory.add_argument('--empty-ethercard',action='store_true',help='Absent EtherCard station-address probes')
    inventory.add_argument('--empty-hp',action='store_true',help='Absent HP Ethernet adapter signature probes')
    inventory.add_argument('--empty-depca',action='store_true',help='Absent DEPCA station-address ROM probes')
    inventory.add_argument('--empty-opl',action='store_true',help='Absent Ad Lib index/data writes and status read')
    inventory.add_argument('--empty-sb',action='store_true',help='Absent Sound Blaster FM status and DSP data reads')
    inventory.add_argument('--empty-3com',action='store_true',help='Absent EtherLink III card at the Setup ID port')
    inventory.add_argument('--empty-token-ring',action='store_true',help='Absent Token Ring word discovery registers')
    inventory.add_argument('--empty-8390',action='store_true',help='Absent 8390 probe receivers and EtherLink II base configuration')
    p.add_argument('--after-8390',action='store_true',help='Use the deliberate 0300h byte-write admission in the older HP overlap test')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    H=lambda b:hashlib.sha256(b).hexdigest()
    pins={str(q):H(q.read_bytes())for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/v2_v86_interrupt_cases.py',*sorted((ROOT/'src/v2').glob('*.inc')))}
    r=dict(PID=os.getpid(),complete=False,cases=[],source_pins=pins,outer_seconds=300,guest_seconds=10)
    (a.out/'executing-test.py').write_bytes(Path(__file__).read_bytes())
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
    def build(src,dest):
        with dest.with_suffix('.stdout').open('xb')as out,dest.with_suffix('.stderr').open('xb')as err:
            argv=[str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin','-o',str(dest),str(src)]
            child=subprocess.Popen(argv,cwd=ROOT,stdout=out,stderr=err);rec=dict(PID=child.pid,argv=argv);r.setdefault('builds',[]).append(rec);save()
            try:rec.update(numeric_wait=child.wait(timeout=10),forced=False)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:wait=child.wait(timeout=2)
                except subprocess.TimeoutExpired:child.kill();wait=child.wait(timeout=2)
                rec.update(numeric_wait=wait,forced=True,reason='NASM timeout');save();raise
            save();assert rec['numeric_wait']==0
    def check(name,sector,cold,want,changes,stop=1,gp=0):
        expected=bytearray(cold)
        for at,v in changes.items():expected[at:at+len(v)]=v
        row=dict(name=name,complete=False,expected=want,expected_RAM_SHA256=H(expected));r['cases'].append(row);save()
        (a.out/(name+'-expected.gz')).write_bytes(gzip.compress(expected,mtime=0))
        g=run(a.exe.read_bytes(),sector+bytes(737280-512),initial_RAM=cold,host_clock=lambda:0,seconds=10,native_guard=32000000)
        row['actual']={k:g[k]for k in('state','stop','exit_code','native_completed','GP_delivery','pending','ISR','shadow','PIC')}
        for k in('effective_RAM','scratch','screen'):
            if g[k]is not None:(a.out/(name+'-'+k+'.gz')).write_bytes(gzip.compress(g[k],mtime=0))
        save();assert g['state']==want,(name,g['state'],want)
        assert g['effective_RAM']==expected,(name,'fullRAM',[(hex(i),x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],expected))if x!=y][:20])
        assert g['scratch']==bytes(8388608)and g['screen']==cold[0xb8000:0xbc000]
        assert g['native_completed']and g['stop']==stop and g['exit_code']==(0 if stop==1 else 2)
        assert g['GP_delivery']['count']==gp
        if gp:assert g['GP_delivery']['primary_vector']==13 and g['GP_delivery']['primary_error']==0
        assert not g['pending']and not g['ISR']and not g['shadow']
        assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']and g['outer_DTA_restored']
        row['complete']=True;save();print('PASS',name,flush=True)
    save()
    try:
        if a.empty_opl and a.only in (None,'REAL-OPL-absent'):
            code=bytes.fromhex('fa 66b8ddccbbaa 66bb00000000 66ba8803aa99 f8 '
                               'b004 ee 42 b060 ee 4a b004 ee 42 b080 ee 4a ec 88c3 '
                               'b002 ee 42 b0ff ee 4a b004 ee 42 b021 ee 4a ec 88c7 f4')
            sector=code.ljust(510,b'\0')+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9))
            want=literal([0xaabbccff,0,0x99aa0388,0xffff,0x7c00,0,0,0],
                         flags=6,ip=0x7c00+len(code),retired=34)
            check('REAL-OPL-absent',sector,cold,want,{})
        if a.empty_display and a.only in (None,'REAL-17C6-read'):
            code=bytes.fromhex('fa66b8ddccbbaa66bac617aa99ecf4')
            sector=code.ljust(510,b'\0')+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9))
            want=literal([0xaabbccff,0,0x99aa17c6,0,0x7c00,0,0,0],
                         ip=0x7c00+len(code),retired=5)
            check('REAL-17C6-read',sector,cold,want,{})
        if a.empty_pos and a.only in (None,'REAL-XGA-POS-absent'):
            code=bytes.fromhex('fa66b8ddccbbaa b0df e694 b0ff e694 b008 e696 ba0001 ec ba0101 ec e496 f4')
            sector=code.ljust(510,b'\0')+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9))
            want=literal([0xaabbccff,0,0x101,0,0x7c00,0,0,0],ip=0x7c00+len(code),retired=14)
            check('REAL-XGA-POS-absent',sector,cold,want,{})
        ports=(0x17c6,) if a.empty_display else tuple(range(0x238,0x240))if a.empty_inport else(0xa20,0xa24,0xa28,0xa2c,0xa30,0xa34)
        if a.empty_pos:
            pos_ports=(0x94,0x96,*range(0x100,0x108))
            probe_ports=(0x298,0x299,0x1ee0,0x56e0,0xaae0,0xe2e0,0xf000,0xf001)
            ports=(*pos_ports,*probe_ports)
        if a.empty_depca:
            ports=(0x20c,0x30c)
        if a.empty_opl:
            ports=(0x388,)
        if a.empty_sb:
            ports=(0x218,0x21a,0x258,0x25a,0x278,0x27a)
        if a.empty_3com:
            ports=(0x110,)
        configs=[(bits,pg,port,prefix,'read')for bits in(16,32)for pg in(False,True)for port in ports for prefix in(False,True)]
        extra=tuple((port,'write')for port in ports)+((0x237,'neighbor'),(0x240,'neighbor'),(0x823e,'alias'),(0x23e,'wide'),(0x23e,'immediatePIC'))if a.empty_inport else((0xa21,'neighbor'),(0x8a20,'alias'),(0xa20,'wide'),(0xa20,'write'),(0xa20,'immediatePIC'))
        if not (a.empty_inport or a.empty_display or a.empty_pos or a.empty_ethercard or a.empty_hp or a.empty_depca):
            extra+=((0xa29,'neighbor'),(0xa38,'neighbor'),(0xa28,'wide'),(0xa34,'write'))
        if a.empty_display:
            extra=((0x17c5,'neighbor'),(0x17c7,'neighbor'),(0x57c6,'alias'),
                   (0x17c6,'wide'),(0x17c6,'write'))
        if a.empty_pos:
            extra=tuple((port,'write')for port in pos_ports)+((0x93,'neighbor'),(0x95,'neighbor'),
                  (0x97,'neighbor'),(0xff,'neighbor'),(0x108,'neighbor'),(0x4094,'alias'),
                  (0x94,'wide'),(0x100,'wide'),(0xe000,'alias'),(0xf002,'neighbor'),
                  (0xf000,'wide'),(0xf000,'closed-write'),(0xf001,'closed-write'),
                  (0x297,'neighbor'),(0x29a,'neighbor'),(0x4298,'alias'),
                  (0x298,'wide'),(0x298,'closed-write'),(0x299,'closed-write'),
                  (0x56e1,'neighbor'),(0x16e0,'alias'),(0x56e0,'wide'),(0x56e0,'closed-write'))
        if a.empty_ethercard:
            station_ports=tuple(base+offset for base in range(0x200,0x400,0x20)
                                if base!=0x3c0 for offset in (8,9,10))
            configs=[(16,False,port,False,'read')for port in station_ports]
            configs.extend((bits,pg,0x288,prefix,'read') for bits in (16,32)
                           for pg in (False,True) for prefix in (False,True)
                           if bits==32 or pg or prefix)
            extra=((0x1e8,'neighbor'),(0x408,'neighbor'),(0x8288,'alias'),
                   (0x287,'neighbor'),(0x28b,'neighbor'),(0x288,'wide'),(0x288,'closed-write'))
        if a.empty_hp:
            signature_ports=tuple(base+offset for base in range(0x100,0x3c0,0x20)
                                  for offset in (0,1,2,3))
            configs=[(16,False,port,False,'read')for port in signature_ports]
            configs.extend((bits,pg,0x300,prefix,'read') for bits in (16,32)
                           for pg in (False,True) for prefix in (False,True)
                           if bits==32 or pg or prefix)
            extra=((0x11f,'neighbor'),(0x3a4,'neighbor'),(0x8300,'alias'),
                   (0x304,'neighbor'),(0x300,'wide'),(0x300,'write' if a.after_8390 else 'closed-write'))
        if a.empty_depca:
            extra=((0x20b,'neighbor'),(0x20d,'neighbor'),(0x30b,'neighbor'),(0x30d,'neighbor'),
                   (0x830c,'alias'),(0x30c,'wide'),(0x30c,'closed-write'))
        if a.empty_opl:
            extra=((0x388,'write'),(0x389,'write'),(0x387,'closed-write'),
                   (0x38a,'closed-write'),(0x8388,'closed-write'),(0x388,'wide'))
        if a.empty_sb:
            extra=((0x217,'neighbor'),(0x219,'neighbor'),(0x21b,'neighbor'),(0x27b,'neighbor'),
                   (0x8218,'alias'),(0x218,'wide'),(0x218,'closed-write'),(0x21a,'closed-write'))
        if a.empty_3com:
            extra=((0x110,'write'),(0x10f,'neighbor'),(0x111,'neighbor'),(0x8110,'alias'),
                   (0x111,'closed-write'),(0x110,'wide'),(0x110,'wide-out'))
        if a.empty_token_ring:
            bases=(0x1a20,0x2a20,0x3a20,0x3a40,0x3a60,0x3a80,0x3aa0,0x4ae0)
            configs=[(bits,pg,base+offset,False,'word-read')
                     for bits in (16,32) for pg in (False,True) for base in bases for offset in (2,4)]
            extra=((0x1a24,'neighbor'),(0x1a25,'wide'),(0x1a26,'wide'),(0x1a24,'wide-out'),(0x1a24,'dword-read'),(0x5a24,'wide'))
        if a.empty_8390:
            bases=(0x300,0x320,0x340,0x360)
            probes=tuple(base+offset for base in bases for offset in (5,6,7))+(0x703,)
            configs=[(bits,pg,port,False,'read')
                     for bits in (16,32) for pg in (False,True) for port in probes]
            extra=tuple((base,'command-roundtrip')for base in bases)+(
                (0x304,'neighbor'),(0x303,'closed-write'),(0x305,'wide'),
                (0x300,'wide-out'),(0x703,'closed-write'),(0x704,'neighbor'),(0x8703,'alias'))
        configs += [(bits,pg,port,False,kind)for bits in(16,32)for pg in(False,True)for port,kind in extra]
        for bits,pg,port,prefix,kind in configs:
            name=f'PM{bits}-PG{int(pg)}-{port:04X}-P{int(prefix)}-{kind}'
            if a.only and name!=a.only:continue
            assert time.monotonic()-START<280
            prep=['cli']
            if pg:prep+=['mov dword [9000h],0a003h','mov dword [0a018h],6003h','mov dword [0a01ch],7003h','mov eax,9000h','mov cr3,eax']
            prep+=['lgdt [7d80h]',f'mov eax,{0x80000011 if pg else 0x11}','mov cr0,eax','jmp 8:entry']
            before=['mov ax,10h','mov ds,ax','mov es,ax','mov ss,ax','mov esp,7000h','mov eax,0aabbccddh','mov ebx,11223344h','mov ecx,55667788h',f'mov edx,{0x99aa0000|port}','push dword 8d7h','popfd']
            operation={'wide':'in ax,dx','wide-out':'out dx,ax','write':'out dx,al',
                       'word-read':'in ax,dx','dword-read':'in eax,dx',
                       'command-roundtrip':'mov al,21h\nout dx,al\nin al,dx',
                       'closed-write':'out dx,al','immediatePIC':'in al,20h'}.get(
                           kind,('db 66h\n'if prefix else'')+'in al,dx')
            text='bits16\norg 7c00h\n'+'\n'.join(prep)+'\ntimes 100h-($-$$) db 0\nbits '+str(bits)+'\nentry:\n'+'\n'.join(before)+'\nio_site:\n'+operation+'\nhlt\nfinish:\ntimes 180h-($-$$) db 0\ndw 17h\ndd 7da0h\ndb "QIOPM001"\ndw io_site,finish\ntimes 1a0h-($-$$) db 0\ndq 0\ndb 0ffh,0ffh,0,0,0,09ah,'+('40h'if bits==32 else'0')+',0\ndb 0ffh,0ffh,0,0,0,092h,0,0\ntimes 510-($-$$) db 0\ndw 0aa55h\n'
            text=text.replace('bits16','bits 16');src=a.out/(name+'.asm');dest=a.out/(name+'.sector');src.write_text(text,encoding='utf-8');build(src,dest);sector=dest.read_bytes();tag=sector.index(b'QIOPM001');site,end=struct.unpack_from('<2H',sector,tag+8)
            # Unclaimed ISA slots return all ones and ignore output.
            empty = port >= 0x100 and not 0x3b0 <= port <= 0x3df and kind in ('neighbor','alias','wide','wide-out','write','closed-write','dword-read')
            success=empty or kind in('read','immediatePIC','word-read','command-roundtrip')or(
                (a.empty_inport or a.empty_pos or a.empty_opl or a.empty_3com or (a.empty_hp and a.after_8390))and kind=='write')
            eax={'read':0xaabbccff,'immediatePIC':0xaabbcc00,'word-read':0xaabbffff,
                 'command-roundtrip':0xaabbccff}.get(kind,0xaabbccdd)
            if empty:
                if kind in ('neighbor','alias'):eax=0xaabbccff
                if kind=='wide':eax=0xaabbffff
                if kind=='dword-read':eax=0xffffffff
            regs=[eax,0x55667788,0x99aa0000|port,0x11223344,0x7000,0,0,0]
            completion=4 if kind=='command-roundtrip' else 2 if success else 0
            want=literal(regs,flags=0x8d7,ip=end if success else site,retired=len(prep)+len(before)+completion);want.update(segments=[0x10,8,0x10,0x10,0,0],tables=[[23,0x7da0],[1023,0]],cr0=0x80000011 if pg else 0x11,cr3=0x9000 if pg else 0)
            want['attributes'][1]=0x41 if bits==32 else 1
            changes={0x7dad:b'\x9b',0x7db5:b'\x93',0x6ffc:struct.pack('<I',0x8d7)}
            if pg:changes.update({0x9000:struct.pack('<I',0xa023),0xa018:struct.pack('<I',0x6063),0xa01c:struct.pack('<I',0x7063)})
            cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));check(name,sector,cold,want,changes,1 if success else 2)
        vm_ports=(0x23a,0x23e)if a.empty_inport else ports
        if a.empty_ethercard:
            vm_ports=(0x288,0x3ea)
        if a.empty_hp:
            vm_ports=(0x300,0x3a3)
        if a.empty_sb:
            vm_ports=(0x218,0x27a)
        vm_access=[(port,False)for port in vm_ports]
        if a.empty_pos:
            vm_access=[(0x100,False),(0x94,True)]
        if a.empty_opl:
            vm_access=[(0x388,False),(0x388,True),(0x389,True)]
        if a.empty_3com:
            vm_access=[(0x110,False),(0x110,True)]
        if a.empty_token_ring:
            vm_access=[]  # Tested through protected word dispatch; V86 bitmap words have separate literals.
        if a.empty_8390:
            vm_access=[(0x305,False),(0x703,False),(0x300,True)]
        for pg in(False,True):
            for port,write in vm_access:
                for mode in('IOPL3-RF0','IOPL3-RF1','bitmap-allow','bitmap-deny','bitmap-allow-IOPL3','bitmap-deny-IOPL3'):
                    name=f'VM-PG{int(pg)}-{port:04X}-{mode}'+('-write'if write else '')
                    if a.only and name!=a.only:continue
                    assert time.monotonic()-START<280
                    bitmap=mode.startswith('bitmap');deny=mode.startswith('bitmap-deny');flags=(0x23002 if mode.endswith('IOPL3')else 0x20002)if bitmap else(0x33002 if mode.endswith('RF1')else 0x23002)
                    regs=BASE.copy();regs[2]=(regs[2]&0xffff0000)|port
                    prep=[]
                    if bitmap:prep=['mov ax,1000h','mov es,ax','mov word [es:66h],80h',f'mov byte [es:{0x80+(port>>3)}],{1<<(port&7)if deny else 0}','xor ax,ax','mov es,ax']
                    tss_limit=0x3ff if a.empty_display else 0x1ff
                    op='ee' if write else 'ec'
                    item=make(name,build,a.out,literal,vector=13 if bitmap else 0x21,gate=0x8e if bitmap else 0xee,flags=flags,initial_regs=regs,regs=regs,selectors=[0]*6,insn=op+('f4'if bitmap else'cd21'),pg=pg,prep_extra=prep,tss_limit=tss_limit)
                    _,code,want,changes,_,meta=item;sector=bytes.fromhex(code)+b'\x55\xaa'
                    want['registers'][0]=regs[0]if deny or write else(regs[0]&~255)|255
                    frame_at=0x30fd8 if pg and bitmap else(0x30fdc if pg else(0x6fd8 if bitmap else 0x6fdc))
                    for at in range(frame_at,frame_at+(40 if bitmap else 36)):changes.pop(at,None)
                    if bitmap:
                        want['registers'][4]=0x6fd8;want['retired']-=int(deny)
                        changes[frame_at]=struct.pack('<10I',0,0x500 if deny else 0x501,0,flags|0x10000,regs[4],0,0,0,0,0)
                        changes[0x10066]=struct.pack('<H',0x80);changes[0x10080+(port>>3)]=bytes([1<<(port&7)if deny else 0])
                    else:
                        want['retired']+=1;changes[frame_at]=struct.pack('<9I',0x503,0,flags&~0x10000,regs[4],0,0,0,0,0)
                    cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));check(name,sector,cold,want,changes,gp=int(bitmap))
        r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==h for q,h in pins.items()));save()


if __name__=='__main__':main()
