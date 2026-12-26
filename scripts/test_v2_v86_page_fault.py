"""Cold public V86 page-fault frames and real handler/IRETD retries.

Original386 PRM9.8.14,15.3.2,INT9.5 and the qualified RF contract apply.
Only original P/W/U error bits are asserted;zero upper bits are the retained
virtual policy,not a silicon-defined reserved-bit claim. Every failed walk
starts with an already-accessed PDE;permission cases seed A/D to avoid the
unsettled failed-walk update question. No guest utility or hardware is patched.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,os,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_v86_interrupt_cases import make
from v2_v86_execution_cases import BASE
from v2_harness import run

H=lambda b:hashlib.sha256(b).hexdigest()


def specifications():
    video=list(BASE);video[:]=[0,0x8000,0x3a000,0,0x21a,1,0x2ff1,0]
    partial=list(BASE);partial[1]=2;partial[7]=0xffe
    return [
        ('entry-read',{}),
        ('entry-write',dict(insn='a30000',error=6)),
        ('operand32',dict(insn='66a10000')),
        ('address32',dict(insn='67a100000000')),
        ('trap-IF',dict(gate=0x8f,flags=0x23202)),
        ('SS32-high',dict(ss32=True,sp=0x80006040,high_stack=True,stack='ffff00000092cf00')),
        ('noncontiguous-stack',dict(sp=0x600c,cross=True)),
        ('CS32-flat',dict(code32=True,code='ffff0000009acf00',flat_code=True)),
        ('user-supervisor',dict(entries={0xa0c0:0x34063},error=5)),
        ('user-readonly',dict(insn='a30000',entries={0xa0c0:0x34065},error=7)),
        ('VGA-linear-first-write',dict(insn='f3ab',selectors=[0xa000,0,0x2000,0,0,0],initial_regs=video,regs=video,error=6,fault_linear=0xa0000,entries={0xa280:0xdead0198})),
        ('REP-partial',dict(insn='f3ab',selectors=[0x3000,0,0x2000,0x3000,0x4000,0x5000],initial_regs=partial,regs=partial,error=6,fault_linear=0x31000,entries={0xa0c0:0x34067,0xa0c4:0xdead0198},partial=True)),
        ('segment-before-page',dict(insn='67a100000100',vector=13,error=0,fault_linear=0)),
        ('read-retry',dict(retry=True)),
        ('REP-partial-retry',dict(insn='f3ab',selectors=[0x3000,0,0x2000,0x3000,0x4000,0x5000],initial_regs=partial,regs=partial,error=6,fault_linear=0x31000,entries={0xa0c0:0x34067,0xa0c4:0xdead0198},partial=True,retry=True)),
        ('RF1-read',dict(flags=0x33002)),
        ('pending-key',dict(prep_extra=['mov cx,2200','key_wait: loop key_wait'],delay_retirements=2199,keyboard=True)),
        ('bad-gate-type',dict(gate=0x82,fault=True,reads=(3,),secondary=(13,0x72,2))),
        ('gate-not-present',dict(gate=0x0e,fault=True,reads=(3,),secondary=(11,0x72,2))),
        ('new-stack-absent',dict(fault=True,reads=(3,16),entries={0xa0c0:0xdead0198,0xa018:0xdead0198},secondary=(14,2,2),secondary_cr2=0x6fd8)),
    ]


def fixture(name,cfg,build,out):
    c=dict(vector=14,pg=True,insn='a10000',gate=0x8e,entries={0xa0c0:0xdead0198})|cfg
    error=c.get('error',4);fault=c.get('fault_linear',0x30000)
    oldregs=list(c.get('initial_regs',BASE));selectors=c.get('selectors',[0x1111,0,0x2000,0x3000,0x4000,0x5000])
    seed={}
    if c.get('retry'):
        assert not c.get('ss32')and c.get('sp',0x7000)==0x7000
        slot=0xa0c4 if c.get('partial')else 0xa0c0
        value=0x35007 if c.get('partial')else 0x34007
        c['entries']=dict(c['entries'])|{0xa028:0xa003}
        # Same gate is later called as an ordinary software INT14. Its
        # no-error frame has EIP>=500h,distinguished from error4/6 without
        # modifying guest code or the saved restart IP.
        c.update(gate=0xee,after='cd0e',handler=['cmp word [ss:esp],8','jae finished','push eax',f'mov dword [ss:{slot}],{value}','mov eax,cr3','mov cr3,eax','pop eax','add sp,4','iretd','finished: hlt'])
        if not c.get('partial'):
            c['prep_extra']=['mov ax,3400h','mov es,ax','mov word [es:0],0beefh','xor ax,ax','mov es,ax'];seed[0x34000]=bytes.fromhex('efbe')
    if name=='trap-IF':c['handler']=['cli','hlt']
    item=make('PF-'+name,build,out,literal,**c)
    n,code,e,changes,extra,m=item
    if c.get('fault'):
        e['cr2']=c.get('secondary_cr2',fault)
        return item,dict(vector=c['vector'],error=error,CR2=fault,secondary=c['secondary'],delivery_fault=True,qualification='Detected secondary entry fault;no invented nested/DF delivery. Secondary PF overwrites CR2.')
    if name=='trap-IF':
        e['EFLAGS'] &= ~0x200
        e['EIP']+=1
    else:e['retired']-=1
    e['retired']+=c.get('delay_retirements',0)
    sp=c.get('sp',0x7000);start=(sp-40)&(0xffffffff if c.get('ss32')else 65535)
    e['registers'][4]=start if c.get('ss32')else (sp&0xffff0000)|start
    e['cr2']=fault
    if c.get('flat_code'):e['limits'][1]=0xffffffff;e['attributes'][1]=0xc1
    def phys(at):
        page=at>>12
        if page==6:return(c.get('stack_page',0x30003)&~4095)|(at&4095)
        if page==5 and c.get('cross'):return 0x32000|(at&4095)
        if page==0x80006 and c.get('high_stack'):return 0x30000|(at&4095)
        return at
    flags=c.get('flags',0x23002)
    frame=[error,0x500,0,flags|0x10000,oldregs[4],selectors[2],selectors[0],selectors[3],selectors[4],selectors[5]]
    for i,v in enumerate(struct.pack('<10I',*frame)):changes[phys(start+i)]=bytes([v])
    changes.update(seed)
    if c.get('partial'):
        e['registers'][1]=1;e['registers'][7]=0x1000
        changes[0x34ffe]=struct.pack('<H',oldregs[0]&65535)
    if c.get('retry'):
        raw=bytes.fromhex(code)
        # Public assembler encodes the declared34-byte handler. This checks
        # its jump target without asking the candidate decoder for an oracle.
        assert raw[0x140:0x148]==bytes.fromhex('3667833c24087319'),raw[0x140:0x148].hex()
        assert raw[0x161]==0xf4
        e.update(EIP=0x7d62,retired=m['entry_retired']+14)
        e['registers'][4]=sp-36
        next_ip=0x500+len(bytes.fromhex(c['insn']))+2
        saved=[next_ip,0,flags,oldregs[4],selectors[2],selectors[0],selectors[3],selectors[4],selectors[5]]
        for i,v in enumerate(struct.pack('<9I',*saved)):changes[phys(sp-36+i)]=bytes([v])
        changes[phys(sp-44)]=struct.pack('<I',oldregs[0])
        changes[0xa028]=struct.pack('<I',0xa063)
        # CMP(savedIP,8) in the second handler sets arithmetic FLAGS;
        # full guest control bits stay as after a32-bit interrupt gate.
        diff=next_ip-8
        e['EFLAGS']=0x3002|(((next_ip^8^diff)>>4&1)<<4)|(4 if (diff&255).bit_count()%2==0 else 0)
        if c.get('partial'):
            e['registers'][1]=0;e['registers'][7]=0x1002
            changes[0x35000]=struct.pack('<H',oldregs[0]&65535);changes[0xa0c4]=struct.pack('<I',0x35067)
        else:
            e['registers'][0]=(oldregs[0]&0xffff0000)|0xbeef
            changes[0xa0c0]=struct.pack('<I',0x34027)
    return item,dict(vector=c['vector'],error=error,CR2=fault,frame=frame,retry=bool(c.get('retry')),pending=0,keyboard_pending=bool(c.get('keyboard')))


def main():
    p=argparse.ArgumentParser()
    for key in('exe','rom','out'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--only');p.add_argument('--gp-regression',action='store_true',help='Run retained literal GP entry frames through the current segmented MZ fixture')
    a=p.parse_args();due=START+180
    print('PARENT',os.getpid(),'BOUND180',flush=True)
    inputs=[Path(__file__),a.exe,a.exe.with_name('native.map'),a.rom,ROOT/'scripts/v2_v86_interrupt_cases.py',ROOT/'scripts/v2_v86_execution_cases.py',ROOT/'scripts/test_v2_core.py',ROOT/'scripts/v2_harness.py',ROOT/'scripts/v2_code_map.py',ROOT/'scripts/build_v2.py',ROOT/'scripts/test_v2_floppy_media.py',*sorted((ROOT/'src/v2').glob('*'))]
    pins={str(q):H(q.read_bytes())for q in inputs if q.is_file()};assert not a.out.exists();a.out.mkdir()
    r=dict(complete=False,PID=os.getpid(),scope=__doc__,EXE=H(a.exe.read_bytes()),source_pins=pins,cases=[],builds=[],bound_seconds=180)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    save()
    def build(src,dst):
        with dst.with_suffix('.stdout').open('xb')as stdout,dst.with_suffix('.stderr').open('xb')as stderr:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],stdout=stdout,stderr=stderr)
            receipt=dict(PID=child.pid);r['builds'].append(receipt);save();wait=child.wait(timeout=min(10,max(.1,due-time.monotonic())));receipt.update(numeric_wait=wait,forced=False);save();assert wait==0
    try:
        specs=specifications()
        gp_items={}
        if a.gp_regression:
            from v2_v86_gp_cases import cases
            selected=('entry','prefix66','SS32','SS16-high','PG-cross','PG-supervisor-readonly','RF1-entry')
            gp_items={item[0][3:]:item for item in cases(build,a.out,literal,only=selected)}
            specs=[(name,{})for name in gp_items]
        for name,cfg in specs:
            if a.only and name!=a.only:continue
            assert time.monotonic()<due
            if a.gp_regression:
                item=gp_items[name];contract=dict(vector=13,error=item[5]['diagnostic'][1],CR2=0,pending=0)
            else:item,contract=fixture(name,cfg,build,a.out)
            n,code,want,changes,_,m=item
            boot=bytes.fromhex(code)+bytes.fromhex('55aa');assert len(boot)==512
            image=boot+bytes(737280-512);(a.out/(name+'.img')).write_bytes(image)
            cold=owned_removable_firmware(initial(boot,a.rom.read_bytes(),9));expected=bytearray(cold)
            for at,value in changes.items():expected[at:at+len(value)]=value
            options={};pending_before=[]
            if cfg.get('keyboard'):
                from build_v2 import layout
                from v2_code_map import code_symbols
                from unicorn import UC_HOOK_CODE
                body=a.exe.read_bytes()[32:];mapping=layout(body);names=code_symbols(a.exe.with_name('native.map').read_text(),mapping)
                phase=0x10100+mapping['data_file_offset']+struct.unpack_from('<H',body,body.index(b'V2KE0001')+8)[0]
                installed=[False]
                def observe(u,pc,size,m):
                    if installed[0]:return
                    installed[0]=True
                    def fault_entry(machine,address,length,unused):pending_before.append(machine.mem_read(phase,1)[0])
                    sites={v['PC']for n,v in names.items()if n in('v2_vm_fault_vector','v2_complex_vm_fault_vector','v2_checked_vm_fault_vector')}
                    assert sites
                    for site in sites:u.hook_add(UC_HOOK_CODE,fault_entry,begin=0x10100+site,end=0x10100+site)
                options=dict(observer=observe,observer_points=('step',))
            g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=lambda:0,keyboard_words=(0x1e61,)if cfg.get('keyboard')else(),seconds=min(15,max(.1,due-time.monotonic())),native_guard=64000000,**options)
            for label,value in(('RAM',g['effective_RAM']),('expected',bytes(expected)),('backing',g['scratch'])):
                (a.out/(name+'-'+label+'.gz')).write_bytes(gzip.compress(value,mtime=0))
            row=dict(name=name,contract=contract,expected=want,actual=g['state'],CPU_equal=g['state']==want,RAM_equal=g['effective_RAM']==bytes(expected),system=g['system'],GP_delivery=g['GP_delivery'],stop=g['stop'],exit_code=g['exit_code'],pending=g['pending'],ISR=g['ISR'],shadow=g['shadow'],native_completed=g['native_completed'])
            row.update(keyboard_event=g['keyboard_event'],keyboard_phase_before_fault=pending_before)
            if not row['RAM_equal']:row['RAM_first16_actual_expected']=[(i,x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],expected))if x!=y][:16]
            r['cases'].append(row);save()
            assert row['CPU_equal']and row['RAM_equal'],row
            assert g['system']==dict(TR=m['TR'],LDTR=[0]*6)
            d=g['GP_delivery'];assert d['primary_vector']==contract['vector']and d['primary_error']==contract['error']
            if contract.get('delivery_fault'):
                assert d['count']==0 and d['depth']==1
                assert tuple(d[k]for k in('secondary_vector','secondary_error','nested_class'))==contract['secondary']
                assert g['native_completed']and g['stop']==5 and g['exit_code']==2
            else:
                assert d['count']==1 and d['depth']==0
                assert g['native_completed']and g['stop']==1 and g['exit_code']==0
            assert g['pending']==contract.get('pending',0)and g['ISR']==g['shadow']==0 and g['scratch']==bytes(8388608)
            if contract.get('keyboard_pending'):
                # Native pending byte is CLOCK state;keyboard phase1 is the
                # independent IRQ1 source combined by pic_raw. No ack occurs.
                assert pending_before==[1]and g['keyboard_event']['phase']==1
                assert g['keyboard_event']['word']==0x1e61 and g['keyboard_event']['IRQs']==0
            assert g['input_unchanged']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']
            print('PASS',name,flush=True)
        assert r['cases'];r['complete']=True
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()));save()
    assert r['source_bookends']


if __name__=='__main__':main()
