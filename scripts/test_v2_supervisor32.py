"""Cold public CPL0 dword and flat-CS32 byte-memory literals.

Guest code loads the GDT and every register. Expected arithmetic is ordinary
integer mathematics, not target disassembly or a snapshot from the candidate.
No state injection, translator execution or native performance claim.
"""
import time
START=time.monotonic()
import argparse,fnmatch,hashlib,json,re,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from test_bios_post import initial
from v2_harness import run
from build_v2 import layout
from v2_code_map import code_symbols,tight_bias_offset,tight_cursor_ip
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_DX

H=lambda b:hashlib.sha256(b).hexdigest()
MASK=0xffffffff
INITIAL=[0x7fffffff,1,0x80000000,0x12345678,0x7000,0x11223344,0xaabbccdd,0x99887766]


def check_classifier(exe,map_text,loader_mul=False):
    """Literal ISA family sets;not a disassembly-derived expected table."""
    found=re.search(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+v2_tight_dword_kind\s*$',map_text,re.M)
    if not found:return None
    from build_v2 import layout
    at=32+layout(exe[32:])['data_file_offset']+int(found.group(1),16)
    literal_no_modrm={0x05,0x0d,0x15,0x1d,0x25,0x2d,0x35,0x3d}|set(range(0x40,0x50))|set(range(0xb8,0xc0))
    literal_modrm={0x01,0x03,0x09,0x0b,0x11,0x13,0x19,0x1b,0x21,0x23,0x29,0x2b,0x31,0x33,0x39,0x3b,0x81,0x83,0x89,0x8b}
    if loader_mul:literal_modrm.add(0xf7)
    expected=bytes(2 if op in literal_no_modrm else 1 if op in literal_modrm else 0 for op in range(256))
    actual=exe[at:at+256]
    assert actual==expected,[(op,actual[op],expected[op])for op in range(256)if actual[op]!=expected[op]]
    result=dict(PASS=True,opcode_bytes=256,table_SHA256=H(actual))
    labels={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',map_text,re.M)}
    if 'v2_tight_dword_dispatch'in labels:
        targets=[]
        for op in range(256):
            name=('v2_tight_dword_mov_immediate'if 0xb8<=op<=0xbf else
                  'v2_tight_dword_incdec'if 0x40<=op<=0x4f else
                  'v2_tight_dword_accumulator'if op in {0x05,0x0d,0x15,0x1d,0x25,0x2d,0x35,0x3d}else
                  'v2_tight_dword_group'if op in {0x81,0x83}else
                  'v2_tight_dword_multiply'if loader_mul and op==0xf7 else
                  'v2_tight_dword_registers'if op in literal_modrm else
                  'v2_tight_to_checked_2'if tight_bias_offset(exe)is not None else'v2_tight_to_checked')
            targets.append(labels[name])
        start=32+layout(exe[32:])['data_file_offset']+labels['v2_tight_dword_dispatch']
        assert list(struct.unpack('<256H',exe[start:start+512]))==targets
        result['literal_dispatch_targets']=256
    return result


def arithmetic(op,left,right=1,old=0x403):
    """Defined 32bit arithmetic flags; logical AF follows retained AF=0 policy."""
    if op in ('inc','dec'):
        value,flags=arithmetic('add'if op=='inc'else'sub',left,1,old)
        return value,(flags&~1)|(old&1)
    if op in ('and','or','xor'):
        value={'and':left&right,'or':left|right,'xor':left^right}[op]
        cf=of=af=0
    else:
        carry=old&1 if op in ('adc','sbb')else 0
        add=op in ('add','adc')
        wide=left+right+carry if add else left-right-carry
        value=wide&MASK
        cf=int(wide>MASK)if add else int(wide<0)
        signed=lambda n:n if n<0x80000000 else n-0x100000000
        total=signed(left)+signed(right)+carry if add else signed(left)-signed(right)-carry
        of=int(not -0x80000000<=total<=0x7fffffff)
        af=((left^right^value)>>4)&1
    flags=(old&~0x8d5)|cf|(af<<4)|(int(value==0)<<6)|((value>>31)<<7)|(of<<11)
    flags|=int((value&255).bit_count()%2==0)<<2
    return value,flags


def cases(bits=16,absent_serial=False,decimal_family=False):
    rows=[]
    if decimal_family:
        from v2_decimal_model import equation
        for op in(0x27,0x2f,0x37,0x3f,0xd4,0xd5):
            for ax in(0,9,10,0x1200,0x12fa,0xfffa,0xffff):
                for f in(0x403,0x8d7):
                    before=(INITIAL[0]&~65535)|ax;regs=list(INITIAL);regs[0],flags=equation(op,before,f)
                    math='db '+','.join(str(v)for v in(bytes((op,10))if op in(0xd4,0xd5)else bytes((op,))))
                    rows.append((f'decimal-{op:x}-{ax:x}-{f:x}',[f'mov eax,{before}',f'push word {f}','popfw',math],regs,flags,{0x6ffe:struct.pack('<H',f)}))
        return rows
    if absent_serial:
        for base in (0x3f8,0x2f8,0x3e8,0x2e8):
            for offset in range(8):
                port=base+offset;r=list(INITIAL);r[0]=(r[0]&~255)|255;r[2]=(r[2]&~65535)|port
                rows.append((f'absentUART-{port:04x}',[f'mov dx,{port}','in al,dx','out dx,al','in al,dx'],r,0x403,{}))
        return rows
    raw=lambda data:'db '+','.join(str(v)for v in(([0x66]if bits==16 else[])+data))
    def add(name,ops,regs=None,flags=0x403,changes=None):
        rows.append((name,ops,list(INITIAL if regs is None else regs),flags,changes or{}))
    for op in ('add','sub','cmp','and','or','xor','adc','sbb'):
        value,flags=arithmetic(op,INITIAL[0],INITIAL[1])
        regs=list(INITIAL)
        if op!='cmp':regs[0]=value
        add(op+'-register',[op+' eax,ecx'],regs,flags)
        opcode={'add':0x03,'or':0x0b,'adc':0x13,'sbb':0x1b,'and':0x23,'sub':0x2b,'xor':0x33,'cmp':0x3b}[op]
        add(op+'-register-D1',[raw([opcode,0xc1])],regs,flags)
        value,flags=arithmetic(op,INITIAL[2],0xffffffff)
        regs=list(INITIAL)
        if op!='cmp':regs[2]=value
        add(op+'-immediate',[op+' edx,0ffffffffh'],regs,flags)
    for op in ('inc','dec'):
        regs=list(INITIAL);regs[0],flags=arithmetic(op,regs[0])
        add(op+'-register',[op+' eax'],regs,flags)
    regs=list(INITIAL);regs[3]=0x89abcdef
    add('MOV-immediate',['mov ebx,89abcdefh'],regs)
    regs=list(INITIAL);regs[0]=regs[3]
    add('MOV-register',['mov eax,ebx'],regs)
    add('MOV-register-D1',[raw([0x8b,0xc3])],regs)
    regs=list(INITIAL);regs[0],flags=arithmetic('add',regs[0],regs[0])
    add('ADD-alias-D1',[raw([0x03,0xc0])],regs,flags)
    add('MOV-alias-D1',[raw([0x8b,0xc0])])
    for address in (0x1400,0xffe):
        for op in ('add','sub','cmp','and','or','xor'):
            initial=0x80000001
            value,flags=arithmetic(op,initial,INITIAL[0])
            stored=initial if op=='cmp'else value
            add(f'{op}-memory-{address:x}',[f'mov dword [{address}],80000001h',f'{op} dword [{address}],eax'],
                flags=flags,changes={address:struct.pack('<I',stored)})
            regs=list(INITIAL);value,flags=arithmetic(op,regs[0],initial)
            if op!='cmp':regs[0]=value
            add(f'{op}-memory-source-{address:x}',[f'mov dword [{address}],80000001h',f'{op} eax,[{address}]'],
                regs,flags,{address:struct.pack('<I',initial)})
        regs=list(INITIAL);regs[3]=regs[0]
        add(f'MOV-memory-{address:x}',[f'mov [{address}],eax',f'mov ebx,[{address}]'],regs,
            changes={address:struct.pack('<I',regs[0])})
    regs=list(INITIAL);regs[3]=regs[0]
    add('PUSH-POP',['push eax','pop ebx'],regs,changes={0x6ffc:struct.pack('<I',regs[0])})
    add('PUSH-POP-ESP',['push esp','pop esp'],changes={0x6ffc:struct.pack('<I',0x7000)})
    return rows


def flat_byte_memory_cases(stack_base=0,warm=False):
    """Independent byte FLAGS and full32 EA wrap/SIB/default-SS cases."""
    rows=[]
    forms=(('absolute','1400h',[],{}),
           ('EDI','edi',['mov edi,1400h'],{7:0x1400}),
           ('EBP-SS','ebp-8',['mov ebp,1408h'],{5:0x1408}),
           ('SIB','ebx+esi*4+44h',['mov ebx,1330h','mov esi,23h'],{3:0x1330,6:0x23}),
           ('ESP-SS','esp-5c00h',[],{}),
           ('SIB-no-base','ecx*8+13e8h',['mov ecx,3'],{1:3}),
           ('EA32-wrap','ebx+esi*4',['mov ebx,0fffff000h','mov esi,900h'],{3:0xfffff000,6:0x900}))
    def equation(op,left,right):
        if op in('cmp','add','sub'):
            add=op=='add';wide=left+right if add else left-right;value=wide&255
            cf=int(wide>255)if add else int(wide<0)
            signed=lambda n:n if n<128 else n-256
            total=signed(left)+signed(right)if add else signed(left)-signed(right)
            of=int(not -128<=total<=127);af=((left^right^value)>>4)&1
        else:
            value={'test':left&right,'and':left&right,'or':left|right,'xor':left^right}[op]
            cf=of=af=0 # existing selected logical-AF policy
        flags=0x402|cf|(int(value.bit_count()%2==0)<<2)|(af<<4)|(int(value==0)<<6)|((value>>7)<<7)|(of<<11)
        return value,flags
    # These independent constants also guard the equation's width/sign bits.
    assert equation('add',0x7f,1)==(0x80,0xc92)
    assert equation('sub',0x80,1)==(0x7f,0xc12)
    assert equation('test',0x80,0xff)==(0x80,0x482)
    for form,ea,setup,updates in forms:
        address=0x1400+(stack_base if form in('EBP-SS','ESP-SS')else 0)
        regs=list(INITIAL)
        for ordinal,value in updates.items():regs[ordinal]=value
        for op,left,right in(('cmp',0,0),('cmp',0,1),('cmp',0x80,1),
                              ('test',0x80,0xff),('test',0xf0,0xf),
                              ('and',0xa5,0x3c),('or',0x80,1),('xor',0xff,0xff),
                              ('add',0x7f,1),('sub',0x80,1)):
            value,flags=equation(op,left,right);stored=left if op in('cmp','test')else value
            ops=setup+[f'mov byte [{ea}],{left}'];want=list(regs)
            if warm:
                ops.append(f'mov dl,[{ea}]');want[2]=(want[2]&~255)|left
            ops.append(f'{op} byte [{ea}],{right}')
            rows.append((f'flat-byte-{form}-{op}-{left:x}-{right:x}'+('-warm'if warm else''),ops,want,flags,{address:bytes([stored])}))
        loaded=list(regs);loaded[0]=(loaded[0]&~255)|0xa5
        source=setup+[f'mov byte [{ea}],0a5h'];destination=setup[:];stored=list(regs)
        if warm:
            source.append(f'mov dl,[{ea}]');loaded[2]=(loaded[2]&~255)|0xa5
            destination.extend([f'mov byte [{ea}],0',f'mov dl,[{ea}]']);stored[2]&=~255
        rows.append((f'flat-byte-{form}-MOV-source'+('-warm'if warm else''),source+[f'mov al,[{ea}]'],loaded,0x403,{address:b'\xa5'}))
        rows.append((f'flat-byte-{form}-MOV-destination'+('-warm'if warm else''),destination+[f'mov [{ea}],al'],stored,0x403,{address:bytes([regs[0]&255])}))
    return rows


def byte_alu_family_cases(stack_base=0):
    """Both ALU directions,all eight byte registers,and both input carries.

    The fixture warms the proof through guest code,then sets flags explicitly.
    Expectations use byte integer equations,not a target-produced snapshot.
    """
    rows=[]
    names=('al','cl','dl','bl','ah','ch','dh','bh')
    def equation(op,a,b,f):
        carry=f&1 if op in('adc','sbb')else 0
        if op in('or','and','xor','test'):
            v={'or':a|b,'and':a&b,'xor':a^b,'test':a&b}[op];cf=of=af=0
        else:
            add=op in('add','adc');wide=a+b+carry if add else a-b-carry
            v=wide&255;cf=int(wide>255)if add else int(wide<0)
            signed=lambda x:x if x<128 else x-256
            s=signed(a)+signed(b)+carry if add else signed(a)-signed(b)-carry
            of=int(not -128<=s<=127);af=((a^b^v)>>4)&1
        flags=(f&~0x8d5)|cf|(int(v.bit_count()%2==0)<<2)|(af<<4)|(int(v==0)<<6)|((v>>7)<<7)|(of<<11)
        return v,flags
    for ordinal,reg in enumerate(names):
        index=ordinal&3;shift=8 if ordinal>=4 else 0;right=(INITIAL[index]>>shift)&255
        for op in('add','or','adc','sbb','and','sub','xor','cmp','test','mov'):
            for direction in('rm','reg'):
                if op=='test'and direction=='reg':continue
                for cf in(0,1):
                    regs=list(INITIAL);regs[7]=0x1408;left=0x80;f=0x446|cf
                    # EBP defaults to SS. Its base differs from DS in this fixture.
                    regs[5]=0x1408;address=stack_base+0x1400
                    # PUSH/POPF use SS and replace its last-page proofs. Warm
                    # the operand AFTER them;CMP establishes PF/ZF,then only
                    # CF changes. The old wrong hit assumption stays failed.
                    stack_flags=0x402|cf
                    ops=['mov edi,1408h','mov ebp,1408h',f'push word {stack_flags}','popfw',
                         'mov byte [ebp-8],80h','cmp byte [ebp-8],80h','stc'if cf else'clc']
                    a,b=(left,right)if direction=='rm'else(right,left)
                    value,flags=(b,f)if op=='mov'else equation(op,a,b,f)
                    stored=left
                    if op not in('cmp','test'):
                        if direction=='rm':stored=value
                        else:regs[index]=(regs[index]&~(255<<shift))|(value<<shift)
                    ops.append(f'{op} byte [ebp-8],{reg}'if direction=='rm'else f'{op} {reg},[ebp-8]')
                    rows.append((f'byte-family-{op}-{direction}-{reg}-CF{cf}',ops,regs,flags,
                                 {address:bytes([stored]),stack_base+0x6ffe:struct.pack('<H',stack_flags)}))
    return rows


def dword_memory_family_cases(data_address=0x1400):
    """Word-pair FLAGS,all register aliases,and both dword directions."""
    rows=[]
    names=('eax','ecx','edx','ebx','esp','ebp','esi','edi')
    for index,reg in enumerate(names):
        for op in('add','or','adc','sbb','and','sub','xor','cmp','mov'):
            for direction in('rm','reg'):
                for cf in(0,1):
                    regs=list(INITIAL);regs[7]=data_address;initial=0x80000001;f=0x446|cf
                    right=regs[index];a,b=(initial,right)if direction=='rm'else(right,initial)
                    value,flags=(b,f)if op=='mov'else arithmetic(op,a,b,f)
                    stored=initial
                    if op!='cmp':
                        if direction=='rm':stored=value
                        else:regs[index]=value
                    ops=[f'mov edi,{data_address}','mov dword [edi],80000001h','cmp dword [edi],80000001h','stc'if cf else'clc']
                    ops.append(f'{op} [edi],{reg}'if direction=='rm'else f'{op} {reg},[edi]')
                    rows.append((f'dword-memory-{op}-{direction}-{reg}-CF{cf}',ops,regs,flags,{data_address:struct.pack('<I',stored)}))
    for op in('add','or','adc','sbb','and','sub','xor','cmp','test'):
        for right in(0xffffffff,0x11223344):
            regs=list(INITIAL);regs[7]=data_address;old=0x447
            value,flags=arithmetic('and'if op=='test'else op,0x80000001,right,old)
            stored=0x80000001 if op in('cmp','test')else value
            ops=[f'mov edi,{data_address}','mov dword [edi],80000001h','cmp dword [edi],80000001h','stc',f'{op} dword [edi],{right}']
            rows.append((f'dword-memory-{op}-immediate-{right:x}',ops,regs,flags,{data_address:struct.pack('<I',stored)}))
    return rows


def memory_lifetime_case(which):
    """Guest changes the translation context;the old proof must expire."""
    regs=list(INITIAL);regs[0]=(regs[0]&~255)|0x11
    ops=['mov byte [1400h],11h','mov al,[1400h]'];changes={0x1400:b'\x11'}
    if which=='eviction':
        ops+=['mov dword [2400h],22222222h','mov dword [3400h],33333333h','mov dword [4400h],44444444h','mov cl,[1400h]']
        regs[1]=0x11;changes.update({0x2400:bytes.fromhex('22222222'),0x3400:bytes.fromhex('33333333'),0x4400:bytes.fromhex('44444444')})
    else:
        ops+=['mov dword [0a004h],33003h','mov bl,[1400h]'];regs[3]=(regs[3]&~255)|0x11
        if which=='CR3':ops+=['mov eax,9000h','mov cr3,eax'];regs[0]=0x9000
        elif which=='PG':ops+=['mov eax,11h','mov cr0,eax','mov dl,[1400h]','mov eax,80000011h','mov cr0,eax'];regs[0]=0x80000011
        else:ops+=['mov al,0','out 92h,al'];regs[0]&=~255
        ops+=['mov cl,[1400h]'];regs[1]=0
    return ('flat-memory-lifetime-'+which,ops,regs,0x403,changes)


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--only',help='Named/glob-selected public cases;does not stand for the complete set')
    p.add_argument('--code-base',type=lambda s:int(s,0),default=0,choices=(0,0x50000),help='Guest-created nonzero CS base,as used by the actual EMM386 monitor')
    p.add_argument('--bits',type=int,choices=(16,32),help='Narrow a new context check without repeating other already-tested contexts')
    p.add_argument('--high-ip',action='store_true',help='Guest copies the CS32 program above EIP64KiB,then reaches it by an original far jump')
    p.add_argument('--flat-boundaries',action='store_true',help='Independent300-NOP sample boundary and65536-retirement carry programs')
    p.add_argument('--cross-fetch',action='store_true',help='Copy the300-NOP program so its code crosses a4KiB frame boundary')
    p.add_argument('--flat-branches',action='store_true',help='Literal short/near32 conditional branches for all16 conditions and eight arithmetic flag patterns')
    p.add_argument('--flat-loops',action='store_true',help='Literal CS32 LOOP/LOOPE/LOOPNE/JECXZ equations before any new fast-path admission')
    p.add_argument('--require-flat-loop-entry',action='store_true',help='Require the actual dedicated flat32 LOOP handler in addition to full architectural equality')
    p.add_argument('--trace-flat-loop',action='store_true',help='Read-only native trace of the literal LOOP;table+byte clocks,not native timing')
    p.add_argument('--flat-smc',action='store_true',help='Guest rewrites the next MOV immediate in its own flat32 code page')
    p.add_argument('--flat-byte-smc',action='store_true',help='Two byte stores into the next MOV immediate exercise the admitted fast code-write hook')
    p.add_argument('--smc-physical-alias',action='store_true',help='PG1 linear page1 aliases executing physical page7;write through that different linear address')
    p.add_argument('--require-smc-hit',action='store_true',help='Require the second code write to retire fast in addition to the literal SMC architecture/RAM oracle')
    p.add_argument('--flat-byte-memory',action='store_true',help='Literal CS32 byte memory/FLAGS/SIB/EA-wrap/default-SS baseline;no fast-path claim')
    p.add_argument('--warm-byte-memory',action='store_true',help='Seed write/read memo conditions through an explicit guest MOV DL before the tested byte access;exact DL change remains in the oracle')
    p.add_argument('--require-byte-hit',action='store_true',help='Require the literal last byte-memory instruction to complete at the flat32 retirement site;not just architecture equality')
    p.add_argument('--byte-alu-family',action='store_true',help='All byte-register ALU/MOV directions and both incoming carries;guest-warmed memo')
    p.add_argument('--dword-memory-family',action='store_true',help='Reuse the marked-memory fixture for dword ALU/MOV/immediate forms and full32 FLAGS;all GPR aliases')
    p.add_argument('--dword-high-linear',action='store_true',help='Map80001400h and00001400h to different physical pages;independent full32 address/tag oracle')
    p.add_argument('--byte-paging',action='store_true',help='Guest-built PG1 supervisor mappings with nonidentity data/stack frames;literal A/D and physical RAM')
    p.add_argument('--trace-byte-target',action='store_true',help='Read-only native trace for the last literal byte operand,dispatch through completion;modeled clocks are not silicon timing')
    p.add_argument('--memory-fault',choices=('segment-limit','missing-PTE'),help='Literal pre-effect flat32 byte fault;invalid installed delivery stays an explicit stop')
    p.add_argument('--memory-lifetime',choices=('CR3','PG','A20','eviction'),help='Actual guest remap/invalidation or four-frame eviction;literal old/new data and wholeRAM')
    p.add_argument('--eviction-read-failure',choices=('error','short'),help='Explicit outer-provider fixture:ten bytes on the evicted-page reload,queued IRQ retained;not guest #PF')
    p.add_argument('--supervisor-readonly',action='store_true',help='Clear R/W in PDE and PTEs:original386 CPL0 override must still allow the literal stores,including D updates')
    p.add_argument('--byte-stack-base',type=lambda s:int(s,0),default=0,choices=(0,0x20000),help='Distinct SS base disambiguates default-SS from DS;only the byte-memory fixture changes')
    p.add_argument('--expect-fast16',action='store_true',help='Require actual completed dword fast sites,not just architectural equality')
    p.add_argument('--expect-flat32',action='store_true',help='Require literal completed flat-CS32 register/immediate counts in addition to CPU/RAM equality')
    p.add_argument('--expect-flat32-branches',action='store_true',help='New admitted branch lane also retires the fixture finalJMP;old register-only count stays distinct')
    p.add_argument('--decimal-family',action='store_true',help='Independent retained decimal equations in protected16/32')
    p.add_argument('--absent-serial',action='store_true',help='Literal selected no-UART inventory in protected16/32')
    p.add_argument('--loader-mul',action=argparse.BooleanOptionalAction,default=True,help='Explicit new unsigned F7/4 register classifier;old baseline remains unchanged')
    a=p.parse_args();deadline=START+120
    assert not a.high_ip or (a.bits==32 and a.code_base==0)
    assert not a.flat_boundaries or (a.bits==32 and a.code_base==0)
    assert not a.cross_fetch or (a.high_ip and a.flat_boundaries)
    assert not a.flat_branches or (a.bits==32 and a.code_base==0 and not a.flat_boundaries)
    assert not a.flat_loops or (a.bits==32 and a.code_base==0 and not(a.flat_boundaries or a.flat_branches or a.flat_smc or a.flat_byte_memory))
    assert not a.require_flat_loop_entry or a.flat_loops
    assert not a.trace_flat_loop or a.flat_loops
    assert not a.flat_smc or (a.bits==32 and a.code_base==0 and not(a.flat_boundaries or a.flat_branches))
    assert not a.flat_byte_smc or a.flat_smc
    assert not a.smc_physical_alias or (a.flat_byte_smc and a.byte_paging)
    assert not a.require_smc_hit or a.flat_byte_smc
    assert not a.flat_byte_memory or (a.bits==32 and a.code_base==0 and not(a.flat_boundaries or a.flat_branches or a.flat_smc or a.cross_fetch))
    assert not a.byte_stack_base or a.flat_byte_memory
    assert not a.warm_byte_memory or a.flat_byte_memory
    assert not a.require_byte_hit or (a.flat_byte_memory and a.warm_byte_memory)
    assert not a.byte_alu_family or (a.flat_byte_memory and a.warm_byte_memory)
    assert not a.dword_memory_family or (a.flat_byte_memory and a.warm_byte_memory and not(a.byte_alu_family or a.byte_stack_base))
    assert not a.dword_high_linear or (a.dword_memory_family and a.byte_paging and not(a.memory_lifetime or a.memory_fault))
    assert not a.byte_paging or ((a.flat_byte_memory or a.flat_byte_smc)and not a.high_ip)
    assert not a.trace_byte_target or a.flat_byte_memory
    assert not a.memory_fault or (a.byte_paging and a.flat_byte_memory and not(a.byte_alu_family or a.dword_memory_family))
    assert not a.memory_lifetime or (a.byte_paging and a.flat_byte_memory and not(a.memory_fault or a.byte_alu_family or a.dword_memory_family or a.byte_stack_base))
    assert not a.eviction_read_failure or a.memory_lifetime=='eviction'
    assert not a.supervisor_readonly or (a.byte_paging and not(a.memory_lifetime or a.memory_fault))
    assert arithmetic('add',0x7fffffff,1)==(0x80000000,0xc96)
    assert arithmetic('inc',0x7fffffff)==(0x80000000,0xc97)
    assert arithmetic('sub',0x80000000,1)==(0x7fffffff,0xc16)
    assert arithmetic('xor',1,1)==(0,0x446)
    paths=[a.exe,a.exe.with_name('native.map'),a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_floppy_media.py']
    paths.append(ROOT/'scripts/v2_code_map.py')
    paths.append(ROOT/'scripts/test_v2_differential.py')
    pins={str(f):H(f.read_bytes())for f in paths};exe=a.exe.read_bytes();rom=a.rom.read_bytes()
    maps=a.exe.with_name('native.map').read_text();m=layout(exe[32:])
    classifier=check_classifier(exe,a.exe.with_name('native.map').read_text(),a.loader_mul)
    sites={name:0x10100+row['PC'] for name,row in code_symbols(maps,m).items()}
    fast_site=sites.get('v2_tight_dword_finish')
    assert not a.expect_fast16 or fast_site is not None
    flat_site=sites.get('v2_tight_retire_2100')
    loop_site=sites.get('v2_flat32_loop')
    assert not a.require_flat_loop_entry or loop_site is not None
    if a.require_flat_loop_entry:
        opcode_offset=int(re.search(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+v2_opcode\s*$',maps,re.M).group(1),16)
    resolve_site=sites.get('v2_tight_resolve')
    assert not a.expect_flat32 or (flat_site is not None and a.bits==32 and a.code_base==0)
    assert not a.expect_flat32_branches or a.expect_flat32
    assert not a.out.exists()and time.monotonic()<deadline;a.out.mkdir()
    report=dict(complete=False,EXE=H(exe),source_pins=pins,bound_seconds=120,cases=[],
                qualification=__doc__+' Full CPU,physical8MiB,logical view/validity and screen are literal. Raw backing is literal zero in ordinary cases;four-frame cases retain its hash/activity separately from architectural RAM. Not the full65Kmatrix or native evidence.')
    report['classifier_literal']=classifier
    def save():(a.out/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    save()
    try:
        for bits in (16,32):
            if a.bits and bits!=a.bits:continue
            selected=cases(bits,a.absent_serial,a.decimal_family)
            if a.flat_byte_memory:selected=flat_byte_memory_cases(a.byte_stack_base,a.warm_byte_memory)
            if a.byte_alu_family:selected=byte_alu_family_cases(a.byte_stack_base)
            if a.dword_memory_family:selected=dword_memory_family_cases(0x80001400 if a.dword_high_linear else 0x1400)
            if a.memory_fault:
                regs=list(INITIAL)
                selected=[('flat-memory-'+a.memory_fault,
                           ['mov byte [1400h],0','mov dl,[1400h]','cmp byte [1401h],0']if a.memory_fault=='segment-limit'else['mov byte [1400h],0'],
                           regs,0x403,{0x1400:b'\x00'}if a.memory_fault=='segment-limit'else{})]
                if a.memory_fault=='segment-limit':regs[2]&=~255
            if a.memory_lifetime:selected=[memory_lifetime_case(a.memory_lifetime)]
            branch_retired={};loop_expected_entries={}
            if a.flat_branches:
                selected=[]
                for near in (False,True):
                    for condition in range(16):
                        for pattern in (0,1,4,0x40,0x80,0x800,0x8c5,0x895):
                            f=0x402|pattern
                            cf,pf,zf,sf,of=(bool(f&mask)for mask in(1,4,0x40,0x80,0x800))
                            take=(of,cf,zf,cf or zf,sf,pf,sf!=of,zf or sf!=of)[condition//2] ^ bool(condition&1)
                            regs=list(INITIAL);regs[3]=0x600d1234 if take else 0xbad12345
                            name=f'Jcc{condition:X}-'+('near-'if near else'short-')+f'{pattern:X}'
                            branch=(f'db 0fh,{0x80+condition}\ndd 7'if near else f'db {0x70+condition},7')
                            ops=[f'push word {f}','popfw',branch,'mov ebx,0bad12345h','jmp short branch_done','mov ebx,600d1234h','branch_done:']
                            selected.append((name,ops,regs,f,{0x6ffe:struct.pack('<H',f)}));branch_retired[name]=4 if take else 5
            if a.flat_loops:
                selected=[]
                # Address size selects the fullECX counter;operand size
                # selects the CS32 target. Original ADDRESS_SIZE/FRONTEND
                # contracts require flags unchanged,including the decrement.
                for op in(0xe0,0xe1,0xe2,0xe3):
                    for count in(0,1,2,0x10000,0x10001,0x80000000):
                        for pattern in(0,1,0x40,0x8c5):
                            f=0x402|pattern;remaining=count if op==0xe3 else(count-1)&MASK
                            take=count==0 if op==0xe3 else remaining!=0 and(op==0xe2 or bool(f&0x40)==(op==0xe1))
                            regs=list(INITIAL);regs[1]=remaining;regs[3]=0x600d1234 if take else 0xbad12345
                            name=f'LOOP{op:02X}-ECX{count:08X}-FLAGS{f:04X}'
                            ops=[f'mov ecx,{count}',f'push word {f}','popfw',f'literal_loop_opcode: db {op},7','mov ebx,0bad12345h','jmp short loop_done','mov ebx,600d1234h','loop_done:']
                            selected.append((name,ops,regs,f,{0x6ffe:struct.pack('<H',f)}));branch_retired[name]=5 if take else 6
                for op,mnemonic,f in((0xe0,'loopne',0x403),(0xe1,'loope',0x443),(0xe2,'loop',0xcc7)):
                    regs=list(INITIAL);regs[1]=0;name=f'LOOPBACK-{op:02X}-257'
                    ops=[f'push word {f}','popfw','mov ecx,257','loop_back: nop',f'literal_loop_opcode: {mnemonic} loop_back']
                    selected.append((name,ops,regs,f,{0x6ffe:struct.pack('<H',f)}));branch_retired[name]=517;loop_expected_entries[name]=257
                regs=list(INITIAL);regs[1]=1;f=0xcc7;name='LOOPBACK-E3-two-tests'
                ops=[f'push word {f}','popfw','mov ecx,0','jmp short loop_test','loop_target: mov ecx,1','loop_test:','literal_loop_opcode: jecxz loop_target']
                selected.append((name,ops,regs,f,{0x6ffe:struct.pack('<H',f)}));branch_retired[name]=7;loop_expected_entries[name]=2
            if a.flat_boundaries:
                regs=list(INITIAL);regs[1]=0
                selected=[('NOP300',['nop']*300,list(INITIAL),0x403,{}),
                          ('carry65536',['mov ecx,32768','again: dec ecx','jnz again'],regs,0x447,{}),
                          ('memory-hit-loop',['mov ecx,100','again: cmp byte [1400h],0','dec ecx','jnz again'],regs,0x446,{}),
                          ('memory-carry65536',['mov ecx,21845','again: cmp byte [1400h],0','carry_dec: dec ecx','jnz again'],regs,0x446,{})]
            if a.flat_smc:
                regs=list(INITIAL);regs[3]=0x13579bdf
                selected=[('SMC-next',[f'mov dword [smc+1+{0x10000 if a.high_ip else 0}],13579bdfh','smc: mov ebx,0'],regs,0x403,{})]
                if a.flat_byte_smc:
                    regs[3]=0x7f
                    alias='-6000h'if a.smc_physical_alias else'+'+str(0x10000 if a.high_ip else 0)
                    selected=[('SMC-byte-next',[f'mov byte [smc+1{alias}],0',
                                               f'mov byte [smc+1{alias}],7fh','smc: mov ebx,0'],regs,0x403,{})]
            for name,ops,regs,flags,changes in selected:
                assert time.monotonic()<deadline
                stem=f'PE{bits}-'+('IP17C00-'if a.high_ip else'CS50000-'if a.code_base else'')+name;asm=a.out/(stem+'.asm');sector=a.out/(stem+'.sector')
                if a.only and not fnmatch.fnmatchcase(stem,a.only):continue
                # SS.B=0 is the currently admitted scalar-stack domain,
                # independently of CS.D. SS32 remains an explicit frontier.
                entry=['mov ax,10h','mov ds,ax','mov es,ax','mov ax,18h','mov ss,ax']
                entry +=[f'mov {n},{v}'for n,v in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),INITIAL)]
                ip_delta=0x10280 if a.cross_fetch else 0x10000 if a.high_ip else 0
                stop_offset=0x160 if a.byte_paging else 0x1c0 if a.flat_boundaries else 0xf0
                table_offset=0x180 if a.byte_paging else 0x1d0 if a.flat_boundaries else 0x100
                copy_segment=ip_delta>>4 if a.high_ip else 0x5000
                copied=bool(a.high_ip or a.code_base)
                copy=f'mov ax,{copy_segment}\nmov es,ax\nmov si,7c00h\nmov di,7c00h\nmov cx,256\nrep movsw\n'if copied else''
                transfer=f'jmp dword 8:entry+{ip_delta}'if a.high_ip else'jmp 8:entry'
                table=0x7c00+table_offset
                page_entries={0x9000:0xa003,0xa01c:0x7003,0xa004:0x31003,0xa018:0x30003,0xa084:0x32003,0xa098:0x36003}if a.byte_paging else{}
                if a.dword_high_linear:page_entries.update({0xa004:0x33003,0x9800:0xb003,0xb004:0x31003})
                if a.memory_fault=='missing-PTE':page_entries.update({0x9000:0xa023,0xa004:0}) # PDE.A preseed avoids the failed-walk ordering gap.
                if a.smc_physical_alias:page_entries[0xa004]=0x7003
                if a.memory_lifetime:
                    if a.memory_lifetime=='eviction':page_entries.update({0xa008:0x34003,0xa00c:0x35003,0xa010:0x36003})
                    else:page_entries[0xa028]=0xa003 # Guest page-table alias,not a host edit.
                if a.supervisor_readonly:page_entries={at:value&~2 for at,value in page_entries.items()}
                pg_setup=''.join(f'mov dword [{at}],{v}\n'for at,v in page_entries.items())+('mov eax,9000h\nmov cr3,eax\n'if a.byte_paging else'')
                source='bits16\norg 7c00h\ncli\n'+copy+pg_setup+f'lgdt [{table}]\nmov eax,{"80000011h"if a.byte_paging else"11h"}\nmov cr0,eax\n'+transfer+'\nentry:\nbits '+str(bits)+'\n'
                if a.memory_fault:source=source.replace(f'lgdt [{table}]',f'lidt [7dc0h]\nlgdt [{table}]')
                emitted_ops=ops
                if a.flat_byte_memory:
                    emitted_ops=ops[:-1]+['literal_byte_target:\n'+ops[-1]+'\nliteral_byte_target_end:']
                source+='\n'.join(entry+['std','stc']+emitted_ops+['jmp stop'])
                source+=f'\ntimes {stop_offset}-($-$$) db 0\nstop:hlt\ntimes {table_offset}-($-$$) db 0\ndw 1fh\ndd {table+8}\ndw 0\ndq 0\n'
                source+=f'db 0ffh,0ffh,0,0,{a.code_base>>16},09ah,{"0cfh"if bits==32 else"0"},0\n'
                source+=f'db 0ffh,0ffh,0,0,0,092h,0cfh,0\ndb 0ffh,0ffh,0,0,{a.byte_stack_base>>16},092h,08fh,0\ntimes 510-($-$$) db 0\ndw 0aa55h\n'
                if a.memory_fault=='segment-limit':source=source.replace('db 0ffh,0ffh,0,0,0,092h,0cfh,0','db 0,14h,0,0,0,092h,040h,0')
                if a.flat_smc:
                    source=source.replace('times 510-($-$$) db 0',f'times 1f8h-($-$$)db 0\ndd smc+1+{ip_delta}\ntimes 510-($-$$)db 0')
                if a.flat_loops:
                    source=source.replace('times 510-($-$$) db 0',f'times 1f0h-($-$$)db 0\ndd literal_loop_opcode+{ip_delta}\ntimes 510-($-$$)db 0')
                if a.flat_byte_memory:
                    source=source.replace('times 510-($-$$) db 0',f'times 1f0h-($-$$)db 0\ndd literal_byte_target+{ip_delta},literal_byte_target_end+{ip_delta}\ntimes 510-($-$$)db 0')
                if a.memory_fault:
                    source=source.replace('times 1f0h-($-$$)db 0','times 1c0h-($-$$)db 0\ndw 7ffh\ndd 7e00h\ntimes 1f0h-($-$$)db 0')
                if name=='memory-carry65536':
                    source=source.replace('times 510-($-$$) db 0',f'times 1f8h-($-$$)db 0\ndd carry_dec+{ip_delta}\ntimes 510-($-$$)db 0')
                asm.write_text(source.replace('bits16','bits 16',1))
                r=subprocess.run([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(asm),'-o',str(sector)],capture_output=True,timeout=max(.1,deadline-time.monotonic()))
                assert r.returncode==0,(stem,r.returncode,r.stderr.decode())
                boot=sector.read_bytes();assert len(boot)==512
                image=boot+bytes(737280-512);cold=owned_removable_firmware(initial(boot,rom,9));ram=bytearray(cold)
                all_changes={table+0x15:b'\x9b',table+0x1d:b'\x93',table+0x25:b'\x93'}
                if copied:all_changes[(ip_delta if a.high_ip else a.code_base)+0x7c00]=boot
                if a.byte_paging:
                    physical_changes={}
                    for at,value in changes.items():
                        if at>>12==0x80001:at=0x31000|(at&4095)
                        elif at>>12==1:at+=0x30000
                        elif at>>12 in(2,3,4):at+=0x32000
                        elif at>>12==0x21:at+=0x11000
                        elif at>>12==6:at+=0x2a000
                        elif at>>12==0x26:at+=0x10000
                        else:raise AssertionError(('Unlisted fixture page',hex(at)))
                        physical_changes[at]=value
                    all_changes.update(physical_changes)
                    final_entries=dict(page_entries);final_entries[0x9000]|=0x20;final_entries[0xa01c]|=0x60
                    if a.dword_high_linear:final_entries[0x9800]|=0x20
                    if a.smc_physical_alias:final_entries[0xa004]|=0x60
                    for at in changes:
                        pte={1:0xa004,2:0xa008,3:0xa00c,4:0xa010,0x21:0xa084,6:0xa018,0x26:0xa098,0x80001:0xb004}[at>>12]
                        final_entries[pte]|=0x60
                    if a.memory_lifetime and a.memory_lifetime!='eviction':final_entries.update({0xa004:0x33023,0xa028:0xa063})
                    all_changes.update({at:struct.pack('<I',v)for at,v in final_entries.items()})
                else:all_changes.update(changes)
                if a.flat_smc:all_changes[struct.unpack_from('<I',boot,0x1f8)[0]]=struct.pack('<I',0x7f if a.flat_byte_smc else 0x13579bdf)
                for at,value in all_changes.items():ram[at:at+len(value)]=value
                target_retired=65537 if name=='carry65536'else len(ops)
                if name=='memory-hit-loop':target_retired=301
                if name=='memory-carry65536':target_retired=65536
                if a.flat_branches or a.flat_loops:target_retired=branch_retired[name]
                expected=literal(regs,flags,ip_delta+0x7c00+stop_offset+1,22+target_retired+(6 if copied else 0)+(len(page_entries)+2 if a.byte_paging else 0))
                expected.update(segments=[0x10,8,0x18,0x10,0,0],limits=[MASK,MASK if bits==32 else 65535,MASK,MASK,65535,65535],
                                attributes=[0xc1,0xc1 if bits==32 else 1,0x81,0xc1,1,1],cr0=0x11,tables=[[0x1f,table+8],[0x3ff,0]])
                expected['bases'][1]=a.code_base
                expected['bases'][2]=a.byte_stack_base
                if a.byte_paging:expected.update(cr0=0x80000011,cr3=0x9000)
                if a.memory_lifetime=='A20':expected['A20']=0
                if a.memory_fault:
                    fault_ip=struct.unpack_from('<I',boot,0x1f0)[0]
                    expected.update(EIP=fault_ip,retired=expected['retired']-2,tables=[[0x1f,table+8],[0x7ff,0x7e00]])
                    if a.memory_fault=='missing-PTE':expected['cr2']=0x1400
                    else:
                        # Both ES and DS were loaded with selector10;the
                        # normalized hidden-cache attribute includes valid1.
                        for seg in(0,3):expected['limits'][seg]=0x1400;expected['attributes'][seg]=0x41
                if a.eviction_read_failure:
                    expected.update(EIP=struct.unpack_from('<I',boot,0x1f0)[0],retired=expected['retired']-3)
                    expected['registers']=list(regs);expected['registers'][1]=INITIAL[1]
                completed=[];flat_completed=[];loop_entries=[];checked_loop_entries=[];resolutions=[0];installed=[False]
                target_start,target_end=struct.unpack_from('<II',boot,0x1f0)if a.flat_byte_memory else(0,0)
                if a.flat_loops:target_start=struct.unpack_from('<I',boot,0x1f0)[0]
                trace=[];tracing=[False];trace_end=[None];carry_snapshots=[];evictions=[];pending_offered=[]
                bias=tight_bias_offset(exe)
                length=int(re.search(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+v2_tight_memory_length\s*$',maps,re.M).group(1),16)if bias is not None else None
                def install(u,pc,size,unused,read_backing=None):
                    if a.eviction_read_failure and not pending_offered:
                        at=0x10100+m['data_file_offset']+m['arch']
                        if int.from_bytes(u.mem_read(at+128,4),'little')==target_start:
                            # Explicit external-latch fixture,as in retained
                            # CPU controls. No guest register/code/RAM patch.
                            u.mem_write(0x10100+m['data_file_offset']+m['pending'],b'\x01');pending_offered.append(target_start)
                    if installed[0]:return
                    installed[0]=True
                    if fast_site is not None:
                        def finish(machine,address,size,unused):
                            consumed=machine.mem_read(0x10100+m['data_file_offset']+length,1)[0]if length is not None else 0
                            completed.append(tight_cursor_ip(machine,m,bias,consumed))
                        u.hook_add(UC_HOOK_CODE,finish,begin=fast_site,end=fast_site)
                    if flat_site is not None:
                        def flat_finish(machine,address,size,unused):
                            flat_completed.append(tight_cursor_ip(machine,m,bias))
                        u.hook_add(UC_HOOK_CODE,flat_finish,begin=flat_site,end=flat_site)
                    if a.require_flat_loop_entry:
                        def loop_entry(machine,address,size,unused):loop_entries.append(tight_cursor_ip(machine,m,bias,1))
                        u.hook_add(UC_HOOK_CODE,loop_entry,begin=loop_site,end=loop_site)
                        def checked_loop(machine,address,size,unused):
                            data=0x10100+m['data_file_offset']
                            first=int.from_bytes(machine.mem_read(data+m['arch']+128,4),'little')
                            if first==target_start and machine.mem_read(data+opcode_offset,1)[0]in(0xe0,0xe1,0xe2,0xe3):checked_loop_entries.append(first)
                        for pc in{sites[n]for n in('v2_complex_retire_publish','v2_checked_retire_publish')if n in sites}:
                            u.hook_add(UC_HOOK_CODE,checked_loop,begin=pc,end=pc)
                    if resolve_site is not None:
                        def resolved(machine,address,size,unused):resolutions[0]+=1
                        u.hook_add(UC_HOOK_CODE,resolved,begin=resolve_site,end=resolve_site)
                    if a.memory_lifetime=='eviction':
                        cell=0x10100+m['data_file_offset']+m['physical']+0x31*2
                        def evicted(machine,access,address,size,value,unused):
                            old=int.from_bytes(machine.mem_read(cell,2),'little')
                            retired=int.from_bytes(machine.mem_read(0x10100+m['data_file_offset']+m['arch']+136,4),'little')
                            if address==cell and size==2 and value==0 and old and retired>20:evictions.append(dict(old_frame=old,retired=retired))
                        u.hook_add(UC_HOOK_MEM_WRITE,evicted,begin=cell,end=cell+1)
                    if a.trace_byte_target or a.trace_flat_loop:
                        dispatch=sites['v2_tight_dispatch_2100']
                        ends={flat_site,sites['v2_complex_retire_publish']}
                        def native(machine,address,size,unused):
                            if address==dispatch and trace_end[0]is None and tight_cursor_ip(machine,m,bias,1)==target_start:
                                assert not trace;tracing[0]=True
                            if not tracing[0]:return
                            if address in ends:
                                tracing[0]=False;trace_end[0]=address;return
                            trace.append((address,bytes(machine.mem_read(address,size))))
                        u.hook_add(UC_HOOK_CODE,native)
                    if name=='memory-carry65536':
                        from test_v2_differential import snapshot_v2
                        def carry(machine,address,size,unused):
                            if carry_snapshots or int.from_bytes(machine.mem_read(0x10100+m['data_file_offset']+m['arch']+136,4),'little')!=65536:return
                            state,system,physical,backing,tlb=snapshot_v2(machine,m,exe[32:],cold,read_backing)
                            wanted=dict(expected);wanted['registers']=list(INITIAL);wanted['registers'][1]=7
                            wanted.update(retired=65536,EIP=struct.unpack_from('<I',boot,0x1f8)[0])
                            carry_snapshots.append(dict(actual=state,expected=wanted,RAM_equal=physical==bytes(ram)))
                            assert state==wanted and physical==bytes(ram),carry_snapshots[-1]
                        # Checked memory may carry at its own publication;
                        # fast memory uses the shared carry hook. Both lead
                        # to the same next-instruction architectural seam.
                        # V2TC exports the stable post-complex seam used by
                        # the full comparator;CS32 need not return to step.
                        checked=struct.unpack_from('<H',exe,exe.index(b'V2TC0004')+8)[0]
                        for site in(m['retire'],checked):u.hook_add(UC_HOOK_CODE,carry,begin=0x10100+site,end=0x10100+site)
                failure=dict(operation='read',position=0x31000,partial=10,error=5 if a.eviction_read_failure=='error'else None)if a.eviction_read_failure else None
                g=run(exe,image,initial_RAM=cold,host_clock=lambda:0,observer=install,observer_points=('step',),observer_memory=name=='memory-carry65536',fail=failure,outer_frame_paragraphs=0x500 if a.memory_lifetime=='eviction'else 0x4000,seconds=min(20 if a.flat_boundaries else 10,max(.1,deadline-time.monotonic())),native_guard=128000000 if a.flat_boundaries else 4000000)
                row=dict(name=stem,expected=expected,actual=g['state'],stop=g['stop'],guest_exit=g['exit_code'],
                         CPU_equal=g['state']==expected,RAM_equal=g['effective_RAM']==bytes(ram),
                         screen_equal=g['screen']==cold[0xb8000:0xbc000],backing_SHA256=H(g['scratch']),
                         pending=g['pending'],ISR=g['ISR'],shadow=g['shadow'])
                from test_v2_differential import logical_view
                actual_logical,actual_valid=logical_view(g['effective_RAM'],g['state'],g['paging']['TLB'])
                if a.byte_paging:
                    # Independent complete logical mapping from PUBLIC PTE
                    # literals. No candidate TLB/page-walk output is used.
                    wanted_logical=bytearray(8388608);wanted_valid=bytearray(256)
                    for at,value in final_entries.items():
                        if 0xa000<=at<0xb000 and value&1:
                            page=(at-0xa000)//4;physical=value&0xfffff000
                            wanted_logical[page*4096:(page+1)*4096]=ram[physical:physical+4096]
                            wanted_valid[page//8]|=1<<(page%8)
                    wanted_logical=bytes(wanted_logical);wanted_valid=bytes(wanted_valid)
                else:wanted_logical=bytes(ram);wanted_valid=bytes([255])*256
                row.update(logical_RAM_equal=actual_logical==wanted_logical,logical_validity_equal=actual_valid==wanted_valid,
                           logical_SHA256=H(actual_logical),expected_logical_SHA256=H(wanted_logical),logical_validity=actual_valid.hex())
                if a.dword_high_linear:
                    high=[e for e in g['paging']['TLB']if e['linear_page']==0x80001]
                    row['high_linear_mapping']=dict(linear=0x80001400,physical=0x31400,guard_linear=0x1400,guard_physical=0x33400,actual_TLB=high,
                        qualification='Full physical8MiB and the low8MiB logical window are literal;the high linear access is additionally proved by its distinct physical page,full20-bit TLB tag and CPU result. No claim of a4GiB RAM snapshot.')
                row['actual_completed_dword_fast_IPs']=completed
                row['actual_completed_flat32_next_IPs']=flat_completed
                if a.require_flat_loop_entry:
                    row['actual_flat32_loop_entry_IPs']=loop_entries
                    row['actual_checked_loop_completion_IPs']=checked_loop_entries
                if a.flat_byte_memory:
                    target_start,target_end=struct.unpack_from('<II',boot,0x1f0)
                    row['literal_byte_target_IPs']=[target_start,target_end]
                    row['literal_byte_target_fast_completions']=flat_completed.count(target_end)
                row['actual_tight_code_resolutions']=resolutions[0]
                if a.memory_lifetime=='eviction':row.update(actual_data_page_evictions=evictions,memory_counters=g.get('memory_counters'))
                if a.eviction_read_failure:row.update(provider_failures=g['provider_failures'],native_error=g['native_error'],protected_diagnostic=g['protected_diagnostic'],external_latch_fixture=pending_offered)
                if name=='memory-carry65536':
                    row['literal_carry_snapshots']=carry_snapshots
                if a.memory_fault:
                    row['protected_diagnostic']=g.get('protected_diagnostic')
                    row['nested_delivery']=g.get('fault_entry')
                if a.trace_byte_target or a.trace_flat_loop:
                    from v2_price_trace import price_trace
                    assert trace and trace_end[0]is not None
                    row['target_native_trace']=[(pc,raw.hex())for pc,raw in trace]
                    row['target_modeled_table_clocks']=price_trace(trace,trace_end[0])
                    row['target_encoding_bytes']=sum(len(raw)for pc,raw in trace)
                    row['target_modeled_clocks_scope']='Native dispatch after opcode fetch through completion entry;table clocks only,not silicon or whole-Windows time. Raw native bytes retained;4clocks/encoding-byte term shown separately.'
                if not row['RAM_equal']:
                    differences=[(at,x,y)for at,(x,y)in enumerate(zip(g['effective_RAM'],ram))if x!=y]
                    row['RAM_differences_count']=len(differences)
                    row['RAM_differences_first16_actual_expected']=differences[:16]
                report['cases'].append(row);save()
                if a.dword_high_linear:assert len(high)==1 and high[0]['physical_page']==0x31 and high[0]['dirty_set']and high[0]['writable']==(not a.supervisor_readonly)and not high[0]['user'],row['high_linear_mapping']
                if a.require_flat_loop_entry:
                    total=loop_expected_entries.get(name,1)
                    # The257-trip fixture crosses two256-instruction samples;
                    # each returns through the existing one-instruction checked
                    # seam. Preserve those paths rather than force fast entry.
                    checked=2 if name.startswith('LOOPBACK')and name.endswith('-257')else 0
                    assert len(checked_loop_entries)==checked and len(loop_entries)==total-checked,(stem,len(loop_entries),checked_loop_entries)
                if name=='memory-carry65536':assert len(carry_snapshots)==1,carry_snapshots
                assert all(row[k]for k in('CPU_equal','RAM_equal','screen_equal','logical_RAM_equal','logical_validity_equal')),row
                # These short programs touch fewer pages than the ordinary
                # frame allocation;all guest stores remain resident. Raw
                # scratch stays zero while the full effective RAM above
                # includes every resident store. No masked RAM comparison.
                if a.memory_lifetime=='eviction':
                    assert evictions and g['memory_counters']['dirty_spills']>0 and g['memory_counters']['backing_fills']>0
                    assert g['scratch']!=bytes(8388608) # Raw file is not the architectural RAM overlay.
                else:assert g['scratch']==bytes(8388608)
                assert row['pending']==int(bool(a.eviction_read_failure))and row['ISR']==row['shadow']==0
                if a.require_smc_hit:
                    smc_ip=struct.unpack_from('<I',boot,0x1f8)[0]-1
                    assert flat_completed.count(smc_ip)==1,(stem,'The second byte code write did not retire in the flat32 lane',flat_completed)
                if a.eviction_read_failure:
                    # main.asm returns monitor status2 for a non-HLT core
                    # stop;startup failure status1 is a different boundary.
                    assert g['native_completed']and g['stop']==3 and g['exit_code']==2
                    assert g['native_error']==(5 if a.eviction_read_failure=='error'else 0xff01)
                    assert pending_offered and len(g['provider_failures'])==1
                    assert g['provider_failures'][0]['actual_partial_bytes']==10 and g['provider_failures'][0]['position']==0x31000
                    assert g['protected_diagnostic']['vector']==0xffff,'Provider failure must not become a guest page fault'
                elif a.memory_fault:
                    assert row['literal_byte_target_fast_completions']==0
                    assert g['protected_diagnostic']['vector']==(14 if a.memory_fault=='missing-PTE'else 13)
                    assert g['protected_diagnostic']['error']==(2 if a.memory_fault=='missing-PTE'else 0)
                if a.require_byte_hit and not a.memory_fault:
                    assert row['literal_byte_target_fast_completions']==1,(stem,row)
                if a.expect_flat32:
                    # SS load shadows the first initializer;the other seven
                    # MOV r32,imm retire here. Only the named register/immediate
                    # target joins them;all memory/stack targets stay checked.
                    target=int(name.endswith(('-register','-immediate','-D1')))
                    if a.flat_smc:target=1
                    if a.flat_boundaries:
                        # Frame-edge and sampling fallbacks are legitimate.
                        # Their whole architectural retirement count above is
                        # literal;do not force a particular fallback schedule.
                        assert len(flat_completed)>100,(stem,len(flat_completed))
                    else:
                        if a.flat_branches:target=branch_retired[name]-1
                        elif a.expect_flat32_branches:target+=1
                        assert len(flat_completed)==7+target,(stem,flat_completed)
                    assert not a.high_ip or all(ip>=0x10000 for ip in flat_completed)
                if a.expect_fast16:
                    target=int(name.endswith(('-register','-immediate','-D1')))
                    # One real-mode CR0 setup MOV,seven fast initializers
                    # and the admitted target. MOV SS forces the FIRST
                    # initializer down the checked shadow path. CS32 stays
                    # checked throughout its protected portion for now.
                    assert len(completed)==(8+target if bits==16 else 1),(stem,completed)
                if a.memory_fault:
                    assert g['native_completed']and g['stop']not in(0,1)and g['exit_code']==2
                elif not a.eviction_read_failure:assert g['native_completed']and g['stop']==1 and g['exit_code']==0
                assert not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['input_unchanged']
        assert report['cases'],'Requested public case not found'
        report['complete']=True
    except BaseException as e:report['error']=repr(e);raise
    finally:
        report.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(n).read_bytes())==h for n,h in pins.items()));save()
    assert report['source_bookends'];print('PASS',len(report['cases']),'cold CPL0 dword literal CPU/RAM cases')


if __name__=='__main__':main()
