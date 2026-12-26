"""Cold literal cursor/count boundaries for the measurement-first rewrite.

No injected guest state or counter repair. Guest code establishes every input;
full architecture, effective8MiB, backing, screen and cleanup are compared.
These controls do not replace interrupt/provider/paging or the cold matrix.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from common import ROOT
from test_bios_post import initial
from test_v2_core import expect_real_fault,literal,architecture
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run

H=lambda b:hashlib.sha256(b).hexdigest()


def cases(branches=False):
    rows=[]
    def add(name,code,regs=None,flags=2,retired=2,ip=None,changes=None,stop=1):
        raw=bytes.fromhex(code)
        rows.append((name,raw,literal(regs,flags,0x7c00+len(raw)if ip is None else ip,retired),changes or {},stop))
    # DEC produces the final flags; JNZ preserves them. CX=0 means65536
    # decrements. Independent counts include CLI,MOV and the final HLT.
    add('sample-257','fab901014975fdf4',flags=0x46,retired=517)
    add('two-low-word-carries','fab900004975fdf4',flags=0x46,retired=131075)
    # 2+32766*2+1=65535 successes. A failed decode cannot publish a
    # low-word carry; the checked HLT alternative must publish it exactly.
    add('fallback-before-carry','fab9fe7f4975fd400f0b',
        [1,0,0,0,0x7c00,0,0,0],retired=65535,ip=0x7c08,stop=2)
    add('checked-carry-after-fallback','fab9fe7f4975fd40f4',
        [1,0,0,0,0x7c00,0,0,0],retired=65536)
    add('checked-after-sample','fab901014975fd66b878563412f4',
        [0x12345678,0,0,0,0x7c00,0,0,0],flags=0x46,retired=518)
    add('fault-after-register','fab80100400f0b',
        [2,0,0,0,0x7c00,0,0,0],retired=3,ip=0x7c05,stop=2)
    add('fault-with-overflow','fab8ff7f400f0b',
        [0x8000,0,0,0,0x7c00,0,0,0],flags=0x896,retired=3,ip=0x7c05,stop=2)
    add('first-prefix-after-sample','fab901014975fd660f0b',
        flags=0x46,retired=516,ip=0x7c07,stop=2)
    add('code-write-and-branch','fac606087c40eb0090f4',
        [1,0,0,0,0x7c00,0,0,0],retired=5,changes={0x7c08:b'\x40'})
    # CLI,MOV plus126 NOP/LOOP pairs retire254 instructions. The code
    # write is255,the following NOP reaches the sample boundary,then the
    # changed INC must execute. Quiet timer work cannot revive a stale proof.
    add('code-write-before-sample','fab97e0090e2fdc6060d7c409090f4',
        [1,0,0,0,0x7c00,0,0,0],retired=258,changes={0x7c0d:b'\x40'})
    add('near-call-return','fae80100f440c3',
        [1,0,0,0,0x7c00,0,0,0],retired=5,ip=0x7c05,
        changes={0x7bfe:struct.pack('<H',0x7c04)})
    # NOP at FFFD retires; the MOV at FFFE needs a byte beyond CS.limit.
    # This is the existing explicit limit frontier,not invented #GP delivery.
    add('CS-limit-no-wrap','fac706fdff90b8eafdff0000',
        retired=4,ip=0xfffe,changes={0xfffd:b'\x90\xb8'},stop=2)
    add('nonzero-CS-sample','faea0600c007b901014975fdf4',
        flags=0x46,retired=518,ip=13)
    rows[-1][2]['segments'][1]=0x7c0;rows[-1][2]['bases'][1]=0x7c00
    from test_shift import equation
    for ext,op in enumerate(('rol','ror','rcl','rcr','shl','shr',None,'sar')):
        if op is None:continue
        result,flags,_=equation(op,0x81,0,1,1,3)
        raw='faf9b88100bb0000c706f21f'+bytes([0xd0,0xc0+(ext<<3)]).hex()+'c706f41f88c3c606f61ff4eac20d2301'
        add('checked-short-frame-'+op,raw,[result,0,0,result,0x7c00,0,0,0],
            flags=flags,retired=11,ip=0xdc7,
            changes={0x1ff2:bytes([0xd0,0xc0+(ext<<3),0x88,0xc3,0xf4])})
        rows[-1][2]['segments'][1]=0x123;rows[-1][2]['bases'][1]=0x1230
    # A checked shift starts with only14bytes left in its physical frame.
    # Nonaligned CS makes EIP and the native frame offset different.
    add('checked-short-frame',
        'fab90100bb0000c706f21fd0e1c706f41f02f9c606f61ff4eac20d2301',
        [0,2,0,0x200,0x7c00,0,0,0],retired=10,ip=0xdc7,
        changes={0x1ff2:bytes.fromhex('d0e102f9f4')})
    rows[-1][2]['segments'][1]=0x123;rows[-1][2]['bases'][1]=0x1230
    add('nonzero-CS-call','faea0600c007e80100f440c3',
        [1,0,0,0,0x7c00,0,0,0],retired=6,ip=10,
        changes={0x7bfe:struct.pack('<H',9)})
    rows[-1][2]['segments'][1]=0x7c0;rows[-1][2]['bases'][1]=0x7c00
    add('nonzero-CS-checked-prefix','faea0600c00767b878560f0b',
        [0x5678,0,0,0,0x7c00,0,0,0],retired=3,ip=10,stop=2)
    rows[-1][2]['segments'][1]=0x7c0;rows[-1][2]['bases'][1]=0x7c00
    if branches:
        # Existing independent Jcc truth tables and LOOP/JCXZ equations,
        # including untaken high targets;not candidate-derived snapshots.
        from test_v2_core import branch_cases
        for name,raw,want,changes in branch_cases():
            rows.append((name,bytes.fromhex(raw),want,changes,1))
        # Nonaligned CS123h: native frame offsets before230h are NOT valid
        # low guest IPs. A branch from20h back50 wraps toFFF0h on another
        # physical page. The symmetric forward case crosses IPFFFFh.
        for name,op,cx in (('JMP',0xeb,None),('JZ',0x74,None),
                           ('LOOP',0xe2,2),('JCXZ',0xe3,None)):
            raw=('fab800108ed8c6062012f431c08ed8c7065012'+
                 bytes([op,0xce]).hex()+('b90200'if cx else'')+'ea20002301')
            add('window-wrap-back-'+name,raw,
                [0,1 if cx else 0,0,0,0x7c00,0,0,0],flags=0x46,
                retired=11 if cx else 10,ip=0xfff1,
                changes={0x11220:b'\xf4',0x1250:bytes([op,0xce])})
            rows[-1][2]['segments'][1]=0x123;rows[-1][2]['bases'][1]=0x1230
        for name,encoded in (('short',bytes.fromhex('eb3e')),
                             ('near',bytes.fromhex('e93d'))):
            raw='fab800108ed8c7061012'+encoded.hex()+'31c08ed8c6065012f4eae0ff2301'
            add('window-wrap-forward-'+name,raw,flags=0x46,retired=10,ip=0x21,
                changes={0x11210:encoded,0x1250:b'\xf4'})
            rows[-1][2]['segments'][1]=0x123;rows[-1][2]['bases'][1]=0x1230
        add('window-next-page','fac706f07feb0ec6060080f4eaf07f0000',
            retired=6,ip=0x8001,changes={0x7ff0:bytes.fromhex('eb0e'),0x8000:b'\xf4'})
        add('window-previous-page','fac7060080ebeec606f07ff4ea00800000',
            retired=6,ip=0x7ff1,changes={0x8000:bytes.fromhex('ebee'),0x7ff0:b'\xf4'})
    return rows


def string_edge_cases():
    """Byte-array snapshot equations, not a snapshot from either CPU."""
    rows=[]
    for width in(2,4):
        for distance in(-7,-4,-3,-2,-1,0,1,2,3,4,7):
            base=0x1ff8;data=bytearray(range(1,41));expected=bytearray(data)
            source=0x2000+2*width;destination=source+distance
            for n in range(3):
                at=source-base-n*width;to=destination-base-n*width
                expected[to:to+width]=bytes(expected[at:at+width])
            ins=['fa']
            for offset in range(0,len(data),4):
                ins+=['66c706'+struct.pack('<H',base+offset).hex()+data[offset:offset+4].hex()]
            ins+=['be'+struct.pack('<H',source).hex(),'bf'+struct.pack('<H',destination).hex(),
                  'b90300','fd',('66'if width==4 else'')+'f3a5','f4']
            code=bytes.fromhex(''.join(ins));regs=[0,0,0,0,0x7c00,0,source-3*width,destination-3*width]
            rows.append((f'reverse-{width*8}-overlap-{distance}',code,
                literal(regs,flags=0x402,ip=0x7c00+len(code),retired=len(ins)),{base:bytes(expected)},1))
    for family in('MOVS','STOS'):
        for width in(1,2):
            ins=['fa']
            changes={}
            if family=='MOVS':
                ins+=['66c706001040404040','be0010'];changes[0x1000]=b'@@@@'
            else:ins+=['b84040']
            opcode=bytes([(0xa4 if family=='MOVS'else 0xaa)+(width==2)]).hex()
            ins+=['bf807d',opcode]
            target=0x7c00+sum(len(bytes.fromhex(s))for s in ins)+4
            ins+=['bf'+struct.pack('<H',target).hex(),opcode]
            ins+=['90']*width+['f4']
            code=bytes.fromhex(''.join(ins));changes.update({0x7d80:b'@'*width,target:b'@'*width})
            ax=width if family=='MOVS'else 0x4040+width
            regs=[ax,0,0,0,0x7c00,0,0x1000+2*width if family=='MOVS'else 0,target+width]
            rows.append((f'warm-{family}{8*width}-SMC',code,
                literal(regs,flags=2 if family=='MOVS'else 6,ip=0x7c00+len(code),retired=len(ins)),changes,1))
    return rows


def warm_interrupt_cases():
    rows=[]
    for ss in(0,0x1000):
        for flags in(2,0x202,0x8d7):
            ins=['fa']
            if ss:ins+=['b80010','8ed0','66bc007c3412']
            ins+=['68'+struct.pack('<H',flags).hex(),'9d','c706cc008000','c706ce00c007','cd33','cd33','cd33','f4']
            code=bytes.fromhex(''.join(ins));end=0x7c00+len(code)
            code=code.ljust(0x80,b'\0')+bytes.fromhex('b8efbecf')
            regs=[0xbeef,0,0,0,0x12347c00 if ss else 0x7c00,0,0,0]
            expected=literal(regs,flags=flags,ip=end,retired=len(ins)+6)
            expected['segments'][2]=ss;expected['bases'][2]=ss*16
            changes={0xcc:bytes.fromhex('8000c007'),ss*16+0x7bfa:struct.pack('<3H',end-1,0,flags)}
            rows.append((f'warm-INT16-flags{flags:x}-SS{ss:x}',code,expected,changes,1))
    # Both stack memo and IVT page are resident,but the actual pushes overlap
    # vector33. The checked forwarding contract redirects to the following HLT.
    ins=['fa','bc0003','50','58','bcd200','c706cc008000','c706ce00c007','cd33','f4']
    code=bytes.fromhex(''.join(ins));end=0x7c00+len(code)
    rows.append(('warm-INT-vector-stack-alias',code,
        literal([0,0,0,0,0xcc,0,0,0],ip=end,retired=len(ins)),
        {0xcc:struct.pack('<3H',end-1,0,2),0x2fe:b'\0\0'},1))
    return rows


def warm_pointer_cases():
    """Old EA/GPR/segment aliases and complete four-byte pointer boundaries."""
    rows=[]
    for opcode,segment in((0xc4,0),(0xc5,3)):
        for kind in('DS','SS','code','cross','limit'):
            at=0x7d80 if kind=='code'else 0x1ffe if kind=='cross'else 0xfffe if kind=='limit'else 0x1000
            ins=['fa'];changes={};ss=0x1000 if kind=='SS'else 0
            if ss:ins+=['b80010','8ed0']
            if kind=='limit':
                ins += ['c706feff7856','b80010','8ec0','26c70600003412']
                changes={0xfffe:bytes.fromhex('7856'),0x10000:bytes.fromhex('3412')}
            else:
                ins += [('36'if ss else'')+'66c706'+struct.pack('<H',at).hex()+'78563412']
                changes={ss*16+at:bytes.fromhex('78563412')}
            reg=5 if ss else 3
            ins += [('66bd'if ss else'66bb')+struct.pack('<I',0xccdd0000|at if ss else 0xaabb0000|at).hex(),
                    ('36'if ss else'')+'a1'+struct.pack('<H',at).hex()]
            first=0x7c00+sum(len(bytes.fromhex(s))for s in ins)
            ins += [bytes((opcode,0x6e if ss else 0x1f)).hex()+('00'if ss else''),'f4']
            code=bytes.fromhex(''.join(ins));regs=[0x5678,0,0,0,0x7c00,0,0,0]
            regs[reg]=(0xccdd0000 if ss else 0xaabb0000)|(at if kind=='limit'else 0x5678)
            e=literal(regs,ip=first if kind=='limit'else 0x7c00+len(code),retired=len(ins)-2 if kind=='limit'else len(ins))
            e['segments'][2]=ss;e['bases'][2]=ss*16
            if kind=='limit':e['segments'][0]=0x1000;e['bases'][0]=0x10000
            else:e['segments'][segment]=0x1234;e['bases'][segment]=0x12340
            rows.append((f'warm-{ "LES"if opcode==0xc4 else"LDS"}-{kind}',code,e,changes,2 if kind=='limit'else 1))
    return rows


def warm_far_cases():
    """Literal CS-before-IP frames,RET cleanup and old pointer/frame aliases."""
    rows=[]
    for flags in(2,0xcd7):
        for ss in(0,0x1000):
            for memory in(False,True):
                for cleanup in(0,4):
                    ins=['fa'];changes={}
                    if ss:ins+=['b80010','8ed0','66bc007c3412']
                    ins+=['68'+struct.pack('<H',flags).hex(),'9d','50','58']
                    if memory:
                        ins+=['66c70600108000c007','a10010']
                        changes[0x1000]=bytes.fromhex('8000c007')
                    for unused in range(3):
                        if cleanup:ins+=['681111','682222']
                        ins+=['ff1e0010'if memory else'9a8000c007']
                    target=0x7c00+sum(len(bytes.fromhex(s))for s in ins)
                    ins+=['f4'];code=bytes.fromhex(''.join(ins))
                    code=code.ljust(0x80,b'\0')+bytes.fromhex('b8efbe'+('ca0400'if cleanup else'cb'))
                    frame=(target,0,0x2222,0x1111)if cleanup else(target,0)
                    changes[ss*16+0x7bfc-cleanup]=struct.pack('<'+'H'*len(frame),*frame)
                    e=literal([0xbeef,0,0,0,0x12347c00 if ss else 0x7c00,0,0,0],
                        flags=flags,ip=target+1,retired=len(ins)+6)
                    e['segments'][2]=ss;e['bases'][2]=ss*16
                    rows.append((f'warm-far-{ "memory"if memory else"immediate"}-SS{ss:x}-cleanup{cleanup}-flags{flags:x}',code,e,changes,1))
            ins=['fa']
            if ss:ins+=['b80010','8ed0','66bc007c3412']
            ins+=['68'+struct.pack('<H',flags).hex(),'9d','50','58',
                  '36'+'66c706fc7b8000c007','bdfc7b','8b4600','ff5e00']
            target=0x7c00+sum(len(bytes.fromhex(s))for s in ins);ins+=['f4']
            code=bytes.fromhex(''.join(ins)).ljust(0x80,b'\0')+bytes.fromhex('b8efbecb')
            e=literal([0xbeef,0,0,0,0x12347c00 if ss else 0x7c00,0x7bfc,0,0],
                flags=flags,ip=target+1,retired=len(ins)+2)
            e['segments'][2]=ss;e['bases'][2]=ss*16
            rows.append((f'warm-far-pointer-frame-alias-SS{ss:x}-flags{flags:x}',code,e,
                {ss*16+0x7bfc:struct.pack('<2H',target,0)},1))
    for flags in(2,0xcd7):
        for memory in(False,True):
            ins=['fa','68'+struct.pack('<H',flags).hex(),'9d'];changes={0x7bfe:struct.pack('<H',flags)}
            if memory:
                ins+=['66c70600108000c007','a10010'];changes[0x1000]=bytes.fromhex('8000c007')
            ins+=['ff2e0010'if memory else'ea8000c007']
            target=0x7c00+sum(len(bytes.fromhex(s))for s in ins);ins+=['f4']
            code=bytes.fromhex(''.join(ins)).ljust(0x80,b'\0')+b'\xea'+struct.pack('<2H',target,0)
            e=literal([0x80 if memory else 0,0,0,0,0x7c00,0,0,0],flags=flags,ip=target+1,retired=len(ins)+1)
            rows.append((f'warm-far-jump-{ "memory"if memory else"immediate"}-flags{flags:x}',code,e,changes,1))
    # CLI,PUSH,POP,MOV +32765*(NOP,LOOP)+NOP =65535. The far CALL
    # owns the carry; target MOV,RETF,HLT make65539,without counter injection.
    code=bytes.fromhex('fa5058b9fd7f90e2fd909a8000c007f4').ljust(0x80,b'\0')+bytes.fromhex('b8efbecb')
    rows.append(('warm-far-65536-carry',code,
        literal([0xbeef,0,0,0,0x7c00,0,0,0],ip=0x7c10,retired=65539),
        {0x7bfc:bytes.fromhex('0f7c0000')},1))
    return rows


def flags_cases():
    """Literal publication/consumer boundaries,established before lazy FLAGS."""
    rows=[]
    def add(name,raw,regs,flags,retired,changes=None,stop=1):
        code=bytes.fromhex(raw);ip=0x7c00+len(code)-(2 if stop==2 else 0)
        rows.append((name,code,literal(regs,flags,ip,retired),changes or{},stop))
    base=[0,0,0,0,0x7c00,0,0,0]
    add('flags-overflow-at-fault','fab8ff7f400f0b',
        [0x8000,*base[1:]],0x896,3,stop=2)
    # ADC wraps with CF. INC/DEC preserve it; SBB consumes it afterwards.
    add('flags-carry-inc-dec-sbb','faf9b8ffff15000040481d0000f4',
        [0xffff,*base[1:]],0x97,8)
    add('flags-pushf-consumer','fab8ff7f409c5bf4',
        [0x8000,0,0,0x896,0x7c00,0,0,0],0x896,6,
        {0x7bfe:bytes.fromhex('9608')})
    # LAHF copies only the five low arithmetic bits. SAHF keeps OF from INC.
    add('flags-lahf-sahf','fab8ff7f409fb4019e9c5bf4',
        [0x100,0,0,0x803,0x7c00,0,0,0],0x803,9,
        {0x7bfe:bytes.fromhex('0308')})
    add('flags-word-dword-word','fab8ff7f4066b8ffffff7f6683c001150000f4',
        [0x80000000,*base[1:]],0x46,7)
    add('flags-guest-DF-at-fault','fafdb8ffff0501000f0b',
        [0,*base[1:]],0x457,4,stop=2)
    add('flags-guest-IF-at-fault','fafbb8ffff0501000f0b',
        [0,*base[1:]],0x257,4,stop=2)
    # A native conditional branch must not restore guest DF into host LODSB.
    # Guest IF is separately0/1;no host clock edge or pending IRQ is removed.
    add('flags-guest-DF-through-JO','fafdb8ff7f407003bbd0babb34120f0b',
        [0x8000,0,0,0x1234,0x7c00,0,0,0],0xc96,6,stop=2)
    add('flags-guest-IF-DF-through-JZ','fafbfdb8ffff31c07403bbd0babb78560f0b',
        [0,0,0,0x5678,0x7c00,0,0,0],0x646,7,stop=2)
    # The same-page MOV invalidates code but must not alter INC's flags.
    add('flags-code-write-at-fault','fab8ff7f40c6060c7c40909090400f0b',
        [0x8002,*base[1:]],0x82,8,{0x7c0c:b'\x40'},stop=2)
    return rows


def main():
    p=argparse.ArgumentParser()
    for n in('exe','rom','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--branches',action='store_true',help='Also run literal Jcc/LOOP truth tables and nonaligned-CS/frame/IP-wrap cases')
    p.add_argument('--flags',action='store_true',help='Only literal arithmetic FLAGS publication/consumer boundaries')
    p.add_argument('--modrm',action='store_true',help='Only retained independent ModRM register/alias/EA equations in the standalone MZ')
    p.add_argument('--strings',action='store_true',help='Only retained independent single-element string equations in the standalone MZ')
    p.add_argument('--repeat',action='store_true',help='Only retained independent REP count/condition/direction/alias equations in the standalone MZ')
    p.add_argument('--string-edges',action='store_true',help='Only independent reverse word/dword complete-element overlap equations')
    p.add_argument('--string-faults',action='store_true',help='Retained real GP/SS delivery, handler repair and REP retry equations')
    p.add_argument('--only',nargs='+',help='Run only these exact literal case names')
    p.add_argument('--transfers',choices=('interrupts','warm-interrupts','returns','far-returns','far-calls','far-jumps','pointers','warm-pointers','warm-far'),help='Literal transfer/frame families before the Step7 fast replacement')
    p.add_argument('--expect-transfer-fast',action='store_true',help='Require actual real INT memo-hit frames in the warm-interrupts family')
    p.add_argument('--expect-return-fast',action='store_true',help='Require actual real IRET memo-hit frames in the warm-interrupts family')
    p.add_argument('--expect-pointer-fast',action='store_true',help='Require real LES/LDS memo hits; crossing and limit cases must fall back')
    p.add_argument('--expect-far-fast',choices=('call','return','jump'),help='Require actual warm real far frame/return/jump hits')
    a=p.parse_args();assert not a.out.exists();a.out.mkdir(parents=True)
    exe=a.exe.read_bytes();rom=a.rom.read_bytes();rows=[]
    pins={str(f):H(f.read_bytes())for f in(a.exe,a.rom,Path(__file__),
        *[ROOT/'scripts'/n for n in ('v2_harness.py','test_v2_core.py','test_shift.py',
          'test_bios_post.py','test_v2_floppy_media.py')],
        *sorted((ROOT/'src/v2').glob('*')))if f.is_file()}
    result=dict(complete=False,binary_SHA256=H(exe),cases=rows,source_pins=pins,
        original_bound_seconds=60,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    save()
    try:
        transfer_site=None
        if a.expect_far_fast:
            assert a.transfers=='warm-far'and not(a.expect_transfer_fast or a.expect_return_fast or a.expect_pointer_fast)
            from build_v2 import layout
            from v2_code_map import code_symbols
            from unicorn import UC_HOOK_CODE
            symbol={'call':'v2_tight_far_call_frame_ready','return':'v2_tight_far_return16.valid','jump':'v2_tight_far_jump_ready'}[a.expect_far_fast]
            transfer_site=0x10100+code_symbols(a.exe.with_name('native.map').read_text(),layout(exe[32:]))[symbol]['PC']
        if a.expect_transfer_fast or a.expect_return_fast or a.expect_pointer_fast:
            assert sum((a.expect_transfer_fast,a.expect_return_fast,a.expect_pointer_fast))==1
            assert a.transfers==('warm-pointers'if a.expect_pointer_fast else'warm-interrupts')
            from build_v2 import layout
            from v2_code_map import code_symbols
            from unicorn import UC_HOOK_CODE
            symbol='v2_tight_pointer_ready'if a.expect_pointer_fast else'v2_tight_iret_frame_ready'if a.expect_return_fast else'v2_tight_int_frame_ready'
            transfer_site=0x10100+code_symbols(a.exe.with_name('native.map').read_text(),layout(exe[32:]))[symbol]['PC']
        assert sum((a.flags,a.modrm,a.strings,a.repeat,a.branches,a.string_edges,a.string_faults,bool(a.transfers)))<=1,'Select one fixture family'
        if a.modrm or a.strings or a.repeat or a.string_faults or a.transfers:
            from test_v2_core import modrm_cases,string_cases,repeat_cases,real_string_fault_cases,event_cases,return_cases,far_return_cases,far_call_cases,far_jump_memory_cases,pointer_cases
            transfer_families=dict(zip(('interrupts','returns','far-returns','far-calls','far-jumps','pointers'),(event_cases,return_cases,far_return_cases,far_call_cases,far_jump_memory_cases,pointer_cases)))
            if a.transfers=='warm-interrupts':selected=warm_interrupt_cases()
            elif a.transfers=='warm-pointers':selected=warm_pointer_cases()
            elif a.transfers=='warm-far':selected=warm_far_cases()
            else:
                family=transfer_families[a.transfers]if a.transfers else modrm_cases if a.modrm else string_cases if a.strings else real_string_fault_cases if a.string_faults else repeat_cases
                selected=[(n,bytes.fromhex(raw)[:-2]if len(raw)==1024 else bytes.fromhex(raw),want,changes,1)for n,raw,want,changes in family()]
        else:selected=string_edge_cases()if a.string_edges else flags_cases()if a.flags else cases(a.branches)
        if a.only:
            assert set(a.only)<={row[0]for row in selected},'Unknown literal name'
            selected=[row for row in selected if row[0]in a.only]
        assert selected,'No zero-execution pass'
        carry_site=None
        if any(row[0]=='warm-far-65536-carry'for row in selected):
            from build_v2 import layout
            from v2_code_map import code_symbols
            from unicorn import UC_HOOK_CODE
            carry_site=0x10100+code_symbols(a.exe.with_name('native.map').read_text(),layout(exe[32:]))['v2_complex_retire_publish.no_carry']['PC']
        for name,code,want,changes,stop in selected:
            assert time.monotonic()-START<60
            sector=code.ljust(510,b'\0')+b'\x55\xaa'
            cold=owned_removable_firmware(initial(sector,rom,9));ram=bytearray(cold)
            for at,value in changes.items():ram[at:at+len(value)]=value
            if stop==2:expect_real_fault(want,ram)
            fast_frames=[];carry_observations=[];hooked=[False]
            def observe(u,pc,size,unused):
                if hooked[0]:return
                hooked[0]=True
                if transfer_site is not None:
                    u.hook_add(UC_HOOK_CODE,lambda machine,address,size,unused:fast_frames.append(address),begin=transfer_site,end=transfer_site)
                if name=='warm-far-65536-carry':
                    data=0x10100+unused['data_file_offset']
                    def carry(machine,address,size,unused_hook):
                        state=architecture(bytes(machine.mem_read(data+unused['arch'],142)))
                        if state['retired']!=65536:return
                        frame=int.from_bytes(machine.mem_read(data+unused['physical']+14,2),'little')
                        carry_observations.append(dict(state=state,frame=bytes(machine.mem_read(frame*16+0xbfc,4)).hex()))
                    u.hook_add(UC_HOOK_CODE,carry,begin=carry_site,end=carry_site)
            g=run(exe,sector+bytes(368640-512),initial_RAM=cold,host_clock=lambda:0,
                observer=observe if transfer_site is not None or carry_site is not None else None,observer_points=('step',),
                seconds=min(15,60-(time.monotonic()-START)),native_guard=160000000,
                retain_incomplete=True)
            row=dict(name=name,PASS=False,expected=want,actual=g['state'],
                report=g['report'],stop=g['stop'],RAM_equal=g['effective_RAM']==ram,fast_transfer_frames=fast_frames,
                far_carry_observations=carry_observations);rows.append(row);save()
            if g['state']!=want or not row['RAM_equal'] or g['scratch']!=bytes(8388608)or g['screen']!=ram[0xb8000:0xbc000]:
                for key in ('effective_RAM','scratch','screen'):
                    (a.out/('failure-'+key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
            assert g['state']==want,(name,g['state'],want)
            assert row['RAM_equal']and g['scratch']==bytes(8388608)
            assert g['screen']==ram[0xb8000:0xbc000]
            assert g['native_completed']and g['stop']==stop and g['exit_code']==(0 if stop==1 else 2)
            assert g['native_error']==g['pending']==g['ISR']==g['shadow']==0
            assert not g['handles']and not g['allocations']and not g['scratch_exists']
            assert g['INT24_restored']and g['INT09_restored']and g['input_unchanged']
            if a.expect_transfer_fast or a.expect_return_fast:
                assert len(fast_frames)==0 if name.endswith('alias')else 2<=len(fast_frames)<=3,(name,fast_frames)
            if a.expect_pointer_fast:
                assert len(fast_frames)==(0 if name.endswith(('cross','limit'))else 1),(name,fast_frames)
            if a.expect_far_fast:
                want_hits=(2 if 'jump'in name else 0)if a.expect_far_fast=='jump'else 0 if 'jump'in name else 1 if 'alias'in name or 'carry'in name else 3
                assert len(fast_frames)==want_hits,(name,fast_frames)
            if name=='warm-far-65536-carry':
                state=literal([0,0,0,0,0x7bfc,0,0,0],ip=0x80,retired=65536)
                state['segments'][1]=0x7c0;state['bases'][1]=0x7c00
                assert carry_observations==[dict(state=state,frame='0f7c0000')],carry_observations
            row['PASS']=True;save();print('PASS',name,flush=True)
        result['complete']=True
    finally:
        result.update(seconds=time.monotonic()-START,
            source_bookends=all(H(Path(k).read_bytes())==v for k,v in pins.items()))
        save()


if __name__=='__main__':main()
