"""Independent public word-gate frames for both guest TSS formats."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
from common import ROOT

from test_bios_post import initial
from test_v2_core import SHA, literal
from test_v2_floppy_media import owned_removable_firmware
from test_v2_outer_iret import descriptor
from v2_harness import run


CASES = {
    'normal': {},
    'dword-gate': {'gate_access':0xec, 'fault':(65535,0,3)},
    'task-gate': {'gate_access':0xe5, 'target':0x48, 'fault':(65535,0,3)},
    'task-switch': {'direct_task':True, 'fault':(65535,0,3)},
    'split-stack': {'new_sp':0x1004, 'stack_limit':0x1fff},
    'pending': {'pending':True},
    'gate-DPL': {'gate_access':0xc4, 'fault':(13,0x30,0)},
    'gate-absent': {'gate_access':0x64, 'fault':(11,0x30,0)},
    'target-data': {'target':0x38, 'fault':(13,0x38,0)},
    'target-absent': {'code_access':0x1a, 'fault':(11,0x40,0)},
    'stack-null': {'new_ss':0, 'fault':(10,0,0)},
    'stack-absent': {'stack_access':0x12, 'fault':(12,0x38,0)},
    'target-limit': {'code_limit':0xef, 'fault':(13,0,0)},
    'stack-before-IP': {'stack_limit':0x01fe, 'code_limit':0xef, 'fault':(12,0,0)},
    'parameter-one': {'words':1},
    'parameter-five': {'words':5, 'indirect':True, 'pending':True},
    'parameter-max-split': {'words':31, 'user_sp':0xffb, 'user_limit':0x1fff,
                            'new_sp':0x1004, 'stack_limit':0x1fff},
    'parameter-source-limit': {'words':5, 'user_sp':0xffe, 'fault':(12,0,0)},
    'parameter-destination-limit': {'words':5, 'stack_limit':0x1fe, 'fault':(12,0,0)},
    'parameter-overlap': {'words':5, 'new_base':0x3000, 'new_sp':0x208, 'fault':(65535,0,3)},
    'parameter-return': {'words':5, 'returns':True},
    'parameter-386-TSS': {'words':6, 'indirect':True, 'tss32':True},
    'parameter-386-TSS-word-stack': {'words':6, 'indirect':True, 'tss32':True, 'new_sp':0x8abc0200},
    'parameter-paged-direct': {'words':6, 'paging':True, 'tss32':True},
    'parameter-paged-286-TSS': {'words':6, 'indirect':True, 'paging':True},
    'parameter-paged-386-TSS': {'words':6, 'indirect':True, 'paging':True, 'tss32':True},
    'parameter-paged-ESP': {'words':6, 'indirect':True, 'paging':True, 'tss32':True,
                            'inner_esp':True, 'new_sp':0x11008, 'stack_limit':0x12fff},
    'parameter-paged-ESP-return': {'words':6, 'indirect':True, 'paging':True, 'tss32':True,
                                   'inner_esp':True, 'user_esp':True, 'returns':True},
    'parameter-paged-high-ESP-return': {'words':6, 'indirect':True, 'paging':True, 'tss32':True,
                                        'inner_esp':True, 'new_sp':0x11008, 'stack_limit':0x12fff,
                                        'returns':True, 'remap_inner':True, 'returned_esp':0x1020c},
    'parameter-paged-inner-PF': {'words':6, 'indirect':True, 'paging':True, 'tss32':True,
                                  'missing_page':6, 'fault':(14,2,0), 'cr2':0x61ec},
    'parameter-paged-caller-PF': {'words':6, 'indirect':True, 'paging':True, 'tss32':True,
                                   'user_sp':0xffe, 'user_limit':0x1fff, 'missing_page':4,
                                   'fault':(14,4,0), 'cr2':0x4008, 'partial_inner_frame':True},
}


def check(exe, rom, out, case):
    out.mkdir()
    new_sp = case.get('new_sp',0x200)
    new_ss = case.get('new_ss',0x38)
    code_access = case.get('code_access',0x9a)
    stack_access = case.get('stack_access',0x92)
    stack_limit = case.get('stack_limit',0xfff)
    code_limit = case.get('code_limit',0xfff)
    new_base = case.get('new_base',0x6000)
    fault = case.get('fault')
    pending = case.get('pending',False)
    words = case.get('words',0)
    user_sp = case.get('user_sp',0x200)
    user_limit = case.get('user_limit',0xfff)
    returns = case.get('returns',False)
    tss32 = case.get('tss32',False)
    paging = case.get('paging',False)
    inner_flags = 0x40 if case.get('inner_esp') else 0
    user_flags = 0x40 if case.get('user_esp') else 0
    tss_limit, tss_access = (0x67,0x89) if tss32 else (0x2b,0x81)
    tss_frame = (0x5004,struct.pack('<IH',new_sp,new_ss)) if tss32 else (0x5002,struct.pack('<HH',new_sp,new_ss))
    inner_pointer = new_sp if inner_flags else new_sp & 0xffff
    cr0, cr3 = (0x80000011,0x9000) if paging else (0x11,0)
    entries = {}
    inner_mapping = {}
    if paging:
        pages = {0,2,3,5,7}       # IVT/IDT, caller code/data, TSS, and boot code/GDT
        inner_pages = set(range((new_base+inner_pointer-8-2*words)//4096,(new_base+inner_pointer-1)//4096+1))
        pages.update(inner_pages)
        if words:
            pages.update(range((0x3000+user_sp)//4096,(0x3000+user_sp+2*words-1)//4096+1))
        pages.discard(case.get('missing_page'))
        if case.get('remap_inner'):
            inner_mapping = {page:0x40-2*page for page in inner_pages}
        entries = {cr3:0xa027, **{0xa000+page*4:inner_mapping.get(page,page)*4096+(0x63 if page in inner_pages else 0x67)
                                for page in sorted(pages)}}
    params = tuple(0x129a + 0x203 * i for i in range(words))
    frame_word = 'dword' if user_flags else 'word'
    frame_encoding = '<5I' if user_flags else '<5H'
    guest = bytes.fromhex('2eff1e2001' if case.get('indirect') else '9aadde3300')
    handler = b'\xca'+struct.pack('<H',words*2) if returns else b'\xf4'
    gate = struct.pack('<HHBBH',0xf0,case.get('target',0x40),words,case.get('gate_access',0xe4),0)
    if case.get('direct_task'):
        gate = descriptor(0x5000,0x67,0xe9)
    if case.get('gate_access') == 0xe5:
        gate = struct.pack('<HHBBH',0,0x48,0,0xe5,0)
    gdt = b''.join((bytes(8), descriptor(0,65535,0x9a), descriptor(0,65535,0x92),
                   descriptor(0x2000,0xfff,0xfa), descriptor(0x3000,user_limit,0xf2,user_flags),
                   descriptor(0x5000,tss_limit,tss_access),gate,descriptor(new_base,stack_limit,stack_access,inner_flags),
                   descriptor(0x7000,code_limit,code_access)))
    if case.get('gate_access') == 0xe5:
        gdt += descriptor(0x5000,0x67,0x89)
    setup = [
        'cli',
        *([f'mov dword [5004h],{new_sp}',f'mov word [5008h],{new_ss}'] if tss32
          else [f'mov word [5002h],{new_sp}',f'mov word [5004h],{new_ss}']),
        *(f'mov dword [{address}],{entry}' for address,entry in entries.items()),
        f'mov dword [2100h],{int.from_bytes(guest[:4], "little")}',f'mov byte [2104h],{guest[4]}',
        *(['mov dword [2120h],0033deadh'] if case.get('indirect') else []),
        f'mov byte [70f0h],{handler[0]}','mov word [3200h],0a55ah','mov word [3202h],5aa5h',
        *([f'mov word [70f1h],{words*2}','mov dword [2105h],0fbeefb8h','mov byte [2109h],0ffh'] if returns else []),
        *(['mov si,7d60h',f'mov di,{0x3000+user_sp}',f'mov cx,{words}',
           'rep movsw','mov si,0','mov di,0'] if words else []),
        'lgdt [7d00h]','lidt [7d50h]',
        *([f'mov eax,{cr3}','mov cr3,eax'] if paging else []),
        f'mov eax,{cr0}','mov cr0,eax','jmp 8:entry',
        'entry:','mov ax,10h','mov ds,ax','mov ss,ax',
        *(['mov cx,300','again: loop again'] if pending else []),'mov ax,28h','ltr ax',
        'mov ax,23h','mov ds,ax','mov es,ax',f'push {frame_word} 23h',f'push {frame_word} {user_sp}',
        f'push {frame_word} 403h',f'push {frame_word} 1bh',f'push {frame_word} 100h',
        'iretd' if user_flags else 'iret',
    ]
    source = ('cpu 386\nbits 16\norg 7c00h\n'+'\n'.join(setup)
              +f'\ntimes 100h-($-$$) db 0\ndw {len(gdt)-1}\ndd 7d08h\ndw 0\n'
              +'db '+','.join(map(str,gdt))+'\n'  # An empty IDT isolates the primary fault.
              +'times 160h-($-$$) db 0\n'+('dw '+','.join(map(str,params))+'\n' if params else '')
              +'times 510-($-$$) db 0\ndw 0aa55h\n')
    if case.get('gate_access') == 0xe5:
        source = source.replace('lidt [7d50h]', 'lidt [7d58h]')  # after the extra TSS
    asm = out/'gate.asm'
    binary = out/'gate.sector'
    asm.write_text(source, encoding='ascii')
    subprocess.run([ROOT/'tools/nasm-2.16.03/nasm.exe','-f','bin',asm,'-o',binary],
                   check=True, timeout=10)
    sector = binary.read_bytes()
    cold = owned_removable_firmware(initial(sector,rom,9))
    before = len(setup)-1 + (299 if pending else 0)
    eax_high = cr0 & 0xffff0000
    expected = literal([eax_high|0x23,0,0,0,user_sp,0,0,0],flags=0x403,ip=0x100,retired=before)
    expected.update(cr0=cr0,cr3=cr3,cr2=case.get('cr2',0),CPL=3,segments=[0x23,0x1b,0x23,0x23,0,0],
                    bases=[0x3000,0x2000,0x3000,0x3000,0,0],limits=[user_limit,0xfff,user_limit,user_limit,0,0],
                    access=[0xf3,0xfb,0xf3,0xf3,0,0],attributes=[user_flags|1,1,user_flags|1,user_flags|1,0,0],
                    tables=[[len(gdt)-1,0x7d08],[0,0]])
    expected_ram = bytearray(cold)
    entry_frame=struct.pack(frame_encoding,0x100,0x1b,0x403,user_sp,0x23)
    writes={tss_frame[0]:tss_frame[1],0x2100:guest,
            0x70f0:handler,0x3200:bytes.fromhex('5aa5'),0x3202:bytes.fromhex('a55a'),
            0x7c00-len(entry_frame):entry_frame}
    if case.get('indirect'):
        writes[0x2120]=bytes.fromhex('adde3300')
    if words:
        for index,value in enumerate(params):
            writes[0x3000+user_sp+index*2]=struct.pack('<H',value)
    if returns:
        writes[0x2105]=bytes.fromhex('b8efbe0fff')
    if case.get('partial_inner_frame'):
        writes[new_base+new_sp-4]=struct.pack('<HH',user_sp,0x23)
    if not fault:
        sp = inner_pointer-8-2*words
        frame = struct.pack('<'+'H'*(words+4),0x105,0x1b,*params,user_sp,0x23)
        for linear,value in enumerate(frame,new_base+sp):
            page,offset = divmod(linear,4096)
            writes[inner_mapping.get(page,page)*4096+offset]=bytes([value])
        writes.update({0x7d45:b'\x93',0x7d4d:b'\x9b'})
        if returns:
            expected.update(EIP=0x108,retired=before+3)
            expected['registers'][0]=eax_high|0xbeef
            expected['registers'][4]=case.get('returned_esp',user_sp+2*words)
        else:
            expected.update(CPL=0,EIP=0xf1,retired=before+2,segments=[0x23,0x40,0x38,0x23,0,0],
                            bases=[0x3000,0x7000,new_base,0x3000,0,0],limits=[user_limit,code_limit,stack_limit,user_limit,0,0],
                            access=[0xf3,0x9b,0x93,0xf3,0,0],attributes=[user_flags|1,1,inner_flags|1,user_flags|1,0,0])
            expected['registers'][4]=sp if inner_flags else (new_sp & 0xffff0000) | sp
    writes.update({address:struct.pack('<I',entry) for address,entry in entries.items()})
    for address,access in ((0x7d15,0x9b),(0x7d1d,0x93),(0x7d25,0xfb),(0x7d2d,0xf3),(0x7d35,tss_access|2)):
        writes[address]=bytes([access])
    for at,data in writes.items():
        expected_ram[at:at+len(data)]=data
    clock_calls = 0
    def clock():
        nonlocal clock_calls
        clock_calls+=1
        return 2 if pending and clock_calls>=3 else 0

    from build_v2 import layout
    files = {r'C:\TOOLS\GLABIOS.ROM':rom} if layout(exe[32:]).get('external_rom') else {}
    g=run(exe,sector+bytes(737280-512),initial_RAM=cold,host_clock=clock,extra_files=files,
          seconds=10,native_guard=32000000)
    result=dict(EXE=SHA(exe),sector=SHA(sector),case=case,expected=expected,
                actual={k:g[k]for k in ('state','system','stop','exit_code','protected_diagnostic','pending','ISR','shadow')},
                RAM_equal=g['effective_RAM']==expected_ram,backing_equal=g['scratch']==bytes(8388608))
    receipt = out/'result.json'
    receipt.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    assert g['state']==expected,(g['state'],expected)
    assert g['system']==dict(TR=[0x28,0x5000,tss_limit,tss_access|2,0,1],LDTR=[0]*6)
    assert result['RAM_equal'] and result['backing_equal']
    assert g['stop']==(2 if fault and fault[2] else 5 if fault or returns else 1)
    if fault:
        assert g['protected_diagnostic']==dict(zip(('vector','error','reason'),fault))
    assert g['pending']==int(pending)
    assert g['native_completed'] and not any(g[k]for k in ('ISR','shadow','handles','allocations','scratch_exists'))
    assert g['INT24_restored'] and g['INT09_restored'] and g['input_unchanged']
    result['PASS']=True
    receipt.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('PASS',out.name,flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('exe','rom','out'):
        parser.add_argument('--'+key,type=Path,required=True)
    parser.add_argument('--case',choices=CASES)
    args=parser.parse_args()
    args.out.mkdir()
    exe,rom=args.exe.read_bytes(),args.rom.read_bytes()
    for name,case in CASES.items():
        if args.case is None or args.case==name:
            check(exe,rom,args.out/name,case)


if __name__=='__main__':
    main()
