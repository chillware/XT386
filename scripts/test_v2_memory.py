"""Literal native-helper ABI tests, not v2 guest/CPU or provider integration proof."""
import time
START = time.monotonic()
import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path
from common import ROOT
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR, UC_HOOK_CODE
from unicorn.x86_const import (UC_X86_REG_AX, UC_X86_REG_BX, UC_X86_REG_CX,
    UC_X86_REG_DX, UC_X86_REG_SI, UC_X86_REG_DI, UC_X86_REG_BP,
    UC_X86_REG_SP, UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS,
    UC_X86_REG_CS, UC_X86_REG_EFLAGS)

NAMES = ('discard lookup victim forget first count hand physical tlb tags rights '
         'pte segments window length references dirty pages maps_begin maps_end '
         'resolve error active memo keys memo_references scalar direct_frame direct_safe buffer_safe fetch_buffer clear touched touched_bitmap observe finish evict touch_code code_reference scalar_current scalar_masks scalar_saved_active descriptor_live descriptor_memos descriptor_frames tlb_set tlb_groups').split()
BASE = 0x10000
REGS = (UC_X86_REG_AX, UC_X86_REG_BX, UC_X86_REG_CX, UC_X86_REG_DX,
        UC_X86_REG_SI, UC_X86_REG_DI, UC_X86_REG_BP)
SHA = lambda b: hashlib.sha256(b).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=False)
    source = ROOT / 'src/v2/memory.inc'
    before = SHA(source.read_bytes())
    code_source=ROOT/'src/v2/tight_fetch.inc';code_before=SHA(code_source.read_bytes())
    (a.out / 'executing-memory.inc').write_bytes(source.read_bytes())
    (a.out / 'executing-tight_fetch.inc').write_bytes(code_source.read_bytes())
    (a.out / 'executing-test.py').write_bytes(Path(__file__).read_bytes())
    shim = '''cpu 8086
bits 16
org 100h
entry: hlt
%include "src/v2/memory.inc"
%include "src/v2/tight_fetch.inc"
section .text
v2_direct_resolve_ip: ret
test_tlb_set_frame:
V2_TLB_SET_FRAME
ret
test_touch_code_reference:
call v2_tight_publish_code
mov bx,[v2_tight_reference]
mov byte [bx],V2_FRAME_TOUCHED
ret
; Explicit modeled native page-provider ABI, not guest instructions/handlers.
v2_read_page: int 0f0h
ret
v2_write_page: int 0f1h
ret
section .data
v2_eip dd 0
v2_direct_page dw 0
v2_direct_linear_page dd 0
v2_segment_bases times 6 dd 0
v2_segment_limits times 6 dd 65535
v2_tight_ip_bias dd 0
v2_tight_window_low dw 0
v2_tight_limit dw 65535
v2_tight_reference dw 0
abi db 'V2MM0001'
dw v2_memory_discard,v2_physical_lookup,v2_clock_victim,v2_forget_frame
dw v2_first_frame,v2_frame_count,v2_clock_hand,v2_physical_frames
dw v2_tlb_frames,v2_tlb_tags,v2_tlb_page_rights,v2_tlb_pte_tables
dw v2_segment_frames,v2_window_frame,v2_window_length
dw v2_frame_reference,v2_frame_dirty,v2_frame_pages,v2_maps_begin,v2_maps_end
dw v2_resolve_ram,v2_memory_error,v2_provider_active
dw v2_segment_resolve,v2_segment_page_keys,v2_segment_references
dw v2_scalar_memos,v2_direct_frame,v2_direct_safe_end,v2_buffer_safe_end,v2_fetch_window
dw v2_scalar_clear
dw v2_touched_pages,v2_touched_bitmap
dw v2_memory_window_observe,v2_memory_window_finish,v2_memory_window_evict
dw test_touch_code_reference,v2_tight_reference
dw v2_scalar_current,v2_scalar_masks
dw v2_scalar_saved_active
dw v2_descriptor_live,v2_descriptor_memos,v2_frame_descriptors
dw test_tlb_set_frame,v2_tlb_frame_groups
section .bss
; External fetch-owner storage, not a CPU/decoder import. The memory helper
; invalidates these real ABI words when it evicts their actual native frame.
v2_direct_frame resw 1
v2_direct_safe_end resw 1
v2_buffer_safe_end resw 1
v2_fetch_window resb 64
'''
    asm, com = a.out / 'helper.asm', a.out / 'helper.COM'
    asm.write_text(shim, encoding='ascii')
    argv = [str(ROOT / 'tools/nasm-2.16.03/nasm.exe'), '-f', 'bin',
            '-o', str(com), str(asm)]
    with (a.out / 'build.stdout').open('xb') as out, (a.out / 'build.stderr').open('xb') as err:
        child = subprocess.Popen(argv, cwd=ROOT, stdout=out, stderr=err)
        build = dict(PID=child.pid, argv=argv)
        (a.out / 'build.json').write_text(json.dumps(build))
        build['numeric_wait'] = child.wait(timeout=30)
        (a.out / 'build.json').write_text(json.dumps(build))
    assert build['numeric_wait'] == 0
    blob = com.read_bytes()
    assert blob.count(b'V2MM0001') == 1
    abi = dict(zip(NAMES, struct.unpack_from('<'+str(len(NAMES))+'H', blob, blob.index(b'V2MM0001')+8)))
    window_fields=struct.unpack_from('<11H',blob,blob.index(b'V2MW0001')+8)
    map_bytes=31342 # prior31086 plus one 16-bit TLB group mask per frame
    assert abi['maps_end'] < 0xe000 and abi['maps_end']-abi['maps_begin'] == map_bytes
    rows = []

    def fresh():
        u = Uc(UC_ARCH_X86, UC_MODE_16)
        u.mem_map(0, 1048576)
        u.mem_write(BASE, b'\xa5'*65536)
        u.mem_write(BASE+256, blob)
        for reg in (UC_X86_REG_DS, UC_X86_REG_SS, UC_X86_REG_CS):
            u.reg_write(reg, BASE >> 4)
        for reg, value in zip(REGS, (0x1234, 0x2345, 0x3456, 0x4567, 0x5678, 0x6789, 0x789a)):
            u.reg_write(reg, value)
        u.reg_write(UC_X86_REG_ES, 0x5555)
        put(u, 'first', 0x3000)
        put(u, 'count', 4)
        put(u, 'hand', 3)
        return u

    def put(u, name, value, index=0):
        u.mem_write(BASE+abi[name]+index*2, struct.pack('<H', value))

    def get(u, name, index=0):
        return int.from_bytes(u.mem_read(BASE+abi[name]+index*2, 2), 'little')

    def seed_tlb(u, slot, frame):
        # Independent setup for eviction tests. Publication is tested below
        # through the real helper, not through this oracle.
        put(u,'tlb',frame,slot)
        index=(frame-get(u,'first'))//256
        if 0<=index<get(u,'count'):
            put(u,'tlb_groups',get(u,'tlb_groups',index)|1<<(slot//128),index)

    def call(u, name, flags=0x202):
        assert time.monotonic()-START < 120, 'Owned helper-group bound'
        u.reg_write(UC_X86_REG_SP, 0xeffe)
        u.reg_write(UC_X86_REG_EFLAGS, flags)
        u.mem_write(BASE+0xeffe, b'\x00\x01')
        u.emu_start(BASE+abi[name], BASE+256, count=40000)
        assert u.reg_read(UC_X86_REG_SP) == 0xf000
        assert u.reg_read(UC_X86_REG_BP) == 0x789a
        assert u.reg_read(UC_X86_REG_DS) == BASE >> 4
        assert u.reg_read(UC_X86_REG_SS) == BASE >> 4
        # Allocation words are initialized DATA, deliberately changed by the
        # fixture/reset. Only text and its padding must remain byte-exact.
        code_size = abi['first']-256
        assert bytes(u.mem_read(BASE+256, code_size)) == blob[:code_size]
        return u.reg_read(UC_X86_REG_EFLAGS) & 1

    def passed(name):
        rows.append(dict(case=name, PASS=True))
        (a.out / 'result.json').write_text(json.dumps(dict(complete=False, cases=rows)))
        print('PASS', name, flush=True)

    u = fresh()
    old = [u.reg_read(reg) for reg in REGS]
    call(u, 'discard')
    assert abi['maps_end']-abi['maps_begin']==map_bytes
    expected = bytearray(map_bytes)
    for page in range(0xa0, 0xc0):
        struct.pack_into('<H', expected, abi['physical']-abi['maps_begin']+page*2, page*256)
    pages=abi['pages']-abi['maps_begin'];keys=abi['keys']-abi['maps_begin']
    expected[pages:pages+256] = b'\xff'*256
    expected[keys:keys+12] = b'\xff'*12
    for bank in range(12):
        struct.pack_into('<H',expected,abi['scalar_current']-abi['maps_begin']+bank*2,abi['scalar']+bank*32)
        struct.pack_into('<H',expected,abi['scalar']-abi['maps_begin']+bank*32+30,abi['scalar_current']+(bank^1)*2)
    assert bytes(u.mem_read(BASE+abi['maps_begin'], map_bytes)) == expected
    assert [u.reg_read(reg) for reg in REGS] == old
    assert get(u, 'first') == 0x3000 and get(u, 'count') == 4 and get(u, 'hand') == 0
    assert u.reg_read(UC_X86_REG_ES) == 0x5555
    passed('discard exact full map, VGA identities, allocation survival and reset')

    for name, dx, ax, page, frame, offset, slot in (
        ('RAM resident', 0x12, 0x3abc, 0x123, 0x3200, 0xabc, 2),
        ('highest physical page', 0x7f, 0xf123, 0x7ff, 0x3300, 0x123, 3),
        ('direct VGA aperture', 0xa, 0x5fff, 0xa5, 0xa500, 0xfff, None),
    ):
        u = fresh(); call(u, 'discard'); put(u, 'physical', frame, page)
        u.reg_write(UC_X86_REG_AX, ax); u.reg_write(UC_X86_REG_DX, dx)
        saved_cx = u.reg_read(UC_X86_REG_CX)
        assert call(u, 'lookup') == 0
        assert (u.reg_read(UC_X86_REG_ES), u.reg_read(UC_X86_REG_SI)) == (frame, offset)
        assert (u.reg_read(UC_X86_REG_AX), u.reg_read(UC_X86_REG_DX), u.reg_read(UC_X86_REG_CX)) == (ax, dx, saved_cx)
        refs = bytearray(128)
        if slot is not None: refs[slot] = 3
        assert bytes(u.mem_read(BASE+abi['references'], 128)) == refs
        passed(name)

    for name, dx, ax in (('nonresident', 2, 0x3456), ('8MiB bound', 0x80, 0), ('high-address bound', 0xffff, 0xffff)):
        u = fresh(); call(u, 'discard')
        saved = bytes(u.mem_read(BASE+abi['maps_begin'], map_bytes))
        u.reg_write(UC_X86_REG_AX, ax); u.reg_write(UC_X86_REG_DX, dx)
        assert call(u, 'lookup') == 1
        assert bytes(u.mem_read(BASE+abi['maps_begin'], map_bytes)) == saved
        passed(name+' returns missing without publishing memory')

    for name, refs, hand, victim, next_hand, expected_refs in (
        ('second chance', [1,1,0,1], 0, 2, 3, [0,0,0,1]),
        ('all referenced wrap', [1,1,1,1], 2, 2, 3, [0,0,0,0]),
        ('wrap and skip', [1,0,1,1], 3, 1, 2, [0,0,1,0]),
        ('audit bit is not second chance', [3,3,2,3], 0, 2, 3, [2,2,2,3]),
        ('all audit and referenced wrap', [3,3,3,3], 2, 2, 3, [2,2,2,2]),
    ):
        u = fresh(); call(u, 'discard'); put(u, 'hand', hand)
        u.mem_write(BASE+abi['references'], bytes(refs))
        u.mem_write(BASE+abi['dirty'], b'\x01\x00\x01\x00')
        assert call(u, 'victim') == 0
        assert u.reg_read(UC_X86_REG_BX) == victim and get(u, 'hand') == next_hand
        assert bytes(u.mem_read(BASE+abi['references'], 4)) == bytes(expected_refs)
        assert bytes(u.mem_read(BASE+abi['dirty'], 4)) == b'\x01\x00\x01\x00'
        passed(name+' preserves dirty data ownership')

    u = fresh(); call(u, 'discard'); put(u, 'count', 0)
    assert call(u, 'victim') == 1 and get(u, 'hand') == 0
    passed('no allocated frame is not an invented victim')

    u = fresh(); call(u, 'discard')
    u.mem_write(BASE+abi['tags'], b'\x5a\xa5'*2048)
    u.mem_write(BASE+abi['rights'], b'\x47\x63'*2048)
    u.mem_write(BASE+abi['pte'], b'\x12\x03'*2048)
    for i, frame in ((0,0x3200),(10,0x3100),(2047,0x3200)):seed_tlb(u,i,frame)
    for i, frame in enumerate((0x3200,0x3100,0x3200,0,0x3300,0x3200)):put(u, 'segments', frame, i)
    for i in range(6):put(u,'keys',0x120+i,i);put(u,'memo_references',abi['references']+i,i)
    put(u, 'window', 0x3200); put(u, 'length', 15)
    scalar=bytearray(6528)
    for i in range(204):
        struct.pack_into('<H',scalar,i*32,0x3200 if i%2==0 else 0x3100)
        struct.pack_into('<3H',scalar,i*32+20,4096,4095,4095)
    u.mem_write(BASE+abi['scalar'],bytes(scalar))
    u.mem_write(BASE+abi['scalar_masks'],b'\xff'*24)
    u.mem_write(BASE+abi['scalar_saved_active'],b'\1\0')
    put(u,'direct_frame',0x3200);put(u,'direct_safe',0xff0)
    u.reg_write(UC_X86_REG_AX, 0x3200); call(u, 'forget')
    for i in range(0,204,2):
        struct.pack_into('<H',scalar,i*32,0)
        scalar[i*32+20:i*32+26]=bytes(6)
    assert bytes(u.mem_read(BASE+abi['scalar'],6528))==scalar
    assert get(u,'direct_frame')==get(u,'direct_safe')==0
    assert get(u,'buffer_safe')==abi['fetch_buffer']-1
    tlb = bytearray(4096); struct.pack_into('<H', tlb, 20, 0x3100)
    assert bytes(u.mem_read(BASE+abi['tlb'], 4096)) == tlb
    assert [get(u, 'segments', i) for i in range(6)] == [0,0x3100,0,0,0x3300,0]
    assert [get(u,'keys',i)for i in range(6)]==[65535,0x121,65535,0x123,0x124,65535]
    assert [get(u,'memo_references',i)for i in range(6)]==[0,abi['references']+1,0,abi['references']+3,abi['references']+4,0]
    assert get(u, 'window') == get(u, 'length') == 0
    assert bytes(u.mem_read(BASE+abi['tags'],4096)) == b'\x5a\xa5'*2048
    assert bytes(u.mem_read(BASE+abi['rights'],4096)) == b'\x47\x63'*2048
    assert bytes(u.mem_read(BASE+abi['pte'],4096)) == b'\x12\x03'*2048
    assert get(u,'tlb_groups',2)==0 and get(u,'tlb_groups',1)==1
    passed('all frame aliases die while stale translation metadata survives')
    put(u, 'window', 0x3100); put(u, 'length', 9)
    u.reg_write(UC_X86_REG_AX, 0x3300); call(u, 'forget')
    assert get(u, 'window') == 0x3100 and get(u, 'length') == 9
    passed('unrelated fetch window survives')

    # Literal all-map equation,including first/last/consecutive matches and
    # native ES/DF survival. The helper must scan DS's table,not the caller's
    # unrelated frame segment;no stale translation metadata is erased.
    for name,indices in (('none',()),('first',(0,)),('last',(2047,)),
                         ('consecutive',(0,1,2,1023,1024,2046,2047)),
                         ('all',tuple(range(2048)))):
        for flags in (0x202,0x602):
            u=fresh();call(u,'discard')
            entries=[0x3100]*2048
            for i in indices:entries[i]=0x3200
            u.mem_write(BASE+abi['tlb'],struct.pack('<2048H',*entries))
            for index,frame in enumerate((0x3100,0x3200),1):
                groups={slot//128 for slot,value in enumerate(entries) if value==frame}
                put(u,'tlb_groups',sum(1<<group for group in groups),index)
            expected_maps=bytearray(u.mem_read(BASE+abi['maps_begin'],map_bytes))
            for i in indices:struct.pack_into('<H',expected_maps,abi['tlb']-abi['maps_begin']+i*2,0)
            struct.pack_into('<H',expected_maps,abi['tlb_groups']-abi['maps_begin']+4,0)
            u.reg_write(UC_X86_REG_AX,0x3200);call(u,'forget',flags)
            assert bytes(u.mem_read(BASE+abi['maps_begin'],map_bytes))==expected_maps
            assert u.reg_read(UC_X86_REG_ES)==0x5555 and u.reg_read(UC_X86_REG_AX)==0x3200
            assert u.reg_read(UC_X86_REG_EFLAGS)&0x400==flags&0x400
            passed('forget '+name+' exact maps/ES/AX/DF'+str(bool(flags&0x400)))

    u=fresh();call(u,'discard');put(u,'first',0x30fc)
    for slot,frame in ((127,0x31fc),(128,0x31fc),(2047,0x31fc),
                       (128,0x32fc),(255,0x32fc),(255,0),(256,0xa000)):
        u.reg_write(UC_X86_REG_BX,slot*2);u.reg_write(UC_X86_REG_DI,frame)
        u.reg_write(UC_X86_REG_AX,0x4567);u.reg_write(UC_X86_REG_DX,0x89ab)
        call(u,'tlb_set')
        assert get(u,'tlb',slot)==frame
        assert (u.reg_read(UC_X86_REG_AX),u.reg_read(UC_X86_REG_BX),u.reg_read(UC_X86_REG_DX))==(0x4567,slot*2,0x89ab)
    assert [get(u,'tlb_groups',i)for i in range(4)]==[0,0x8003,2,0]
    u.reg_write(UC_X86_REG_AX,0x31fc);call(u,'forget')
    assert [get(u,'tlb',i)for i in (127,128,255,256,2047)]==[0,0x32fc,0,0xa000,0]
    assert [get(u,'tlb_groups',i)for i in range(4)]==[0,0,2,0]
    u.reg_write(UC_X86_REG_AX,0x32fc);call(u,'forget')
    assert get(u,'tlb',128)==get(u,'tlb_groups',2)==0 and get(u,'tlb',256)==0xa000
    passed('TLB group publication with unaligned frame base, slot rebinding, empty and direct-video pointers')

    # Public native-helper pointer fixtures. The hook only counts real
    # lookup entries; it supplies no guest/native results or cache patches.
    for slot in range(6):
        u=fresh();call(u,'discard');put(u,'physical',0x3200,0x123)
        put(u,'physical',0x3300,0x723)
        lookups=[]
        u.hook_add(UC_HOOK_CODE,lambda machine,at,size,unused:lookups.append(at),begin=BASE+abi['lookup'],end=BASE+abi['lookup'])
        def request(page):
            u.reg_write(UC_X86_REG_AX,((page&15)<<12)|0xabc)
            u.reg_write(UC_X86_REG_DX,page>>4)
            u.reg_write(UC_X86_REG_BX,slot*2);u.reg_write(UC_X86_REG_DI,page*2)
        request(0x123);assert call(u,'memo')==0 and len(lookups)==1
        assert get(u,'keys',slot)==0x246 and get(u,'segments',slot)==0x3200
        assert get(u,'memo_references',slot)==abi['references']+2
        u.mem_write(BASE+abi['references']+2,b'\0')
        request(0x123);assert call(u,'memo')==0 and len(lookups)==1
        assert (u.reg_read(UC_X86_REG_ES),u.reg_read(UC_X86_REG_SI))==(0x3200,0xabc)
        assert u.mem_read(BASE+abi['references']+2,1)==b'\3'
        request(0x723);assert call(u,'memo')==0 and len(lookups)==2
        assert (get(u,'keys',slot),get(u,'segments',slot),get(u,'memo_references',slot))==(0xe46,0x3300,abi['references']+3)
        u.reg_write(UC_X86_REG_AX,0x3300);call(u,'forget')
        assert (get(u,'keys',slot),get(u,'segments',slot),get(u,'memo_references',slot))==(65535,0,0)
        passed('segment memo '+str(slot)+' full page key/hit/reference/eviction')

    u=fresh();call(u,'discard');u.reg_write(UC_X86_REG_AX,0x5abc);u.reg_write(UC_X86_REG_DX,0xa)
    u.reg_write(UC_X86_REG_BX,0);u.reg_write(UC_X86_REG_DI,0x14a)
    assert call(u,'memo')==0 and get(u,'segments',0)==0xa500 and get(u,'memo_references',0)==0
    assert bytes(u.mem_read(BASE+abi['references'],128))==bytes(128)
    passed('direct video memo never references or allocates a RAM frame')

    for name,dx,ax,frames,active,error in (
        ('resolve bounds',0x80,0,4,0,0xfe01),
        ('resolve without allocation',0,0x2000,0,0,0xfe02),
        ('provider reentry rejected',0,0x2000,4,1,0xfe02),
    ):
        u=fresh();call(u,'discard');put(u,'count',frames)
        u.mem_write(BASE+abi['active'],bytes([active]))
        before_maps=bytearray(u.mem_read(BASE+abi['maps_begin'],map_bytes))
        if name=='resolve without allocation':
            # A1 counts a valid requested page before finding no allocation.
            # This is a diagnostic side effect,not a live map publication.
            struct.pack_into('<I',before_maps,abi['touched']-abi['maps_begin'],1)
            before_maps[abi['touched_bitmap']-abi['maps_begin']]=4
        def forbidden_provider(machine,number,unused):
            raise AssertionError(('Unexpected provider call',name,number))
        hook=u.hook_add(UC_HOOK_INTR,forbidden_provider)
        u.reg_write(UC_X86_REG_AX,ax);u.reg_write(UC_X86_REG_DX,dx)
        assert call(u,'resolve')==1 and u.reg_read(UC_X86_REG_AX)==error and get(u,'error')==error
        assert bytes(u.mem_read(BASE+abi['maps_begin'],map_bytes))==before_maps
        assert u.mem_read(BASE+abi['active'],1)==bytes([active])
        u.hook_del(hook);passed(name+' preserves live ownership and emits no I/O')

    for name,dx,active,error in (('memo-hit-provider-reentry',0,1,0xfe02),('memo-hit-outside-8MiB',0x80,0,0xfe01)):
        u=fresh();call(u,'discard');put(u,'keys',4);put(u,'segments',0x3000)
        put(u,'memo_references',abi['references']);u.mem_write(BASE+abi['active'],bytes([active]))
        old_maps=bytes(u.mem_read(BASE+abi['maps_begin'],map_bytes))
        u.reg_write(UC_X86_REG_AX,0x2000);u.reg_write(UC_X86_REG_DX,dx)
        u.reg_write(UC_X86_REG_BX,0);u.reg_write(UC_X86_REG_DI,4)
        u.hook_add(UC_HOOK_INTR,lambda machine,number,unused:(_ for _ in ()).throw(AssertionError('No provider operation allowed')))
        assert call(u,'memo')==1 and u.reg_read(UC_X86_REG_AX)==error
        assert bytes(u.mem_read(BASE+abi['maps_begin'],map_bytes))==old_maps
        passed(name+' rejects before pointer use or publication')

    # Full backing bytes and actual partial frame bytes are independent literal
    # provider-fixture expectations. This is not a DOS kernel/INT24 proof.
    for name, dirty, fail, partial in (
        ('clean replacement', False, None, 4096),
        ('dirty replacement', True, None, 4096),
        ('late write error', True, 'write', 17),
        ('late read error after dirty spill', True, 'read', 17),
    ):
        u = fresh(); call(u, 'discard'); put(u, 'hand', 0)
        put(u, 'physical', 0x3000, 4); put(u, 'pages', 4, 0)
        seed_tlb(u,2047,0x3000); put(u, 'segments', 0x3000, 2)
        put(u,'keys',8,2);put(u,'memo_references',abi['references'],2)
        put(u, 'window', 0x3000); put(u, 'length', 15)
        u.mem_write(BASE+abi['dirty'], bytes([int(dirty)]))
        u.mem_write(BASE+abi['references'], b'\x02') # audit hit without recency
        # A validated proof on the victim and a different resident page.
        # A failed dirty spill keeps the victim live; only actual eviction
        # expires its proofs, even when the subsequent fill fails partially.
        put(u,'physical',0x3100,9);put(u,'pages',9,1)
        u.mem_write(BASE+abi['descriptor_frames'],b'\1\1')
        put(u,'descriptor_live',3)
        for entry,page,frame,bit in ((0,4,0x3000,1),(1,9,0x3100,2)):
            at=BASE+abi['descriptor_memos']+entry*64
            u.mem_write(at+4,struct.pack('<2H',frame,page))
            u.mem_write(at+14,struct.pack('<H',bit))
        u.mem_write(0x30000, b'\xb4'*4096)
        backing = bytearray(8388608)
        if not dirty: backing[4*4096:5*4096] = b'\xb4'*4096
        backing[0x123000:0x124000] = b'\x23'*4096
        expected_backing = bytearray(backing)
        if dirty: expected_backing[4*4096:4*4096+(partial if fail=='write' else 4096)] = b'\xb4'*(partial if fail=='write' else 4096)
        actions = []
        def provider(machine, number, unused):
            assert number in (0xf0, 0xf1)
            kind = 'read' if number==0xf0 else 'write'
            page = machine.reg_read(UC_X86_REG_AX)
            frame = machine.reg_read(UC_X86_REG_ES)*16
            actions.append((kind, page, frame))
            (a.out / 'provider-events.json').write_text(json.dumps(dict(case=name,actions=actions)))
            assert (kind,page,frame) in (('read',0x123,0x30000),('write',4,0x30000)),(kind,page,frame)
            n = partial if fail==kind else 4096
            if kind=='read':machine.mem_write(frame, bytes(backing[page*4096:page*4096+n]))
            else:backing[page*4096:page*4096+n] = machine.mem_read(frame,n)
            for reg,value in ((UC_X86_REG_AX,5 if fail==kind else 0),(UC_X86_REG_BX,0xaaaa),(UC_X86_REG_CX,0xbbbb),(UC_X86_REG_DX,0xcccc),(UC_X86_REG_SI,0xdddd),(UC_X86_REG_DI,0xeeee),(UC_X86_REG_ES,0x7777)):
                machine.reg_write(reg,value)
            flags = machine.reg_read(UC_X86_REG_EFLAGS)
            machine.reg_write(UC_X86_REG_EFLAGS, flags|1 if fail==kind else flags&~1)
        u.hook_add(UC_HOOK_INTR, provider)
        u.reg_write(UC_X86_REG_AX,0x3abc); u.reg_write(UC_X86_REG_DX,0x12)
        u.reg_write(UC_X86_REG_BX,4);u.reg_write(UC_X86_REG_DI,0x246)
        assert call(u,'memo') == int(fail is not None)
        assert actions == ([('write',4,0x30000)] if fail=='write' else ([('write',4,0x30000)] if dirty else [])+[('read',0x123,0x30000)])
        assert backing == expected_backing
        assert get(u,'descriptor_live')==(3 if fail=='write'else 2)
        assert get(u,'descriptor_memos',2)==(0x3000 if fail=='write'else 0)
        assert get(u,'descriptor_memos',34)==0x3100
        assert bytes(u.mem_read(BASE+abi['descriptor_frames'],2))==(b'\1\1'if fail=='write'else b'\0\1')
        assert u.mem_read(BASE+abi['active'],1) == b'\x00'
        assert get(u,'error') == (5 if fail else 0)
        bitmap=bytearray(256)
        if fail!='write':bitmap[0]=16 # old physical page4 survived eviction
        assert bytes(u.mem_read(BASE+window_fields[8],256))==bitmap
        assert u.mem_read(BASE+abi['references'],1)==bytes((2 if fail=='write'else 0 if fail=='read'else 3,))
        if fail=='write':
            assert get(u,'physical',4)==0x3000 and get(u,'physical',0x123)==0
            assert get(u,'pages',0)==4 and u.mem_read(BASE+abi['dirty'],1)==b'\x01'
            assert get(u,'tlb',2047)==get(u,'segments',2)==get(u,'window')==0x3000
            assert bytes(u.mem_read(0x30000,4096))==b'\xb4'*4096
        else:
            assert get(u,'physical',4)==0 and get(u,'tlb',2047)==get(u,'window')==0
            assert get(u,'segments',2)==(0 if fail=='read'else 0x3000)
            assert u.mem_read(BASE+abi['dirty'],1)==b'\x00'
            if fail=='read':
                assert get(u,'physical',0x123)==0 and get(u,'pages',0)==0xffff
                assert bytes(u.mem_read(0x30000,4096))==b'\x23'*17+b'\xb4'*(4096-17)
            else:
                assert get(u,'physical',0x123)==0x3000 and get(u,'pages',0)==0x123
                assert (u.reg_read(UC_X86_REG_ES),u.reg_read(UC_X86_REG_SI))==(0x3000,0xabc)
                assert bytes(u.mem_read(0x30000,4096))==b'\x23'*4096
        expected_memo=(8,0x3000,abi['references'])if fail=='write'else((65535,0,0)if fail=='read'else(0x246,0x3000,abi['references']))
        assert (get(u,'keys',2),get(u,'segments',2),get(u,'memo_references',2))==expected_memo
        passed(name+' preserves ordered bytes and memo publication')

    for failed_first_fill in (False,True):
        u=fresh();call(u,'discard');put(u,'hand',0)
        # A different resident frame's aliases must survive a first fill.
        put(u,'pages',9,1);put(u,'physical',0x3100,9)
        seed_tlb(u,2047,0x3100);put(u,'segments',0x3100,5)
        put(u,'keys',18,5);put(u,'memo_references',abi['references']+1,5)
        forget_calls=[];reads=[]
        u.hook_add(UC_HOOK_CODE,lambda machine,at,size,unused:forget_calls.append(at),begin=BASE+abi['forget'],end=BASE+abi['forget'])
        def first_fill(machine,number,unused):
            assert number==0xf0,'No write on an unused frame'
            assert (machine.reg_read(UC_X86_REG_AX),machine.reg_read(UC_X86_REG_ES))==(0x123,0x3000)
            reads.append(1);failed=failed_first_fill and len(reads)==1
            machine.mem_write(0x30000,b'\x23'*(17 if failed else 4096))
            machine.reg_write(UC_X86_REG_AX,5 if failed else 0)
            flags=machine.reg_read(UC_X86_REG_EFLAGS);machine.reg_write(UC_X86_REG_EFLAGS,flags|1 if failed else flags&~1)
        u.hook_add(UC_HOOK_INTR,first_fill)
        for attempt in range(2 if failed_first_fill else 1):
            put(u,'hand',0);u.reg_write(UC_X86_REG_AX,0x3abc);u.reg_write(UC_X86_REG_DX,0x12)
            failed=failed_first_fill and attempt==0
            assert call(u,'resolve')==int(failed)
            assert get(u,'physical',0x123)==(0 if failed else 0x3000)
            assert get(u,'pages',0)==(0xffff if failed else 0x123)
            assert get(u,'error')==(5 if failed else 0)and u.mem_read(BASE+abi['active'],1)==b'\0'
            assert get(u,'tlb',2047)==get(u,'segments',5)==0x3100 and get(u,'keys',5)==18
            assert get(u,'memo_references',5)==abi['references']+1
            assert not forget_calls,'No pointer was ever published for this empty frame'
            assert bytes(u.mem_read(0x30000,4096))==(b'\x23'*17+bytes(4096-17)if failed else b'\x23'*4096)
        passed('unused frame '+('failed-fill then retry'if failed_first_fill else'first fill')+' keeps unrelated aliases without an invalidation scan')

    # Literal audit-window arithmetic,independent of the guest fixture loops.
    fields=window_fields
    widths=(4,4,4,2,4,2,4,2)
    def window(u):return tuple(int.from_bytes(u.mem_read(BASE+at,n),'little')for at,n in zip(fields,widths))
    u=fresh();call(u,'discard');assert window(u)==(0,0,0,0,0,0,0,0)
    for i,page in enumerate((0x123,0x456,0x123,0xffff)):put(u,'pages',page,i)
    u.mem_write(BASE+abi['references'],bytes((3,3,2,0)))
    u.reg_write(UC_X86_REG_AX,34463);u.reg_write(UC_X86_REG_DX,1) #99999
    old=[u.reg_read(r)for r in REGS];call(u,'observe')
    assert window(u)==(0,0,0,0,0,0,0,0)and[u.reg_read(r)for r in REGS]==old
    u.reg_write(UC_X86_REG_BX,0);call(u,'evict')
    assert u.mem_read(BASE+fields[8]+0x123//8,1)==bytes((1<<(0x123%8),))
    assert u.mem_read(BASE+abi['references'],4)==bytes((1,3,2,0))
    u.reg_write(UC_X86_REG_AX,34465);u.reg_write(UC_X86_REG_DX,1) #100001
    old=[u.reg_read(r)for r in REGS];call(u,'observe')
    assert window(u)==(1,100001,100001,2,2,2,0,0)
    assert[u.reg_read(r)for r in REGS]==old and u.reg_read(UC_X86_REG_EFLAGS)&0xffff==0x202
    assert u.mem_read(BASE+fields[8],256)==bytes(256)
    assert u.mem_read(BASE+abi['references'],4)==bytes((1,1,0,0))
    u.mem_write(BASE+abi['references'],bytes((3,1,0,0)))
    u.reg_write(UC_X86_REG_AX,18929);u.reg_write(UC_X86_REG_DX,2) #150001
    call(u,'finish');assert window(u)==(1,100001,100001,2,2,2,50000,1)
    call(u,'discard');assert window(u)==(0,0,0,0,0,0,0,0)
    assert u.mem_read(BASE+fields[8],256)==bytes(256)
    passed('actual-length window deduplicates resident/evicted aliases,keeps recency and FLAGS,finalizes partial and resets')

    for name,segment,slot in (('owned code frame',0x3200,2),('direct adapter ROM',0xc000,None),('direct video backend',0xa500,None)):
        u=fresh();call(u,'discard');u.reg_write(UC_X86_REG_ES,segment)
        call(u,'touch_code')
        refs=bytearray(128)
        if slot is not None:refs[slot]=3
        actual_refs=bytes(u.mem_read(BASE+abi['references'],128));actual_dirty=bytes(u.mem_read(BASE+abi['dirty'],128))
        (a.out/'code-reference-observation.json').write_text(json.dumps(dict(name=name,pointer=get(u,'code_reference'),references=actual_refs.hex(),dirty=actual_dirty.hex(),expected_references=refs.hex())))
        assert actual_refs==refs and actual_dirty==bytes(128),(name,get(u,'code_reference'),'Direct backend must not reference or dirty a RAM slot')
        passed(name+' publishes a reference without changing unrelated RAM ownership')

    result = dict(complete=True, cases=rows, source_SHA256=before,
        source_bookends=SHA(source.read_bytes()) == before and SHA(code_source.read_bytes())==code_before,code_source_SHA256=code_before,helper_SHA256=SHA(blob),
        helper_bytes=len(blob), map_bytes=map_bytes, seconds=time.monotonic()-START,
        qualification=__doc__, v2_guest_runs=0, modeled_provider_cases=6,
        actual_DOS_provider_INT24_tests=0)
    (a.out / 'result.json').write_text(json.dumps(result, indent=2)+'\n')
    assert result['source_bookends']
    print(json.dumps({k:v for k,v in result.items() if k!='cases'}))


if __name__ == '__main__': main()
