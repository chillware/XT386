"""Outer DOS/BIOS model for the v2 MZ, never an implementation of guest ops.

No saved-state interface. Loads a real MZ and actual cold input file. Native
INT21/INT1A and explicit outer BIOS16 word replies only; all virtual instructions execute in native8086 assembly.
"""
import struct
import time
import fnmatch
from mmap import mmap
from common import ROOT
from build_v2 import MAX_MEASUREMENT_RETIREMENTS, layout, wrap
from test_v2_core import architecture,paging_readback,system_readback,dma_readback,gp_readback,diagnostic_readback,keyboard_event_readback,pic_readback,postbios_control_readback
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR, UC_HOOK_CODE, UC_HOOK_INSN, UC_QUERY_TIMEOUT
from unicorn.x86_const import *


def outer_allocation_layout(resident, frame_paragraphs=0x4000, cache_bytes=98304,
                            *, compact=False, dos_headroom_paragraphs=256):
    """Owned DOS model intervals, not guest RAM or a product memory cap.

    Frame paragraphs use the original 4 KiB DOS reserve convention. Advertise
    only enough space for the same frame budget and the build's actual reserve.
    The compact sweep uses a lower PSP within 640 KiB.
    """
    assert type(resident)is int and resident>=256 and resident%16==0
    psp = 0x8000 if compact else 0x10000
    frame_alignment = 4096 if compact else 65536
    menu_start=(psp+resident+4095)&~4095
    cache_start=menu_start+4096
    assert cache_bytes in(0,98304)
    frame_start=(cache_start+cache_bytes+frame_alignment-1)&-frame_alignment
    assert psp+resident<=cache_start<=cache_start+cache_bytes<=frame_start
    assert type(frame_paragraphs)is int and 512<=frame_paragraphs<=0x8100
    assert dos_headroom_paragraphs in (0, 256)
    offered_paragraphs = frame_paragraphs - 256 + dos_headroom_paragraphs
    usable=min(128,(frame_paragraphs-256)//256)*4096
    assert frame_start+offered_paragraphs*16<=0xa0000,'Owned DOS allocations exceed conventional RAM'
    return dict(resident=[psp,psp+resident],menu=[menu_start,menu_start+4096],cache=[cache_start,cache_start+cache_bytes],frames=[frame_start,frame_start+usable],advertised_frame_block=[frame_start,frame_start+offered_paragraphs*16])


def run(exe, image, *, fail=None, seconds=15, initial_RAM=None, clock_start=999, observer=None, observer_points=None, observer_memory=False, host_clock=None, keyboard_policy=None, profile_budget=False, whole_boot_profile=False, measurement_budget=False, full_install=False, install_limit=7200, outer_frame_paragraphs=0x4000, native_guard=4000000, keyboard_words=(), retain_incomplete=False, extra_files=None, writable_files=(), command_tail=None, file_fail=None, creatable_files=(), outer_irq9_packets=(), outer_irq9_policy=None, outer_irq9_limit=16, outer_break_signal=None, host_video_input=None, host_video_output=None, host_video_rom=None, host_video_entry=None, host_video_vectors=None, host_video_bda=None, host_video_device=None, host_pit_clock=None, host_mouse_events=None, host_video_snapshot=False, host_mouse_video_hook=False, debug_snapshots=None, snapshot_retired=None, compact_outer_layout=False, host_ega=False, outer_irq9_bios_words=None, capture_diagnostic_log=False):
    # Full cold DOS needs more native interpreter instructions than the early
    # component32M ceiling. Each caller still declares a fixed count and the
    # independent wall bound before launch (<=120s normally,<=3600s for the
    # explicit profiling path below); no live extension/resume.
    # The installed API takes size_t (64 bits on this host). A fresh, explicitly
    # budgeted Windows census can outgrow the former 4B component ceiling.
    # This changes no live invocation and never removes its independent clock.
    import ctypes
    body=exe[32:];m=layout(body)
    bank_count=m.get('backing_banks',8 if body.count(b'V2BK0001')==1 else 1)
    banked_backing=bank_count>1
    backing_names=tuple(f'XT386.${i:02X}' for i in range(bank_count)) if banked_backing else ('XT386.$$$',)
    backing_names=list(backing_names)
    backing_suffixes=[name[5:] for name in backing_names]
    menu_scratch=['XT386.UI$']
    backing_size=8388608//len(backing_names)
    backing_offsets={name:i*backing_size for i,name in enumerate(backing_names)}

    def select_backing_group(stem):
        assert len(stem)==5 and stem.startswith('XT') and stem[2:].isascii() and stem[2:].isdigit()
        backing_names[:]=[stem+suffix for suffix in backing_suffixes]
        backing_offsets.clear()
        backing_offsets.update((name,i*backing_size) for i,name in enumerate(backing_names))
    captured_backing={}
    assert type(measurement_budget)is bool
    if measurement_budget:assert 1<=m.get('stop_at_retired',0)<=MAX_MEASUREMENT_RETIREMENTS
    # Explicit normal-stop measurement builds need the whole-boot count
    # budget without enabling census hooks. Ordinary runs retain old caps.
    maximum_guard=16000000000 if (profile_budget or measurement_budget)and ctypes.sizeof(ctypes.c_size_t)>=8 else 4000000000
    # A full original install includes formatting, expanded file copies and
    # disk swaps. Only an explicit writable hosted disk workload gets this
    # larger count budget. The caller still supplies its independent clock.
    assert type(full_install)is bool
    if full_install:
        assert profile_budget and len(writable_files)==1 and ctypes.sizeof(ctypes.c_size_t)>=8
        maximum_guard=192000000000
        # The measured stock WfW floppy chain can exceed the ordinary install
        # count. Admit the longer count only with its long wall budget and one
        # owned write-through disk, keeping the independent deadline mandatory.
        if install_limit==19800 and isinstance((extra_files or {}).get(next(iter(writable_files))),mmap):
            maximum_guard=320000000000
    assert type(native_guard)is int and 0<native_guard<=maximum_guard
    assert not profile_budget or observer is not None
    assert type(observer_memory)is bool and(not observer_memory or observer is not None)
    assert type(whole_boot_profile)is bool and(not whole_boot_profile or profile_budget)
    # Full30M per-form/lifetime accounting is explicitly requested;this new
    # opt-in measurement budget changes no CPU/device path or live deadline.
    # Exact whole-boot clock attribution is a hosted measurement,not a
    # native86Box run. The caller still owns one fixed preparation-inclusive
    # deadline;ordinary fixtures and shorter profiles keep their old bounds.
    assert type(install_limit) is int and 7200<=install_limit<=19800
    assert full_install or install_limit==7200
    assert 0<seconds<=(install_limit if full_install else 14400 if measurement_budget else 64800 if whole_boot_profile else 3600 if profile_budget else 120)
    started = time.monotonic()
    fault=fail if isinstance(fail,dict)else None
    if fault:
        assert set(fault)=={'operation','position','partial','error'}
        assert fault['operation']in('read','write')and 0<=fault['position']<8388608
        assert 0<=fault['partial']<4096 and(fault['error']is None or 0<fault['error']<=65535)
    provider_failures=[]
    assert wrap(body) == exe and len(image) in (368640,737280,1228800,1474560,1720320)
    cache_bytes=m['cache_allocation_paragraphs']*16
    if compact_outer_layout:
        assert (profile_budget or measurement_budget) and not cache_bytes and debug_snapshots is None
    allocation_layout=outer_allocation_layout(m['DOS_allocation'],outer_frame_paragraphs,cache_bytes,
                                              compact=compact_outer_layout,dos_headroom_paragraphs=m.get('dos_headroom_paragraphs',256))
    psp=allocation_layout['resident'][0]
    psp_segment=psp>>4
    cache_segment=allocation_layout['cache'][0]>>4
    frame_segment=allocation_layout['frames'][0]>>4
    base = psp+256; data = base+m['data_file_offset']; u=Uc(UC_ARCH_X86, UC_MODE_16)
    u.mem_map(0,1048576);u.mem_write(base,body[:m.get('loaded_body_bytes',len(body))])
    if host_video_rom is not None:
        assert isinstance(host_video_rom,bytes)and 4096<=len(host_video_rom)<=32768
        assert isinstance(host_video_entry,tuple)and len(host_video_entry)==2 and all(type(v)is int and 0<=v<=65535 for v in host_video_entry)
        u.mem_write(0xc0000,host_video_rom)
        u.mem_write(0x40,struct.pack('<HH',host_video_entry[1],host_video_entry[0]))
        if host_video_vectors is not None:
            assert isinstance(host_video_vectors,dict)and set(host_video_vectors)<={0x1f,0x42,0x43,0x6d}
            for vector,(segment,offset)in host_video_vectors.items():u.mem_write(vector*4,struct.pack('<HH',offset,segment))
        if host_video_bda is not None:
            assert isinstance(host_video_bda,bytes)and len(host_video_bda)==40
            u.mem_write(0x484,host_video_bda)
    else:assert host_video_entry is None
    from v2_cga_ports_fixture import CgaPorts
    cga_host = isinstance(host_video_device, CgaPorts)
    if host_ega:
        assert host_video_device is None and host_video_rom is None
        u.mem_write(0x463, b'\xd4\x03')
    if host_video_device is not None:
        assert host_video_input is None and host_video_output is None
        host_video_device.install(u,m,data)
        host_video_input=host_video_device.read;host_video_output=host_video_device.write
    if observer is not None:
        def observe(machine,address,size,unused):
            args=(machine,address-base,size,m)
            if observer_memory:observer(*args,read_backing)
            else:observer(*args)
        if observer_points is None:
            u.hook_add(UC_HOOK_CODE,observe,begin=base,end=base+m['code_end']-1)
            if 'cold_file_offset'in m:
                start=base+m['cold_file_offset']
                u.hook_add(UC_HOOK_CODE,observe,begin=start,end=start+m['cold_bytes']-1)
            if 'translator_file_offset'in m:
                start=base+m['translator_file_offset']
                u.hook_add(UC_HOOK_CODE,observe,begin=start,end=start+m['translator_bytes']-1)
                # Actual emitted host code;observer is read-only and never
                # interprets guest instructions or writes generated bytes.
                start=cache_segment*16+m.get('tx_code_cache_offset',65536)
                u.hook_add(UC_HOOK_CODE,observe,begin=start,end=start+m.get('tx_code_cache_bytes',32768)-1)
            if 'device_file_offset'in m:
                start=base+m['device_file_offset']
                u.hook_add(UC_HOOK_CODE,observe,begin=start,end=start+m['device_bytes']-1)
        else:
            # Existing read-only observer, narrowed to declared ABI boundaries.
            # Avoid Python callbacks on every native instruction for one witness.
            assert observer_points and len(set(observer_points))==len(observer_points)
            if "resume" in observer_points:
                assert debug_snapshots is not None and debug_snapshots.resume is not None
            points={m[point]for point in observer_points if point!="resume"}
            tight_tag=next((tag for tag in (b'V2TC0001',b'V2TC0002',b'V2TC0003',b'V2TC0004')if body.count(tag)==1),None)
            if 'step'in observer_points and tight_tag:
                # The replacing loop publishes at every16-bit count carry.
                # Read stable exports and checked instruction boundaries;
                # never reconstruct or write a partially executed fast state.
                checked=struct.unpack_from('<H',body,body.index(tight_tag)+8)[0]
                points.update((m['retire'],checked))
            for at in sorted(points):
                assert 0<=at<m['code_end']
                u.hook_add(UC_HOOK_CODE,observe,begin=base+at,end=base+at)
    poison_start = m['bss_start']+m.get('startup_overlap_bytes',0)
    u.mem_write(data+poison_start,b'\xa5'*(m['stack_top']-poison_start))
    command=b' CASE.BIN'if command_tail is None else command_tail
    assert isinstance(command,bytes)and len(command)<=126 and b'\r'not in command and b'\n'not in command
    u.mem_write(psp+0x80,bytes([len(command)])+command+b'\r')
    for reg,value in ((UC_X86_REG_CS,base>>4),(UC_X86_REG_IP,0),(UC_X86_REG_SS,data>>4),
                      (UC_X86_REG_SP,m['stack_top']),(UC_X86_REG_DS,psp_segment),(UC_X86_REG_ES,psp_segment),
                      (UC_X86_REG_EFLAGS,0x202)):u.reg_write(reg,value)
    ivt=bytes.fromhex('34127856');u.mem_write(0x90,ivt)
    if outer_irq9_bios_words is not None:
        assert isinstance(outer_irq9_bios_words, dict) and debug_snapshots is None
        assert all(type(p) is int and p > 0 and type(w) is int and 0 < w <= 0xffff
                   for p, w in outer_irq9_bios_words.items())
        # The old host handler reads the same XT latch, publishes the fixture's
        # BIOS word, pulses port B and sends the host PIC EOI before IRET.
        u.mem_write(0xf0100, bytes.fromhex('50e460cdfee46188c40c80e66188e0e661b020e62058cf'))
        u.mem_write(0x24, struct.pack('<HH', 0x100, 0xf000))
        start = 0x2e if outer_break_signal else 0x1e
        u.mem_write(0x41a, struct.pack('<HH', start, start))
    keyboard_ivt=bytes(u.mem_read(0x24,4))
    files={'CASE.BIN':bytearray(image)};handles={};positions={};access={};allocations={};trace=[];out=bytearray();result={}
    own_exe = 'C:\\XT386.EXE' if 'rom_overlay_offset' in m else None
    if m.get('external_rom'):
        own_exe = r'C:\TOOLS\XT386.EXE'
    if own_exe:
        # An EXEC-style DOS environment names the unchanged EXE as a
        # read-only file. The product still opens and reads the trailer.
        env = psp - 256
        u.mem_write(env-16, struct.pack('<BHH',ord('M'),psp_segment,16))
        u.mem_write(env,b'PATH=C:\\DOS\0\0\x01\0'+own_exe.encode('ascii')+b'\0')
        u.mem_write(psp+0x2c,struct.pack('<H',env>>4))
        files[own_exe] = exe
    # Explicit outer-DOS file fixtures only. This never implements a guest
    # disk/INT13 operation: native product code must open/seek/read/write them.
    extras={}if extra_files is None else extra_files
    # The stock Win95 floppy set adds thirteen read-only files beside a
    # config and one owned writable HDD. Other runs keep the old ceiling.
    assert isinstance(extras,dict)and len(extras)<=(15 if full_install else 10)
    def file_limit(name, data):
        if full_install and name in writable_files and isinstance(data,mmap):
            return 504*1024**2
        return 64*1024**2
    assert all(isinstance(n,str)and n==n.upper()and 0<len(n)<=127 and '\0'not in n and n not in files
               and (isinstance(v,bytes) or (full_install and n in writable_files and isinstance(v,mmap)))
               and len(v)<=file_limit(n,v) for n,v in extras.items())
    assert sum(len(v) for v in extras.values() if not isinstance(v,mmap))<=128*1024**2
    writable=set(writable_files);assert writable<=set(extras)
    creatable=set(creatable_files);assert len(creatable)<=8 and all(isinstance(n,str)and n==n.upper()and 0<len(n)<=127 and n!='CASE.BIN'and n not in backing_offsets for n in creatable)
    # An installer can give its owned fixed image a live file mapping. Keep
    # its partial writes on disk if this hosted process is interrupted.
    files.update({n:v if isinstance(v,mmap) else bytearray(v) for n,v in extras.items()})
    file_io={n:dict(read=0,write=0,seek=0,commit=0)for n in extras}
    if own_exe:file_io[own_exe]=dict(read=0,write=0,seek=0,commit=0)
    for n in creatable:file_io.setdefault(n,dict(read=0,write=0,seek=0,commit=0))
    file_calls={};file_failures=[];deleted_images={}
    if file_fail:
        assert set(file_fail)=={'name','operation','call','error','partial'}
        assert file_fail['operation']in('open','create','seek','read','write','close','commit')and file_fail['call']>0
        assert file_fail['error']is None or 0<file_fail['error']<=65535
        assert file_fail['partial']is None or 0<=file_fail['partial']<=65535
    def file_failure(name,operation):
        key=(name,operation);file_calls[key]=file_calls.get(key,0)+1
        if file_fail and not file_failures and name==file_fail['name']and operation==file_fail['operation']and file_calls[key]==file_fail['call']:
            file_failures.append(dict(file_fail));return file_fail
        return None
    initial_log_size=len(files.get('XT386.LOG',b''))
    collision_name=backing_names[-1]
    if fail=='collision':files[collision_name]=bytearray(b'FOREIGN_UNTOUCHED')
    assert 0<=clock_start<0x1800b0
    ticks=[clock_start];next_handle=[10];scratch_snapshot=[None];frame_allocation=[None]
    handle_limit=[20]
    # Public native-host keyboard-pin fixtures only. Interrupt through the
    # actual installed IVT09; never modify virtual guest CPU/RAM or UI flags.
    # The event arrives after an empty BIOS peek, before its caller resumes.
    packets=list(outer_irq9_packets)
    assert outer_irq9_policy is None or (callable(outer_irq9_policy) and not packets)
    assert type(outer_irq9_limit) is int and 1<=outer_irq9_limit<=32
    assert len(packets)<=min(outer_irq9_limit, 16 if outer_irq9_bios_words is None else 32)
    def supported_outer_scan(scan):
        if outer_irq9_bios_words is None:
            return scan in (1, 0x53, 0x81, 0xd3)
        return type(scan) is int and 0 < scan < 0xff
    assert all(type(n)is int and n>0 and supported_outer_scan(scan) and 0<=mods<=15 for n,scan,mods in packets)
    assert [p[0]for p in packets]==sorted(set(p[0]for p in packets))
    outer_polls=[0];irq_active=[None];irq_events=[]
    break_delivered = None
    if outer_break_signal is not None:
        break_vector, break_poll = outer_break_signal
        assert break_vector in (0x1b, 0x23) and (break_poll == 'menu' or type(break_poll) is int and break_poll >= 0)
        original_break_vectors = {vector: bytes(u.mem_read(vector * 4, 4)) for vector in (0x1b, 0x23)}

    def deliver_break(flags):
        nonlocal break_delivered
        raw = bytes(u.mem_read(break_vector * 4, 4))
        assert raw != original_break_vectors[break_vector] and raw != bytes(4)
        enter_interrupt(struct.unpack('<HH', raw), flags)
        break_delivered = break_vector

    def enter_interrupt(target, flags):
        sp = (u.reg_read(UC_X86_REG_SP) - 6) & 65535
        frame = struct.pack('<3H', u.reg_read(UC_X86_REG_IP), u.reg_read(UC_X86_REG_CS), flags & 65535)
        u.mem_write(u.reg_read(UC_X86_REG_SS) * 16 + sp, frame)
        u.reg_write(UC_X86_REG_SP, sp)
        u.reg_write(UC_X86_REG_EFLAGS, flags & ~0x300)
        u.reg_write(UC_X86_REG_CS, target[1])
        u.reg_write(UC_X86_REG_IP, target[0])

    outer_dta=[(psp_segment,0x80)];find_names=[];find_index=[0];outer_video=[]
    outer_cursor=[0,0x607];video_boundary=[];pit_latch=[None,0];outer_vga_state={}
    u.mem_write(0x449,b'\x03') # native outer BIOS text mode,not guest BDA
    def host_in(machine,port,size,unused):
        if port==0x40 and size==1:
            try:
                assert host_pit_clock is not None and pit_latch[0] is not None,'Outer PIT source not supplied or no counter latch'
                value=(pit_latch[0]>>(8*pit_latch[1]))&255
                pit_latch[1]+=1
                if pit_latch[1]==2:pit_latch[:]=[None,0]
                return value
            except Exception as error:
                video_boundary.append('Outer PIT input: '+repr(error));machine.emu_stop();return 0
        if 0x3b0<=port<=0x3df and size==1:
            try:
                if host_video_input is None:raise RuntimeError('Outer video status backend not supplied')
                value=host_video_input(port,size)
                assert type(value)is int and 0<=value<=255,'Invalid outer video input byte'
            except Exception as error:
                # IN's ctypes callback MUST return an integer. Stop native
                # execution here,then discard its ABI placeholder;never let
                # it reach the next instruction that publishes guest AL.
                video_boundary.append(repr(error));machine.emu_stop();return 0
            return value
        assert irq_active[0]is not None and size==1 and port in(0x60,0x61)
        return irq_active[0]if port==0x60 else 0x21
    u.hook_add(UC_HOOK_INSN,host_in,None,1,0,UC_X86_INS_IN)
    def host_out(machine,port,size,value,unused):
        if port in(0x40,0x43):
            try:
                assert (port,size,value)==(0x43,1,0),'Guest programming must never reach outer PIT'
                assert host_pit_clock is not None,'Outer PIT source not supplied'
                stamp=host_pit_clock(machine,m)
                assert type(stamp)is int and 0<=stamp<0x1800b0*65536
                pit_latch[:]=[(-2*(stamp&0x7fff))&65535,0]
            except Exception as error:
                video_boundary.append('Outer PIT latch: '+repr(error));machine.emu_stop()
            return
        if 0x3b0<=port and port+size<=0x3e0 and size in(1,2):
            try:
                if host_video_output is None:raise RuntimeError('Outer video control backend not supplied')
                # Native8088 OUT DX,AX is two ordered8-bit ISA transactions.
                # The native helper can use the word instruction;the selected
                # card fixture still owns each byte and any first side effect.
                for i in range(size):host_video_output(port+i,1,(value>>(8*i))&255)
            except Exception as error:
                video_boundary.append(repr(error));machine.emu_stop()
            return
        assert irq_active[0]is not None and size==1 and port in(0x61,0x20)
        irq_events[-1]['writes'].append([port,value])
        if port==0x20:assert value==0x20;irq_active[0]=None
    u.hook_add(UC_HOOK_INSN,host_out,None,1,0,UC_X86_INS_OUT)

    def read_backing():
        """Read-only checkpoint view; never a restore or guest execution route."""
        return b''.join(files[name] for name in backing_names)
    def read_backing_slice(address,length):
        # Code-source observations need4-byte entries or<=15 code bytes,not
        # an8MiB snapshot per lookup. Keep the original full-view API intact.
        assert type(address)is int and type(length)is int
        assert 0<=address<=8388608 and 0<=length<=4096 and address+length<=8388608
        if not length:return b''
        bank,offset=divmod(address,backing_size)
        head=bytes(files[backing_names[bank]][offset:offset+length])
        if offset+length<=backing_size:return head
        return head+bytes(files[backing_names[bank+1]][:length-len(head)])
    read_backing.read_slice=read_backing_slice

    def word(name):return int.from_bytes(u.mem_read(data+m[name],2),'little')
    mouse=None
    if host_mouse_events is not None:
        from v2_outer_mouse import OuterMouse
        pool_end = allocation_layout['advertised_frame_block'][1]
        driver_start = max(0x90000, pool_end)
        assert pool_end <= driver_start and driver_start % 16 == 0 and driver_start + 512 <= 0xa0000
        mouse=OuterMouse(u,host_mouse_events,lambda:int.from_bytes(u.mem_read(data+m['arch']+136,4),'little'),video_hook=host_mouse_video_hook,driver_segment=driver_start//16)
    def cstring(at,terminator=0):
        raw=bytearray()
        for i in range(256):
            b=u.mem_read(at+i,1)[0]
            if b==terminator:return bytes(raw)
            raw.append(b)
        raise AssertionError('Bounded native string')
    def reply(cf=False,ax=None):
        if ax is not None:u.reg_write(UC_X86_REG_AX,ax)
        u.reg_write(UC_X86_REG_EFLAGS,(u.reg_read(UC_X86_REG_EFLAGS)&~1)|int(cf))
    trace_seen=[0]
    def native(machine,number,unused):
        nonlocal break_delivered
        if time.monotonic()-started > seconds:raise TimeoutError('Owned v2 hosted bound')
        ax,bx,cx,dx,ds,es=(u.reg_read(r)for r in (UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_DS,UC_X86_REG_ES))
        ah=ax>>8;trace_seen[0]+=1
        if len(trace)<4096:trace.append([number,ax,bx,cx,dx,ds,es])
        if number == 0xfe and outer_irq9_bios_words is not None:
            assert u.reg_read(UC_X86_REG_CS) == 0xf000 and u.reg_read(UC_X86_REG_IP) == 0x105
            assert irq_active[0] == ax & 0xff
            if (outer_break_signal == (0x1b, outer_polls[0]) and break_delivered is None
                    and irq_active[0] == 0x46 and irq_events[-1]['modifiers'] & 4):
                # Ctrl+Break flushes the host ring and leaves the BIOS zero word.
                u.mem_write(0x41a, struct.pack('<HHH', 0x1e, 0x20, 0))
                deliver_break(u.reg_read(UC_X86_REG_EFLAGS))
                return
            word = outer_irq9_bios_words.get(irq_events[-1]['poll'])
            if word is not None:
                head, tail = struct.unpack('<HH', bytes(u.mem_read(0x41a, 4)))
                next_tail = 0x1e if tail == 0x3c else tail + 2
                if next_tail != head:
                    u.mem_write(0x400 + tail, struct.pack('<H', word))
                    u.mem_write(0x41c, struct.pack('<H', next_tail))
            return
        if number==0x33:
            assert mouse is not None,'Outer mouse driver not supplied'
            mouse.api();return
        if number==0x1a:
            assert ah==0
            if host_pit_clock is not None:
                stamp=host_pit_clock(u,m)
                assert type(stamp)is int and 0<=stamp<0x1800b0*65536
                ticks[0]=stamp>>16
            else:ticks[0]=(ticks[0]+1)%0x1800b0 if host_clock is None else host_clock()
            assert type(ticks[0])is int and 0<=ticks[0]<0x1800b0
            u.reg_write(UC_X86_REG_CX,ticks[0]>>16);u.reg_write(UC_X86_REG_DX,ticks[0]&65535)
            # BIOS AH=00 consumes the outer PC midnight indicator.
            reply(ax=u.mem_read(0x470, 1)[0])
            u.mem_write(0x470, b'\0')
            if outer_break_signal is not None and break_poll == 0 and break_delivered is None:
                deliver_break(u.reg_read(UC_X86_REG_EFLAGS))
            elif mouse is not None:mouse.offer()
            return
        if number==0x11 and (cga_host or host_ega):
            reply(ax=0x20)
            return
        if number==0x10 and ax==0x1a00:
            if not (cga_host or host_ega):
                u.reg_write(UC_X86_REG_BX,8)
                reply(ax=0x001a)
            return
        if number==0x10 and ax==0x1200 and bx==0x0010:
            if host_ega:
                u.reg_write(UC_X86_REG_BX, 3)
                u.reg_write(UC_X86_REG_CX, 9)
            return
        if number==0x10:
            # W1 outer text-menu cursor calls only. Virtual INT10 remains in
            # the guest/native interpreter; this is not a video acceleration.
            outer_video.append([ax,bx,cx,dx])
            if ax==0x0e07:
                assert bx==0
                return
            if ax in(0x1c00,0x1c01,0x1c02):
                assert cx==7
                if host_video_device is None or not host_video_device.planar:
                    u.reg_write(UC_X86_REG_AX,ax&0xff00);return
                import copy
                fields=('misc','feature','seq_index','gc_index','crt_index','seq','gc','crt','attr','attr_index','attr_data','dac','dac_addr','dac_pos','dac_state','dac_rgb','dac_mask')
                if ax==0x1c00:u.reg_write(UC_X86_REG_BX,15)
                elif ax==0x1c01:
                    outer_vga_state.update(registers={k:copy.deepcopy(getattr(host_video_device,k))for k in fields},
                                           BDA={at:bytes(u.mem_read(at,n))for at,n in((0x449,29),(0x484,7))},
                                           cursor=outer_cursor[:],buffer=es*16+bx)
                    u.mem_write(es*16+bx,b'\xa5'*960)
                    host_video_device.vram[-64:]=bytes(64);host_video_device.latch[:]=bytes(4)
                else:
                    assert outer_vga_state and es*16+bx==outer_vga_state['buffer'] and bytes(u.mem_read(es*16+bx,960))==b'\xa5'*960
                    for k,v in outer_vga_state['registers'].items():setattr(host_video_device,k,copy.deepcopy(v))
                    for at,raw in outer_vga_state['BDA'].items():u.mem_write(at,raw)
                    outer_cursor[:]=outer_vga_state['cursor']
                    host_video_device.vram[-64:]=bytes(64);host_video_device.latch[:]=bytes(4)
                u.reg_write(UC_X86_REG_AX,0x1c);return
            if ax in (1, 3):
                columns = 80 if ax == 3 else 40
                u.mem_write(0x449, bytes((ax,)) + struct.pack('<H', columns))
                if cga_host:
                    host_video_device.reset()
                    u.mem_write(0xb8000,b'\x20\x07'*8192)
                    outer_cursor[:]=[0,0x607]
                    return
                assert host_video_device is not None and host_video_device.planar
                host_video_device.vram[:]=b'\xcc'*262144
                host_video_device.gc[5]=0x10;host_video_device.gc[6]=0x0e
                host_video_device.seq[2]=3;host_video_device.seq[4]=2
                outer_cursor[:]=[0,0x607];return
            if ah==3:assert bx>>8==0;u.reg_write(UC_X86_REG_CX,outer_cursor[1]);u.reg_write(UC_X86_REG_DX,outer_cursor[0])
            elif ah==1:outer_cursor[1]=cx
            elif ah==2:assert bx>>8==0;outer_cursor[0]=dx
            else:raise AssertionError(('Unexpected outer menu video API',hex(ax)))
            return
        if number==0x16:
            assert ah in (0,1),'Only ordinary outer BIOS word peek/consume'
            if (ah == 0 and outer_break_signal is not None and break_poll == 'menu'
                    and break_delivered is None and b'1 Insert floppy' in bytes(u.mem_read(0xb8000, 4000))[::2]):
                u.reg_write(UC_X86_REG_AX, 0)
                deliver_break(u.reg_read(UC_X86_REG_EFLAGS))
                return
            if ah==1:
                outer_polls[0]+=1
                if outer_break_signal is not None and break_delivered is None and outer_polls[0] == break_poll and not (
                        break_vector == 0x1b and packets and packets[0][:2] == (break_poll, 0x46)):
                    assert not keys and irq_active[0] is None
                    u.reg_write(UC_X86_REG_AX, 0)
                    deliver_break(u.reg_read(UC_X86_REG_EFLAGS) | 0x40)
                    return
                event=None
                if packets and packets[0][0]==outer_polls[0]:
                    _,scan,mods=packets.pop(0)
                    event=scan,mods
                elif outer_irq9_policy is not None and not keys:
                    event=outer_irq9_policy(u,m)
                if event is not None:
                    scan,mods=event
                    assert len(irq_events)<outer_irq9_limit and irq_active[0] is None
                    assert supported_outer_scan(scan) and 0<=mods<=15
                    flags=u.reg_read(UC_X86_REG_EFLAGS);assert flags&0x200,'No external native IRQ with IF0'
                    target=struct.unpack('<HH',bytes(u.mem_read(0x24,4)));assert target!=(0,0),'No installed native IRQ09'
                    # Empty outer BIOS reply, then a real native IRQ frame.
                    # This is host BDA modifier state,not virtual BDA data.
                    u.mem_write(0x417,bytes([mods]));u.reg_write(UC_X86_REG_AX,0)
                    enter_interrupt(target, (flags | 64) & ~1)
                    irq_active[0]=scan
                    irq_events.append(dict(poll=outer_polls[0],scan=scan,modifiers=mods,vector=target,writes=[]));return
            if not keys and keyboard_policy is not None:
                offered=keyboard_policy(u,m)
                assert all(type(k)is int and 0<=k<=65535 for k in offered)
                keys.extend(offered)
            if not keys and outer_irq9_bios_words is not None:
                head, tail = struct.unpack('<HH', bytes(u.mem_read(0x41a, 4)))
                if head != tail:
                    u.reg_write(UC_X86_REG_AX, int.from_bytes(u.mem_read(0x400 + head, 2), 'little'))
                    if ah == 0:
                        u.mem_write(0x41a, struct.pack('<H', 0x1e if head == 0x3c else head + 2))
                    else:
                        u.reg_write(UC_X86_REG_EFLAGS, u.reg_read(UC_X86_REG_EFLAGS) & ~64)
                    return
            if ah==1:
                empty=not keys or keys[0]is None
                if keys and keys[0]is None:keys.pop(0)
                u.reg_write(UC_X86_REG_AX,0 if empty else keys[0])
                f=u.reg_read(UC_X86_REG_EFLAGS);u.reg_write(UC_X86_REG_EFLAGS,f|64 if empty else f&~64)
            else:
                assert keys and isinstance(keys[0],int),'No fabricated host key'
                u.reg_write(UC_X86_REG_AX,keys.pop(0))
            if outer_break_signal is not None and break_poll == 0 and break_delivered is None:
                deliver_break(u.reg_read(UC_X86_REG_EFLAGS))
            elif mouse is not None:mouse.offer()
            return
        assert number==0x21,('Unexpected native API',number)
        if ah==0x4a:
            assert es==psp_segment and bx==m['DOS_paragraphs'];reply(ax=0)
        elif ah==0x48:
            if bx==65535:
                first,end=allocation_layout['advertised_frame_block']
                reply(True,8);u.reg_write(UC_X86_REG_BX,(end-first)//16)
            elif bx==256:
                if fail=='ui-allocation':reply(True,8)
                else:
                    menu_segment=allocation_layout['menu'][0]>>4
                    allocations[menu_segment]=bx;reply(ax=menu_segment)
            elif bx==6144:
                if fail=='cache-allocation':reply(True,8)
                else:allocations[cache_segment]=bx;reply(ax=cache_segment)
            else:
                assert bx==(allocation_layout['frames'][1]-frame_segment*16)//16
                allocations[frame_segment]=bx;frame_allocation[0]=[frame_segment,bx];reply(ax=frame_segment)
        elif ah==0x49:
            assert es in allocations;del allocations[es];reply(ax=0)
        elif ah==0x2f:
            u.reg_write(UC_X86_REG_ES,outer_dta[0][0]);u.reg_write(UC_X86_REG_BX,outer_dta[0][1])
        elif ah==0x1a:outer_dta[0]=(ds,dx)
        elif ah in(0x4e,0x4f):
            if ah==0x4e:
                pattern=cstring(ds*16+dx).decode('ascii').upper().replace('/','\\')
                if pattern=='.\\*.IMG':
                    assert cx==0
                    pattern='*.IMG'
                else:
                    assert m.get('external_rom') and pattern=='XT???.*' and cx==0x27
                find_names[:]=[n for n in extras if '\\'not in n and fnmatch.fnmatchcase(n,pattern)]
                find_index[0]=0
            if find_index[0]>=len(find_names):reply(True,18)
            else:
                name=find_names[find_index[0]];find_index[0]+=1;assert len(name)<=12
                entry=bytearray(43);entry[21]=0x20;struct.pack_into('<I',entry,26,len(files[name]));entry[30:30+len(name)]=name.encode()
                u.mem_write(outer_dta[0][0]*16+outer_dta[0][1],bytes(entry));reply(ax=0)
        elif ah==0x67:
            # Reproduce both the frozen 72-slot build and the swap-capable 74-slot build.
            assert bank_count==64 and bx in (bank_count+8,bank_count+10) and handle_limit[0]==20
            if fail=='handle-resize':
                reply(True,8)
            else:
                handle_limit[0]=bx
                reply()
        elif ah in (0x3d,0x5b):
            if bank_count==64:
                h=next((i for i in range(5,handle_limit[0]) if i not in handles),None)
                if h is None:
                    reply(True,4);return
            else:
                h=next_handle[0]
            name=cstring(ds*16+dx).decode('ascii').upper().replace('/','\\')
            if name.startswith('.\\'):name=name[2:] # ordinary current-directory DOS path
            if ah==0x3d:
                assert ax in(0x3d00,0x3d02)
                if extra_files is None and name!='XT386.LOG':assert name in ('CASE.BIN','XT386.CFG',own_exe) and ax==0x3d00
                injected=file_failure(name,'open')
                if injected:reply(True,injected['error']);return
                if name not in files:reply(True,2);return
                if name=='CASE.BIN'and fail=='input-open':reply(True,2);return
                if ax==0x3d02 and name not in writable and not (name=='XT386.LOG' and name not in extras):reply(True,5);return
                mode=ax&255
            else:
                alternate=len(name)==9 and name.startswith('XT') and name[2:5].isdigit()
                bank_start=alternate and name[5:]==backing_suffixes[0]
                menu_file=alternate and name[5:]=='.UI$' and 'XT386.UI$' in creatable
                assert ax==0x5b00 and(name in backing_offsets or name in creatable or bank_start or menu_file or name=='XT386.LOG')
                injected=file_failure(name,'create')
                if injected:reply(True,injected['error']);return
                if name in files:reply(True,80);return
                if bank_start and name!=backing_names[0]:
                    assert not set(handles.values()).intersection(backing_names)
                    select_backing_group(name[:5])
                if menu_file:
                    menu_scratch[0]=name
                    file_io.setdefault(name,dict(read=0,write=0,seek=0,commit=0))
                files[name]=bytearray()
                mode=2
            if bank_count!=64:next_handle[0]+=1
            handles[h]=name;positions[h]=0;access[h]=mode;reply(ax=h)
        elif ah==0x42:
            assert bx in handles and ax in (0x4200,0x4202)
            injected=file_failure(handles[bx],'seek')
            if injected:reply(True,injected['error']);return
            pos=cx<<16|dx
            if ax==0x4202:pos+=len(files[handles[bx]])
            if handles[bx]in file_io:file_io[handles[bx]]['seek']+=1
            positions[bx]=pos;reply(ax=pos&65535);u.reg_write(UC_X86_REG_DX,pos>>16)
        elif ah in (0x3f,0x40):
            assert bx in handles;name=handles[bx];pos=positions[bx]
            operation='read'if ah==0x3f else'write'
            injected=file_failure(name,operation)
            backing_position=backing_offsets[name]+pos if name in backing_offsets else None
            trigger=bool(fault and not provider_failures and backing_position is not None and cx==4096 and operation==fault['operation']and backing_position==fault['position'])
            limit=fault['partial']if trigger else cx
            if injected:limit=0 if injected['partial']is None else min(cx,injected['partial'])
            if ah==0x3f:
                raw=bytes(files[name][pos:pos+limit]);u.mem_write(ds*16+dx,raw);count=len(raw)
            else:
                if extra_files is None:assert name in backing_offsets or name=='XT386.LOG','Input must remain readonly'
                if access[bx]!=2:reply(True,5);return
                raw=bytes(u.mem_read(ds*16+dx,limit));count=len(raw)
                if pos+count>len(files[name]):
                    if isinstance(files[name],mmap):reply(True,5);return
                    files[name].extend(bytes(pos+count-len(files[name])))
                files[name][pos:pos+count]=raw
            if name in file_io:file_io[name][operation]+=count
            positions[bx]+=count
            if injected:
                reply(injected['error']is not None,ax=injected['error']if injected['error']is not None else count)
            elif trigger:
                provider_failures.append(dict(operation=operation,position=backing_position,requested=cx,actual_partial_bytes=count,error=fault['error'],partial_hex=raw.hex()))
                reply(fault['error']is not None,ax=fault['error']if fault['error']is not None else count)
            else:reply(ax=count)
        elif ah==0x3e:
            assert bx in handles
            injected=file_failure(handles[bx],'close')
            if injected:reply(True,injected['error']);return
            name=handles[bx]
            if name in backing_offsets:
                if banked_backing:captured_backing[name]=bytes(files[name])
                else:scratch_snapshot[0]=bytes(files[name])
            del handles[bx];del positions[bx];del access[bx];reply(ax=0)
        elif ah==0x68:
            assert extra_files is not None and bx in handles,'Unexpected native file commit'
            if access[bx]!=2:reply(True,5);return
            name=handles[bx];assert name in writable or name in creatable
            injected=file_failure(name,'commit')
            if injected:reply(True,injected['error']);return
            if isinstance(files[name],mmap):
                try: files[name].flush()
                except OSError:reply(True,5);return
            file_io[name]['commit']+=1;reply(ax=0)
        elif ah==0x41:
            name=cstring(ds*16+dx).decode('ascii')
            if name=='XT386.UI$' and name not in files:
                reply(True,2);return
            assert (name in backing_offsets or name in creatable or name==menu_scratch[0])and name in files
            if name in creatable and name.endswith('.IMG'):
                deleted_images[name] = (len(files[name]), files[name].count(0) == len(files[name]))
            assert name not in handles.values();del files[name];reply(ax=0)
        elif ah==9:out.extend(cstring(ds*16+dx,36));reply()
        elif ah==0x4c:result['exit_code']=ax&255;u.emu_stop()
        else:raise AssertionError(('Unexpected native DOS operation',hex(ax)))
    keys=list(keyboard_words)
    assert all(k is None or isinstance(k,int)and 0<=k<=65535 for k in keys)
    u.hook_add(UC_HOOK_INTR,native)
    resume_pc=base
    snapshots_saved=[]
    if debug_snapshots is None:
        assert snapshot_retired is None
    else:
        from hashlib import sha256
        from pathlib import Path
        from unicorn import UC_HOOK_MEM_WRITE
        # Only the explicit hosted fixture can be frozen. A live mouse wrapper
        # must return first. Stateful input policies use the snapshot driver.
        assert host_clock is None
        assert mouse is None or mouse.policy is None or debug_snapshots.save_driver is not None
        assert host_video_input is None or host_video_device is not None
        assert host_video_output is None or host_video_device is not None
        if snapshot_retired is not None:
            assert type(snapshot_retired)is int and 0<snapshot_retired<2**32

        def digest(contents):
            return sha256(contents).hexdigest()

        identity=dict(EXE=digest(exe),initial_RAM=digest(initial_RAM) if initial_RAM is not None else None,
                      image=digest(image),extras={name:digest(contents)for name,contents in extras.items()},
                      BIOS_VGA=digest(host_video_rom) if host_video_rom is not None else None,
                      harness=digest(Path(__file__).read_bytes()),command=command.hex(),
                      writable=sorted(writable),creatable=sorted(creatable),clock_start=clock_start,
                      frame_paragraphs=outer_frame_paragraphs,IRQ_limit=outer_irq9_limit,
                      failure=fail,file_failure=file_fail)
        if mouse is not None:
            identity['outer_mouse']=mouse.snapshot_identity()
        model=dict(handles=handles,positions=positions,access=access,allocations=allocations,
                   trace=trace,trace_seen=trace_seen,output=out,ticks=ticks,next_handle=next_handle,
                   scratch_snapshot=scratch_snapshot,frame_allocation=frame_allocation,packets=packets,
                   outer_polls=outer_polls,irq_active=irq_active,irq_events=irq_events,outer_dta=outer_dta,
                   find_names=find_names,find_index=find_index,outer_video=outer_video,
                   outer_cursor=outer_cursor,pit_latch=pit_latch,outer_vga_state=outer_vga_state,
                   keys=keys,file_io=file_io,file_calls=file_calls,file_failures=file_failures,
                   provider_failures=provider_failures)
        model['backing_names']=backing_names
        model['menu_scratch']=menu_scratch
        def mutable_files():
            return writable|creatable|set(backing_names)|({menu_scratch[0]} if 'XT386.UI$' in creatable else set())
        if banked_backing:model['captured_backing']=captured_backing
        if bank_count==64:
            identity['backing_banks']=bank_count
            model['handle_limit']=handle_limit

        def vga_fields():
            return {key for key,value in vars(host_video_device).items()
                    if key!='access_observer' and not callable(value)}

        if debug_snapshots.resume is not None:
            resume_pc,saved,saved_files=debug_snapshots.load(u,identity)
            fields={'model','video'} if mouse is None else {'model','video','mouse'}
            assert set(saved)==fields and set(saved['model'])==set(model)
            for key,collection in model.items():
                old=saved['model'][key]
                assert type(old) is type(collection)
                if isinstance(collection,dict):
                    collection.clear()
                    collection.update(old)
                else:
                    collection[:]=old
            select_backing_group(backing_names[0][:5])
            mutable=mutable_files()
            assert set(saved_files)<=mutable and writable<=set(saved_files)
            for name in mutable:
                if name in saved_files:
                    previous=files.get(name)
                    if isinstance(previous,mmap):
                        assert len(previous)==len(saved_files[name])
                        previous[:]=saved_files[name]
                    else:
                        files[name]=bytearray(saved_files[name])
                else:
                    files.pop(name,None)
            if host_video_device is not None:
                assert set(saved['video'])==set(vga_fields())
                for key,value in saved['video'].items():
                    setattr(host_video_device,key,value)
            else:
                assert saved['video'] is None
            if mouse is not None:
                mouse.restore_state(saved['mouse'])

        checkpoint_hook=[None]
        checkpoint_names=[]
        native_retired_at=data+m['arch']+136
        def snapshot_ready():
            return (irq_active[0] is None
                    and (host_video_device is None or host_video_device.snapshot_ready())
                    and (mouse is None or not mouse.busy))
        def capture_snapshot(name,machine,address,exact_retired=None):
            assert machine is u and snapshot_ready()
            video=({key:getattr(host_video_device,key)for key in vga_fields()}
                   if host_video_device is not None else None)
            state=dict(model=model,video=video)
            if mouse is not None:
                state['mouse']=mouse.snapshot_state()
            retirements=int.from_bytes(machine.mem_read(native_retired_at,4),'little')
            content={n:files[n]for n in mutable_files() if n in files}
            snapshot=debug_snapshots.write(name,machine,address,retirements,identity,state,content,exact_retired)
            snapshots_saved.append(dict(name=name,native_pc=address,published_retired=snapshot['published_retired'],
                                        exact_retired=snapshot['exact_retired']))
        def schedule_snapshot(name):
            checkpoint_names.append(name)
            if checkpoint_hook[0] is not None:
                return
            def capture(machine,address,_size,_unused):
                if not snapshot_ready():
                    return
                for name in checkpoint_names:
                    capture_snapshot(name,machine,address)
                checkpoint_names.clear()
                machine.hook_del(checkpoint_hook[0])
                checkpoint_hook[0]=None
            checkpoint_hook[0]=u.hook_add(UC_HOOK_CODE,capture)
        debug_snapshots.schedule=schedule_snapshot
        debug_snapshots.capture=capture_snapshot
        if snapshot_retired is not None:
            retirement_primed=[debug_snapshots.resume is not None]
            def retirement_written(machine,_access,address,width,value,_unused):
                # Only trigger after a published count. The native context,
                # unlike the guest-RAM diagnostic count, preserves live lanes.
                start=max(native_retired_at,address)
                end=min(native_retired_at+4,address+width)
                count=bytearray(machine.mem_read(native_retired_at,4))
                written=(value&((1<<(8*width))-1)).to_bytes(width,'little')
                count[start-native_retired_at:end-native_retired_at]=written[start-address:end-address]
                published=int.from_bytes(count,'little')
                if not retirement_primed[0]:
                    # Native startup poisons BSS and clears it byte by byte.
                    # A transient A5 high word is not a retired instruction.
                    retirement_primed[0]=published==0
                    return
                if published>=snapshot_retired and checkpoint_hook[0] is None:
                    schedule_snapshot(f'retired-{snapshot_retired}')
                    machine.hook_del(retirement_hook)
            retirement_hook=u.hook_add(UC_HOOK_MEM_WRITE,retirement_written,
                                       begin=native_retired_at,end=native_retired_at+3)
    boundary=None
    try:
        if observer is not None and observer_points is not None and "resume" in observer_points:
            observe(u,resume_pc,0,None)
        u.emu_start(resume_pc,0xfffff,timeout=int(seconds*1000000),count=native_guard)
    except TimeoutError as error:
        if not retain_incomplete:raise
        boundary=repr(error)
    if video_boundary:
        boundary=video_boundary[0]+';native IN/OUT callback stopped before guest result publication;ABI placeholder discarded'
        if not retain_incomplete:raise RuntimeError(boundary)
    completed='exit_code'in result
    if debug_snapshots is not None:
        debug_snapshots.schedule=None
        debug_snapshots.capture=None
        result['debug_snapshots']=snapshots_saved
        result['restored_debug_snapshot']=debug_snapshots.resume is not None
    timeout_reported=bool(u.query(UC_QUERY_TIMEOUT))
    if not completed and not retain_incomplete:
        raise AssertionError('Bounded native call returned without DOS exit (instruction/time bound), not a pass')
    if not completed:
        result['exit_code']=None
        if boundary is None:
            boundary=('Unicorn reports its wall-time timeout; no product exit' if timeout_reported else
                      'Unicorn returned without timeout or product exit; instruction-count/end boundary not independently distinguished')
        if b'V2TC0003'in body or b'V2TC0004'in body:
            result['unreturned_counter_qualification']='Native invocation may be mid instruction or unpublished fast interval. DX is the remaining countdown and EIP derives from SI plus frame bias;memory alone is not a complete architectural boundary or exact live retirement count.'
        elif b'V2TC0002'in body:
            result['unreturned_counter_qualification']='Native invocation may be mid guest instruction or retirement carry; low EIP is held in DX in the fast lane. This memory image is not a complete architectural boundary or certification of an exact live retirement count.'
        elif b'V2TC0001'in body:
            result['unreturned_counter_qualification']='Native fast interval may be incomplete: published EIP/count can lag by at most256 committed instructions. This memory image is not a complete architectural boundary or exact live retirement count.'
    result.update(native_completed=completed,incomplete_boundary=boundary,
                  native_timeout_reported=timeout_reported,
                  snapshot_scope='Completed product result'if completed else'Read-only unreturned native invocation; may be mid guest instruction, not a resumable/normal guest boundary or cleanup/pass proof',
                  actual_native_CS_IP=[u.reg_read(UC_X86_REG_CS),u.reg_read(UC_X86_REG_IP)])
    physical_snapshot=scratch_snapshot[0]
    if banked_backing:
        backing_parts={name:captured_backing.get(name,files.get(name,b'')) for name in backing_names}
        result['backing_part_lengths']={name:len(data) for name,data in backing_parts.items()}
        if all(len(data)==backing_size for data in backing_parts.values()):
            physical_snapshot=b''.join(backing_parts.values())
    elif physical_snapshot is None and not completed and backing_names[0] in files:
        physical_snapshot=bytes(files[backing_names[0]])
    stdout=out.decode('ascii')
    log=bytes(files.get('XT386.LOG',b''))
    appended=log[initial_log_size:]
    if not initial_log_size:
        appended=appended.removeprefix(b'XT386 diagnostic log\r\n')
    appended=appended.removeprefix(b'\r\n')
    report=stdout
    if appended.startswith((b'STATUS=',b'MILLION_STAMPS=')) and 'STATUS=' not in stdout:
        report+=appended.decode('ascii')
    result['stdout']=stdout
    if capture_diagnostic_log:
        result['diagnostic_log']=log
    result.update(diagnostic=diagnostic_readback(body,lambda at,n:bytes(u.mem_read(data+at,n))),state=architecture(bytes(u.mem_read(data+m['arch'],142))),
                  stop=word('stop'),native_error=word('error'),countdown=word('countdown'),
                  pending=u.mem_read(data+m['pending'],1)[0],ISR=u.mem_read(data+m['isr'],1)[0],shadow=u.mem_read(data+m['shadow'],1)[0],
                  report=report,trace=trace,trace_total=trace_seen[0],trace_omitted=trace_seen[0]-len(trace),handles=handles,allocations=allocations,
                  scratch=physical_snapshot,scratch_exists=any(name in files for name in backing_names),
                  foreign_file=bytes(files.get(collision_name,b'')),input_unchanged=bytes(files['CASE.BIN'])==image,
                  INT24_restored=bytes(u.mem_read(0x90,4))==ivt,frame_allocation=frame_allocation[0],outer_allocation_layout=allocation_layout,
                  INT09_restored=bytes(u.mem_read(0x24,4))==keyboard_ivt,
                  actual_native_DS_SS=[u.reg_read(UC_X86_REG_DS),u.reg_read(UC_X86_REG_SS)],
                  actual_native_FLAGS=u.reg_read(UC_X86_REG_EFLAGS)&65535,
                  native_guard=native_guard,native_seconds_bound=seconds,seconds=time.monotonic()-started,
                  provider_failures=provider_failures)
    result.update(outer_IRQ09_events=irq_events,outer_IRQ09_remaining=packets,outer_IRQ09_active=irq_active[0])
    if mouse is not None:result['outer_mouse']=mouse.result()
    if outer_break_signal is not None:
        result['outer_break_delivered'] = break_delivered
        result['outer_break_ring'] = struct.unpack('<HH', bytes(u.mem_read(0x41a, 4)))
        result['outer_break_vectors_restored'] = all(
            bytes(u.mem_read(vector * 4, 4)) == before for vector, before in original_break_vectors.items())
    if command_tail and b'/NEWDISK' in command_tail.upper():
        result['deleted_images'] = deleted_images
    result.update(outer_DTA_restored=outer_dta[0]==(psp_segment,0x80),outer_menu_video_calls=outer_video)
    if extra_files is not None:
        result.update(extra_files={n:bytes(files[n])for n in set(extras)|creatable if n in files},readonly_files_unchanged={n:bytes(files[n])==v for n,v in extras.items()if n not in writable},file_io=file_io,file_failures=file_failures)
    if own_exe:
        result['ROM_file_io'] = file_io[own_exe]
    if body.count(b'V2PM0001')==1:
        fields=struct.unpack_from('<3H',body,body.index(b'V2PM0001')+8)
        result['protected_diagnostic']={n:int.from_bytes(u.mem_read(data+at,2),'little')for n,at in zip(('vector','error','reason'),fields)}
    if body.count(b'V2NM0001')==1:
        at=struct.unpack_from('<H',body,body.index(b'V2NM0001')+8)[0]
        result['NMI_control_raw']=int.from_bytes(u.mem_read(data+at,2),'little')
    result['paging']=paging_readback(body,lambda at,n:bytes(u.mem_read(data+at,n)))
    result['DMA']=dma_readback(body,lambda at,n:bytes(u.mem_read(data+at,n)))
    result['keyboard_event']=keyboard_event_readback(body,lambda at,n:bytes(u.mem_read(data+at,n)))
    result['PIC']=pic_readback(body,lambda at,n:bytes(u.mem_read(data+at,n)))
    if body.count(b'V2PI0001')==1:
        offsets=struct.unpack_from('<7H',body,body.index(b'V2PI0001')+8)
        regs=bytes(u.mem_read(data+offsets[0],32));names=('vector','icw1_','icw4_','cascade','phase','lowest','special','rotate','poll','poll_irq','key_hold')
        result['PIC8259']={n+str(bank):regs[bank*16+i]for bank in(0,1)for i,n in enumerate(names)}
        result['PIC8259'].update({n+str(bank):u.mem_read(data+at+bank,1)[0]for n,at in zip(('mask','read'),offsets[1:3])for bank in(0,1)})
        result['PIC8259'].update({n:u.mem_read(data+at,1)[0]for n,at in zip(('extra_IRR','slave_IRR','slave_ISR','selected_IRQ'),offsets[3:])})
    result['postBIOS_control']=postbios_control_readback(body,lambda at,n:bytes(u.mem_read(data+at,n)))
    result['system']=system_readback(body,lambda at,n:bytes(u.mem_read(data+at,n)))
    if body.count(b'V2UA0001')==1:
        offsets=struct.unpack_from('<16H',body,body.index(b'V2UA0001')+8)
        names=('binding','IER','LCR','MCR','LSR','MSR','IIR','THRE_pending','IRQ_high','RBR','THR','divisor','TX_active','TX_byte','TX_period','TX_left')
        widths=(1,1,1,1,1,1,1,1,1,1,1,2,1,1,4,4)
        result['UART8250']={n:int.from_bytes(u.mem_read(data+at,w),'little')for n,at,w in zip(names,offsets,widths)}
    if 'backing_fills'in m:
        result['memory_counters']={k:int.from_bytes(u.mem_read(data+m[k],4),'little')for k in('backing_fills','dirty_spills','zero_fills','touched_pages')}
        retired=result['state']['retired']
        result['memory_counters']['distinct_pages_per_100000_instructions']=result['memory_counters']['touched_pages']*100000/retired if retired else None
        result['memory_counters']['qualification']='Completed native fills/spills;distinct requested ordinary physical RAM pages,excluding direct VGA/adapterROM. Per100000 is run-normalized,not a rolling-window working set. Counts reset with guest memory reset;an incomplete native interval may have unpublished retirements.'
    if 'memory_window_completed'in m:
        read=lambda name,n:int.from_bytes(u.mem_read(data+m['memory_window_'+name],n),'little')
        ns=('completed','last_end','last_length','last_distinct','total_distinct','maximum','partial_instructions','partial_distinct')
        result['memory_windows']={k:read(k,2 if k in('last_distinct','maximum','partial_distinct')else 4)for k in ns}
        result['memory_windows']['maximum_distinct']=result['memory_windows'].pop('maximum')
        if not result['native_completed']:
            # Read-only partial snapshot,including resident memo-only hits.
            # Native cleanup normally finalizes this before releasing frames.
            pages=set()
            bitmap=bytes(u.mem_read(data+m['memory_window_bitmap'],256))
            pages.update(i for i in range(2048)if bitmap[i//8]&(1<<(i%8)))
            frames=int.from_bytes(u.mem_read(data+m['frame_count'],2),'little')
            refs=bytes(u.mem_read(data+m['memory_window_references'],frames))
            tags=bytes(u.mem_read(data+m['memory_window_pages'],2*len(refs)))
            pages.update(struct.unpack_from('<H',tags,i*2)[0]for i,r in enumerate(refs)if r&2 and struct.unpack_from('<H',tags,i*2)[0]<2048)
            partial=(result['state']['retired']-result['memory_windows']['last_end'])&0xffffffff
            result['memory_windows'].update(partial_instructions=partial,partial_distinct=len(pages)if partial else 0)
        result['memory_windows']['qualification']='Distinct referenced cache-backed physical RAM pages;windows close only at existing cold account boundaries after at least100000 published retirements. Actual interval lengths reported;no extra guest clock/IRQ scheduling. Partial interval separate;incomplete native snapshots may be mid-instruction. Direct VGA/adapterROM excluded.'
    if body.count(b'V2DB0001')==1:
        at=struct.unpack_from('<H',body,body.index(b'V2DB0001')+8)[0]
        result['debug_registers']={str(n):int.from_bytes(u.mem_read(data+at+n*4,4),'little')for n in(0,1,2,3,6,7)}
    if body.count(b'V2VE0001')==1:
        at=struct.unpack_from('<H',body,body.index(b'V2VE0001')+8)[0]
        result['V86_software_exits']=int.from_bytes(u.mem_read(data+at,4),'little')
    result['GP_delivery']=gp_readback(body,lambda at,n:bytes(u.mem_read(data+at,n)))
    # Already counted native DOS operations,not guest BIOS-call estimates.
    result['native_file_calls']=[dict(name=name,operation=operation,calls=count)
                                 for(name,operation),count in sorted(file_calls.items())]
    if body.count(b'V2PT0001')==1:
        ns=('mode','reload','phase','OUT','enabled','load_wait','reload_pending','next_reload','access','write_phase','read_phase','latched','latch_phase','latch_value','active','source_valid','source_reason','source_ambiguities','last_edges','source_tick','source_phase')
        widths=(1,2,2,1,1,1,1,2,1,1,1,1,1,2,1,1,1,2,4,4,2)
        ats=struct.unpack_from('<21H',body,body.index(b'V2PT0001')+8)
        result['PIT8253']={n:int.from_bytes(u.mem_read(data+at,w),'little')for n,at,w in zip(ns,ats,widths)}
    if body.count(b'V2SP0001')==1:
        names=('configured','ready','low','write_phase','reload','next_reload','pending','phase','output','load_wait')
        widths=(1,1,1,1,2,2,1,2,1,1)
        addresses=struct.unpack_from('<10H',body,body.index(b'V2SP0001')+8)
        result['PIT2']={name:int.from_bytes(u.mem_read(data+at,width),'little')
                        for name,at,width in zip(names,addresses,widths)}
    result['outer_keyboard_remaining']=keys
    if 'dp_fault'in m:
        result['decoded_pool_fault']=int.from_bytes(u.mem_read(data+m['dp_fault'],2),'little')
    if 'tx_retired'in m:
        result['translated']={name:int.from_bytes(u.mem_read(data+m[key],width),'little')
            for name,key,width in [('retired','tx_retired',4),('blocks','tx_blocks',2),
                                   ('instructions','tx_instructions',2),('evictions','tx_evictions',2)]}
        if 'tx_patch_count'in m:
            result['translated']['patched_edges']=int.from_bytes(u.mem_read(data+m['tx_patch_count'],2),'little')
            result['translated']['coverage_compiled']=bool(m['tx_coverage'])
    assert type(host_video_snapshot)is bool
    device_view=host_video_device.aperture_snapshot(u)if host_video_snapshot else None
    result['screen']=device_view[0x18000:0x1c000]if device_view is not None else bytes(u.mem_read(0xb8000,0x4000))
    if device_view is not None:
        result['video_snapshot_qualification']='Explicit current VGA device read view,without latch/read-counter effects. Raw Unicorn bus staging is not VRAM. Visible graphics screen is the separately checked full planar VRAM;legacy snapshot defaults unchanged.'
    if initial_RAM is not None:
        # Read-only lazy-domain overlay after actual execution, never supplied
        # as execution RAM. The actual assembly constructor filled all accessed
        # pages. Unaccessed bytes retain the declared cold-platform identity.
        assert len(initial_RAM)==8388608
        effective=bytearray(initial_RAM)
        physical=physical_snapshot
        first=word('first_frame');count=word('frame_count')
        initialized=(0<count<=128 and 0<first and first*16+count*4096<=1048576)
        if not completed and not initialized:
            result['effective_RAM']=None
            result['RAM_overlay_qualification']='MISSING: incomplete native cache allocation/initialization'
            return result
        valid=bytes(u.mem_read(data+m['valid'],256))
        if not completed and physical is None and any(valid):
            result['effective_RAM']=None
            result['RAM_overlay_qualification']='MISSING: live backing not initialized for actual validity bitmap'
            return result
        for page in range(2048):
            if valid[page//8]&(1<<(page%8)):
                assert physical is not None
                effective[page*4096:(page+1)*4096]=physical[page*4096:(page+1)*4096]
        tags=struct.unpack('<'+'H'*count,u.mem_read(data+m['tags'],count*2))
        for slot,page in enumerate(tags):
            if page!=65535:
                assert page<2048,'Invalid actual native page tag'
                effective[page*4096:(page+1)*4096]=u.mem_read((first+slot*256)*16,4096)
        effective[0xa0000:0xc0000]=device_view if device_view is not None else u.mem_read(0xa0000,0x20000)
        if host_video_rom is not None:effective[0xc0000:0xc0000+len(host_video_rom)]=u.mem_read(0xc0000,len(host_video_rom))
        result['effective_RAM']=bytes(effective)
    return result
