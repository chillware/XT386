"""Native8086 UI/XT IRQ9 ABI fixtures, not a guest or physical-key proof.

Calls real routines in the MZ. Outer DOS/BIOS and XT keyboard pins are literal
fixtures. Exact native registers, I/O order, vector ownership, guest CPU bytes,
saved video and file ownership are independent expected values.
"""
import time
START=time.monotonic()
import argparse,json,struct,re,hashlib
from pathlib import Path
from build_v2 import layout
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INTR,UC_HOOK_INSN
from unicorn.x86_const import *

def main():
    p=argparse.ArgumentParser()
    for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.out.mkdir(exist_ok=False);blob=a.exe.read_bytes();m=layout(blob[32:])
    s={}
    for line in a.map.read_text().splitlines():
        q=line.split()
        if len(q)==3 and re.fullmatch('[0-9A-Fa-f]+',q[1]):s[q[2]]=int(q[1],16)
    base=0x10100;data=base+m['data_file_offset'];dev=base+m['device_file_offset'];rows=[]
    result=dict(complete=False,cases=rows,binary_SHA256=hashlib.sha256(blob).hexdigest(),bound=70,scope=__doc__)
    def save():(a.out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    save()
    def fresh():
        u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
        u.mem_write(data+m['bss_start'],bytes(m['stack_top']-m['bss_start']))
        u.mem_write(0x24,struct.pack('<HH',0,0x8800));u.mem_write(0x88000,b'\xcf')
        for reg,value in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_ES,data>>4),(UC_X86_REG_SP,m['stack_top'])):u.reg_write(reg,value)
        def put(n,v,w=1):u.mem_write(data+s[n],int(v).to_bytes(w,'little'))
        def get(n,w=1):return int.from_bytes(u.mem_read(data+s[n],w),'little')
        if 'v2_ui_owner' in s:
            put('v2_ui_owner',0x8000,2)
        sentinel=[]
        def done(machine,at,size,user):sentinel.append(True);machine.emu_stop()
        u.hook_add(UC_HOOK_CODE,done,begin=0x90000,end=0x90000)
        def call(name,irq=False):
            assert time.monotonic()-START<70
            sentinel.clear();sp=m['stack_top']-(6 if irq else 4)
            u.mem_write(data+sp,struct.pack('<HHH',0,0x9000,0x647)if irq else struct.pack('<HH',0,0x9000))
            u.reg_write(UC_X86_REG_SS,data>>4);u.reg_write(UC_X86_REG_SP,sp)
            u.reg_write(UC_X86_REG_CS,dev>>4);u.reg_write(UC_X86_REG_IP,s[name])
            u.emu_start(dev+s[name],0xfffff,count=500000,timeout=1000000)
            assert sentinel,'Native ABI fixture did not return within declared bound'
            assert u.reg_read(UC_X86_REG_SP)==m['stack_top'],'Native UI stack must balance'
        return u,put,get,call
    def install(u, call):
        def refuse_file_access(machine, number, _unused):
            raise AssertionError(('UI install must leave existing files untouched',number))
        hook=u.hook_add(UC_HOOK_INTR,refuse_file_access)
        try:
            call('v2_ui_install')
        finally:
            u.hook_del(hook)
    try:
        for name,scan,mod,esc,delete,request,held,consume in (
            ('ordinary',0x1e,0,0,0,0,0,False),('F10-chains',0x44,0,0,0,0,0,False),
            ('escape-chains',1,0,0,0,0,0,False),('ctrl-escape-chains',1,4,0,0,0,0,False),
            ('menu-hotkey',1,12,0,0,1,1,True),('guest-delete',0x53,12,0,0,0,1,True),
            ('menu-autorepeat-no-new-request',1,12,1,0,0,1,True),
            ('reset-autorepeat-no-new-request',0x53,12,0,1,0,1,True),
            ('menu-break',0x81,0,1,0,0,0,True),('delete-break',0xd3,0,0,1,0,0,True),
            ('unowned-break-chains',0x81,0,0,0,0,0,False)):
            u,put,get,call=fresh();install(u,call);iv=bytes(u.mem_read(0x24,4))
            assert iv==struct.pack('<HH',s['v2_ui_irq'],dev>>4)
            put('v2_ui_escape_held',esc);put('v2_ui_delete_held',delete);u.mem_write(0x417,bytes([mod]))
            native_regs=(UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_BP,UC_X86_REG_SI,UC_X86_REG_DI,UC_X86_REG_DS,UC_X86_REG_ES)
            values=[0x1234,0x2345,0x3456,0x4567,0x5678,0x6789,0x789a,0x2468,0x3579]
            for reg,value in zip(native_regs,values):u.reg_write(reg,value)
            u.reg_write(UC_X86_REG_EFLAGS,0x447) # hardware interrupt has IF clear
            writes=[];chained=[];arch=bytes(u.mem_read(data+m['arch'],142))
            def inp(machine,port,size,user):assert size==1 and port in(0x60,0x61);return scan if port==0x60 else 0x21
            def out(machine,port,size,value,user):writes.append([port,size,value])
            def chain(machine,pc,size,user):chained.append([machine.reg_read(r)for r in native_regs])
            u.hook_add(UC_HOOK_INSN,inp,None,1,0,UC_X86_INS_IN);u.hook_add(UC_HOOK_INSN,out,None,1,0,UC_X86_INS_OUT)
            u.hook_add(UC_HOOK_CODE,chain,begin=0x88000,end=0x88000)
            call('v2_ui_irq',irq=True)
            actual=[u.reg_read(r)for r in native_regs]
            row=dict(name=name,PASS=False,writes=writes,chained=chained,registers=actual,request=get('v2_ui_requested'));rows.append(row);save()
            assert actual==values and u.reg_read(UC_X86_REG_EFLAGS)&0xffff==0x647
            assert writes==([[0x61,1,0xa1],[0x61,1,0x21],[0x20,1,0x20]]if consume else[])
            assert chained==([]if consume else[values]) and get('v2_ui_requested')==request
            assert get('v2_ui_delete_held'if scan in(0x53,0xd3)else'v2_ui_escape_held')==held
            if consume and scan in (0x53,0xd3):
                assert get('v2_keyboard_host_tail')==4
                assert get('v2_keyboard_host_queue',4)==scan
            assert bytes(u.mem_read(data+m['arch'],142))==arch
            u.reg_write(UC_X86_REG_DS,data>>4);call('v2_ui_finish')
            assert bytes(u.mem_read(0x24,4))==struct.pack('<HH',0,0x8800)and get('v2_ui_installed')==0
            row['PASS']=True;save();print('PASS native XT UI ABI',name,flush=True)
        # Foreign vector ownership must be an explicit error,never overwrite it.
        u,put,get,call=fresh();install(u,call);u.mem_write(0x24,b'\x11\x22\x33\x44');call('v2_ui_finish')
        assert u.reg_read(UC_X86_REG_AX)==0xfe02 and u.reg_read(UC_X86_REG_EFLAGS)&1 and bytes(u.mem_read(0x24,4))==b'\x11\x22\x33\x44'
        rows.append(dict(name='foreign-vector-not-overwritten',PASS=True));save()
        if 'v2_ui_owner' not in s:
            u,put,get,call=fresh()
            put('v2_ui_requested',1);put('v2_disk_active',1)
            disk_bytes=bytes((i*17+3)&255 for i in range(4096))
            disk_at=data+s['v2_disk_buffer'];u.mem_write(disk_at,disk_bytes)

            def unexpected_interrupt(machine,number,user):
                raise AssertionError(('Deferred menu must not call DOS or BIOS',number))

            u.hook_add(UC_HOOK_INTR,unexpected_interrupt);call('v2_ui_service')
            assert u.reg_read(UC_X86_REG_AX)==0 and not u.reg_read(UC_X86_REG_EFLAGS)&1
            assert get('v2_ui_requested')==get('v2_disk_active')==1
            assert bytes(u.mem_read(disk_at,4096))==disk_bytes
            rows.append(dict(name='menu-deferred-with-live-disk-buffer',PASS=True));save()
        for name,keys,wanted in (('menu-cancel',[27],0),('menu-shutdown',[ord('4')],3),
                                 ('menu-reset',[ord('3'),ord('Y')],2),
                                 ('menu-decline-reset',[ord('3'),ord('n')],0),
                                 ('eject-then-cancel',[ord('2'),27],0)):
            u,put,get,call=fresh();put('v2_ui_requested',1);screen=bytes((i*17+3)&255 for i in range(16384));u.mem_write(0xb8000,screen)
            arch=bytes(u.mem_read(data+m['arch'],142));put('v2_clock_pending',1);put('v2_irq_inservice',2);put('v2_interrupt_shadow',1)
            supplied=list(keys);video=[]
            def bios(machine,number,user):
                ax=machine.reg_read(UC_X86_REG_AX)
                if number==0x16:assert ax>>8==0 and supplied;machine.reg_write(UC_X86_REG_AX,supplied.pop(0));return
                assert number==0x10;video.append([ax,machine.reg_read(UC_X86_REG_CX),machine.reg_read(UC_X86_REG_DX)])
                if ax>>8==3:machine.reg_write(UC_X86_REG_CX,0x607);machine.reg_write(UC_X86_REG_DX,0x1112)
                else:assert ax>>8 in(1,2)
            u.hook_add(UC_HOOK_INTR,bios);call('v2_ui_service')
            row=dict(name=name,PASS=False,video_calls=video,result=u.reg_read(UC_X86_REG_AX));rows.append(row);save()
            assert u.reg_read(UC_X86_REG_AX)==wanted and not u.reg_read(UC_X86_REG_EFLAGS)&1 and not supplied
            assert bytes(u.mem_read(0xb8000,16384))==screen and bytes(u.mem_read(data+m['arch'],142))==arch
            assert(get('v2_clock_pending'),get('v2_irq_inservice'),get('v2_interrupt_shadow'))==(1,2,1)
            # AH01 consumes CX only; DX is not an input to cursor-shape restore.
            assert video[-2][:2]==[0x100,0x607]and video[-1]==[0x200,0x607,0x1112]
            row['PASS']=True;save();print('PASS native text menu',name,flush=True)
        for name,size,count,keys,failure,wanted in (
            ('insert360K',368640,1,[ord('1'),ord('1'),27],None,0),
            ('insert720K',737280,1,[ord('1'),ord('1'),27],None,0),
            ('insert1200K',1228800,1,[ord('1'),ord('1'),27],None,0),
            ('insert1440K',1474560,1,[ord('1'),ord('1'),27],None,0),
            ('next-directory-page',1474560,11,[ord('1'),ord('N'),ord('1'),27],None,0),
            ('empty-directory',1474560,0,[ord('1'),27,27],None,0),
            ('candidate-open-denied',1474560,1,[ord('1'),ord('1'),32,27],'open',0),
            ('candidate-invalid-size',1474561,1,[ord('1'),ord('1'),32,27],None,0),
            ('old-close-failure-retains-old',1474560,1,[ord('1'),ord('1')],'old-close',6),
            ('candidate-close-failure-retained',1474561,1,[ord('1'),ord('1')],'candidate-close',0xff03)):
            u,put,get,call=fresh();put('v2_ui_requested',1);put('v2_input_handle',11,2)
            screen=bytes((i*13+7)&255 for i in range(16384));u.mem_write(0xb8000,screen)
            arch=bytes(u.mem_read(data+m['arch'],142));supplied=list(keys);handles={11:'OLD.IMG'};closed=[];opened=[];dta=[0x12345678];listing=[0]
            names=[f'DISK{i:02}.IMG'for i in reversed(range(count))]
            def string(at):return bytes(u.mem_read(at,128)).split(b'\0')[0].decode('ascii')
            def answer(error=0,value=0):u.reg_write(UC_X86_REG_AX,error or value);u.reg_write(UC_X86_REG_EFLAGS,(u.reg_read(UC_X86_REG_EFLAGS)&~1)|bool(error))
            def fill():
                if listing[0]>=len(names):answer(18);return
                raw=names[listing[0]].encode()+b'\0';u.mem_write(dta[0]+30,raw.ljust(13,b'\0'));listing[0]+=1;answer()
            def native(machine,number,user):
                ax,bx,cx,dx,ds,es=(machine.reg_read(v)for v in(UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_DS,UC_X86_REG_ES));ah=ax>>8
                if number==0x16:assert ah==0 and supplied;u.reg_write(UC_X86_REG_AX,supplied.pop(0));return
                if number==0x10:
                    if ah==3:u.reg_write(UC_X86_REG_CX,0x607);u.reg_write(UC_X86_REG_DX,0x1011)
                    else:assert ah in(1,2)
                    return
                assert number==0x21
                if ah==0x2f:u.reg_write(UC_X86_REG_ES,dta[0]>>16);u.reg_write(UC_X86_REG_BX,dta[0]&65535)
                elif ah==0x1a:dta[0]=(ds<<16)|dx
                elif ah in(0x4e,0x4f):
                    # DTA fixtures use far pointer form for exact restore and
                    # linear addressing only when writing the public entries.
                    if ah==0x4e:assert string(ds*16+dx)=='.\\*.IMG'and cx==0;listing[0]=0
                    saved=dta[0];dta[0]=(saved>>16)*16+(saved&65535);fill();dta[0]=saved
                elif ah==0x3d:
                    opened.append(string(ds*16+dx));assert ax==0x3d00
                    if failure=='open':answer(5)
                    else:handles[12]=opened[-1];answer(value=12)
                elif ah==0x42:assert bx==12 and ax==0x4202 and cx==dx==0;answer(value=size&65535);u.reg_write(UC_X86_REG_DX,size>>16)
                elif ah==0x3e:
                    assert bx in handles
                    if failure=='old-close'and bx==11:answer(6)
                    elif failure=='candidate-close'and bx==12:answer(7)
                    else:closed.append(bx);del handles[bx];answer()
                else:raise AssertionError(('Unexpected native UI DOS API',hex(ax)))
            u.hook_add(UC_HOOK_INTR,native);call('v2_ui_service')
            row=dict(name=name,PASS=False,result=u.reg_read(UC_X86_REG_AX),handles=handles,closed=closed,opened=opened,DTA=dta[0]);rows.append(row);save()
            assert row['result']==wanted and bool(u.reg_read(UC_X86_REG_EFLAGS)&1)==bool(wanted)and not supplied
            assert dta[0]==0x12345678 and bytes(u.mem_read(0xb8000,16384))==screen and bytes(u.mem_read(data+m['arch'],142))==arch
            rejected=name in('candidate-open-denied','candidate-invalid-size')
            success=bool(count)and not wanted and not rejected
            assert get('v2_input_handle',2)==(12 if success else 11)
            assert get('v2_media_candidate',2)==(12 if failure=='candidate-close'else 65535)
            assert get('v2_media_changed')==int(success)
            if rejected:assert get('v2_ui_last_error',2)==(5 if failure=='open'else 0xff03)
            if success:
                assert opened==['.\\DISK09.IMG'if count>9 else'.\\DISK00.IMG']and closed==[11]and list(handles)==[12]
                assert(get('v2_sectors_per_track'),get('v2_disk_last_cylinder'),get('v2_media_type'))=={368640:(9,39,1),737280:(9,79,3),1228800:(15,79,2),1474560:(18,79,4)}[size]
            elif wanted:assert 11 in handles and closed==([]if failure in('open','candidate-close')else[12])
            row['PASS']=True;save();print('PASS native media menu',name,flush=True)
        if m.get('external_rom') and 'v2_settings_show' in s:
            marker=blob.index(b'V2MS0001',32+m['startup_file_offset'])
            size,=struct.unpack_from('<H',blob,marker+8)
            offset=marker+10
            path=b'C:\\TOOLS\\XT386.EXE\0'
            for fault in (None,'missing','short','changed'):
                u,put,get,call=fresh()
                put('v2_ui_requested',1)
                put('v2_settings_exe',0x85000000,4)
                put('v2_ram_limit_hi',128,2)
                put('v2_readout_enabled',1)
                u.mem_write(0x85000,path)
                u.mem_write(data+s['v2_hdd_name'],b'C.IMG\0')
                u.mem_write(data+s['v2_floppy_folder'],b'DISKS\0')
                screen=bytes((i*13+7)&255 for i in range(16384))
                u.mem_write(0xb8000,screen)
                arch=bytes(u.mem_read(data+m['arch'],142))
                supplied=[ord('5'),27,27] if fault is None else [ord('5'),27]
                calls=[];pages=[];bells=[]

                def settings_dos(machine,number,_):
                    ax,bx,cx,dx,ds=(machine.reg_read(reg)for reg in
                                     (UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_DS))
                    ah=ax>>8
                    if number==0x16:
                        assert ah==0 and supplied
                        if len(supplied)==2 and fault is None:
                            pages.append(bytes(machine.mem_read(0xb8000,4000))[::2])
                        machine.reg_write(UC_X86_REG_AX,supplied.pop(0))
                        return
                    if number==0x10:
                        if ax==0x0e07:bells.append(ax)
                        else:assert ah in (1,2,3)
                        return
                    assert number==0x21
                    calls.append(ah)
                    error=False
                    if ah==0x3d:
                        assert ax==0x3d00 and bytes(machine.mem_read(ds*16+dx,len(path)))==path
                        error=fault=='missing';answer=2 if error else 15
                    elif ah==0x42:
                        assert ax==0x4200 and bx==15 and (cx<<16|dx)==offset
                        answer=offset&65535;machine.reg_write(UC_X86_REG_DX,offset>>16)
                    elif ah==0x3f:
                        assert bx==15 and cx==size
                        payload=blob[offset:offset+size]
                        if fault=='short':payload=payload[:-1]
                        if fault=='changed':payload=payload[:-1]+bytes([payload[-1]^1])
                        machine.mem_write(ds*16+dx,payload);answer=len(payload)
                    else:
                        assert ah==0x3e and bx==15
                        answer=0
                    machine.reg_write(UC_X86_REG_EFLAGS,(machine.reg_read(UC_X86_REG_EFLAGS)&~1)|error)
                    machine.reg_write(UC_X86_REG_AX,answer)

                u.hook_add(UC_HOOK_INTR,settings_dos);call('v2_ui_service')
                assert not supplied and get('v2_ui_requested')==0
                assert calls==([0x3d] if fault=='missing' else [0x3d,0x42,0x3f,0x3e])
                assert len(bells)==int(fault is not None) and len(pages)==int(fault is None)
                if pages:
                    for line in (b'Settings',b'RAM (MiB) 8',b'Mouse OFF',b'Speed readout ON',b'HDD0 C.IMG',b'Floppy folder DISKS'):
                        assert line in pages[0],line
                assert bytes(u.mem_read(0xb8000,16384))==screen and bytes(u.mem_read(data+m['arch'],142))==arch
                rows.append(dict(name='settings-'+(fault or 'view'),PASS=True));save()
                print('PASS on-demand settings',fault or 'view',flush=True)
        result['complete']=True
    except BaseException as e:result['error']=repr(e);raise
    finally:result['seconds']=time.monotonic()-START;save()

if __name__=='__main__':main()
