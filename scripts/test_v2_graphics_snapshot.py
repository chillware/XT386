"""Native graphics-menu snapshot/file-error literals,not a desktop witness.

All256KiB pixels,controller registers,palette,BDA and read latches must return.
BIOS state calls deliberately damage tail pixels and latches. File errors
retain ordered partials and the recovery file;collision never overwrites it.
"""
import time
START=time.monotonic()
import argparse,copy,hashlib,json,re,struct
from pathlib import Path
from build_v2 import layout
from v2_code_map import code_symbols
from v2_vga_ports_fixture import VgaPorts
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INSN,UC_HOOK_INTR
from unicorn.x86_const import *


def main():
    p=argparse.ArgumentParser()
    for n in ('exe','map','out'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();assert not a.out.exists();a.out.mkdir()
    blob=a.exe.read_bytes();m=layout(blob[32:]);text=a.map.read_text();code=code_symbols(text,m)
    sy={q[2]:int(q[1],16)for line in text.splitlines()if len(q:=line.split())==3 and re.fullmatch('[0-9a-fA-F]+',q[1])}
    packed='v2_graphics_bios_state' not in sy
    block=2048 if packed else 4096
    rows=[];r=dict(complete=False,scope=__doc__,EXE_SHA256=hashlib.sha256(blob).hexdigest(),cases=rows,bound_seconds=120)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    try:
        assert 'v2_graphics_menu_begin'in code
        roundtrips = ('roundtrip', 'unchained-256', 'collision')
        for name in ('roundtrip','unchained-256','chained-256','collision','unsupported','short-write','retry-short-write',
                     'save-refused','short-read','late-short-read','close-error','delete-error'):
            assert time.monotonic()-START<120
            base=0x10100;data=base+m['data_file_offset'];u=Uc(UC_ARCH_X86,UC_MODE_16);u.mem_map(0,1048576);u.mem_write(base,blob[32:])
            card=VgaPorts(planar=True);card.seq[4]=6;card.seq[2]=15;card.gc[5]=1;card.gc[6]=5;card.gc[4]=2
            if name in ('unchained-256', 'chained-256'):
                card.gc[5] = 0x40
            if name == 'chained-256':
                card.seq[4] = 0x0e
            card.seq_index=3;card.gc_index=7;card._text_live=False
            original=bytes((i*17+(i>>3))&255 for i in range(262144));card.vram[:]=original;card.latch[:]=b'\x12\x34\x56\x78'
            card.dac[:]=bytes(i%64 for i in range(768));card.install(u,m,data)
            u.hook_add(UC_HOOK_INSN,lambda machine,port,size,unused:card.read(port,size),None,1,0,UC_X86_INS_IN)
            def output(machine,port,size,value,unused):
                for i in range(size):card.write(port+i,1,(value>>(8*i))&255)
            u.hook_add(UC_HOOK_INSN,output,None,1,0,UC_X86_INS_OUT)
            def put(n,v,w=1):u.mem_write(data+sy[n],int(v).to_bytes(w,'little'))
            def get(n,w=1):return int.from_bytes(u.mem_read(data+sy[n],w),'little')
            put('v2_vga_graphics',1);put('v2_graphics_latches_valid',1)
            if 'v2_ui_owner' in sy:
                put('v2_ui_owner',0x7000,2)
                pixel_ds,pixel_dx=0x7000,0
            else:
                pixel_ds,pixel_dx=data>>4,sy['v2_disk_buffer']
            pixel_buffer=pixel_ds*16+pixel_dx
            bios_buffer=pixel_buffer+2048 if packed else data+sy['v2_graphics_bios_state']
            for n,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)):put(n,v)
            u.mem_write(data+sy['v2_graphics_latches'],b'\x12\x34\x56\x78');u.mem_write(0x449,b'\x03') # outer DOS BDA;real card is graphics
            regs=('seq','gc','seq_index','gc_index','misc','feature','crt','crt_index','attr','attr_index','attr_data','dac','dac_addr','dac_pos','dac_state','dac_mask')
            original_regs={k:copy.deepcopy(getattr(card,k))for k in regs};stored={};files={};calls=[];pos=[0];opened=[False];counts={'read':0,'write':0,'close':0}
            if name=='collision':files['XT386.UI$']=bytearray(b'FOREIGN')
            snapshot_name='XT387.UI$' if name=='collision' else 'XT386.UI$'
            def reply(cf=False,ax=None):
                if ax is not None:u.reg_write(UC_X86_REG_AX,ax)
                u.reg_write(UC_X86_REG_EFLAGS,(u.reg_read(UC_X86_REG_EFLAGS)&~1)|int(cf))
            def api(machine,number,unused):
                ax,bx,cx,dx,ds,es=[u.reg_read(q)for q in (UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_DS,UC_X86_REG_ES)]
                calls.append((number,ax))
                if number==0x10:
                    if ax==0x1c00:u.reg_write(UC_X86_REG_AX,0 if name=='unsupported'else 0x771c);u.reg_write(UC_X86_REG_BX,32)
                    elif ax==0x1c01:
                        assert cx==7 and es*16+bx==bios_buffer
                        r['before_BIOS_save']=dict(shadow=list(u.mem_read(data+sy['v2_graphics_gc'],9)),actual=card.gc[:]);save()
                        stored.update({k:copy.deepcopy(getattr(card,k))for k in regs});stored['BDA']=bytes(u.mem_read(0x449,1))
                        u.mem_write(es*16+bx,b'\xa5'*2048);card.vram[-64:]=bytes(64);card.latch[:]=bytes(4)
                        u.reg_write(UC_X86_REG_AX,0 if name=='save-refused' else 0x771c)
                    elif ax==3:
                        card.vram[:]=b'\xcc'*262144;card.gc[5]=0x10;card.gc[6]=0x0e;card.seq[4]=2;card.seq[2]=3;card.dac[:]=bytes(768);u.mem_write(0x449,b'\x03')
                    elif ax==0x1c02:
                        assert cx==7 and es*16+bx==bios_buffer
                        assert stored and bytes(u.mem_read(bios_buffer,2048))==b'\xa5'*2048
                        for k,v in stored.items():
                            if k!='BDA':setattr(card,k,copy.deepcopy(v))
                        card.vram[-64:]=bytes(64);card.latch[:]=bytes(4);u.mem_write(0x449,stored['BDA']);u.reg_write(UC_X86_REG_AX,0x771c)
                    else:raise AssertionError(('Unexpected BIOS operation',hex(ax)))
                    return
                assert number==0x21
                if ax==0x5b00:
                    path=bytes(u.mem_read(ds*16+dx,10)).rstrip(b'\0').decode('ascii')
                    assert path in ('XT386.UI$',snapshot_name)
                    if path in files:reply(True,80)
                    else:files[path]=bytearray();opened[0]=True;pos[0]=0;reply(ax=7)
                elif ax>>8 in(0x3f,0x40):
                    assert bx==7 and opened[0] and cx==block and (ds,dx)==(pixel_ds,pixel_dx)
                    op='read'if ax>>8==0x3f else'write';counts[op]+=1
                    first_write_short=(name in ('short-write','retry-short-write') and op=='write' and counts[op]==1)
                    short=first_write_short or (name=='short-read'and op=='read'and counts[op]==1)or(name=='late-short-read'and op=='read'and counts[op]==262144//block)
                    n=3 if short else cx
                    if op=='read':u.mem_write(pixel_buffer,bytes(files[snapshot_name][pos[0]:pos[0]+n]))
                    else:files[snapshot_name].extend(bytes(u.mem_read(pixel_buffer,n)))
                    pos[0]+=n;reply(ax=n)
                elif ax==0x4200:assert bx==7 and cx==dx==0;pos[0]=0;reply(ax=0);u.reg_write(UC_X86_REG_DX,0)
                elif ax>>8==0x3e:
                    assert bx==7 and opened[0];counts['close']+=1
                    if name=='close-error':reply(True,5)
                    else:opened[0]=False;reply()
                elif ax>>8==0x41:
                    assert not opened[0]
                    if name=='delete-error':reply(True,5)
                    else:
                        assert bytes(u.mem_read(ds*16+dx,10))==snapshot_name.encode()+b'\0'
                        del files[snapshot_name];reply()
                else:raise AssertionError(('Unexpected DOS operation',hex(ax)))
            u.hook_add(UC_HOOK_INTR,api)
            sp=m['stack_top']-2
            for reg,v in ((UC_X86_REG_DS,data>>4),(UC_X86_REG_SS,data>>4),(UC_X86_REG_SP,sp),(UC_X86_REG_BP,0xa55a)):u.reg_write(reg,v)
            def call(label):
                site=code[label];u.reg_write(UC_X86_REG_CS,(base>>4)+site['paragraph']);u.reg_write(UC_X86_REG_EFLAGS,0x202);done=[]
                before=bytes(u.mem_read(data+m['arch'],142))
                def stop(machine,pc,length,unused):
                    if u.reg_read(UC_X86_REG_SP)==sp and u.mem_read(pc,1)[0]==0xc3:done.append(pc);u.emu_stop()
                h=u.hook_add(UC_HOOK_CODE,stop)
                try:u.emu_start(base+site['PC'],data,count=3000000,timeout=15000000)
                finally:u.hook_del(h)
                assert done and bytes(u.mem_read(data+m['arch'],142))==before and u.reg_read(UC_X86_REG_BP)==0xa55a and u.reg_read(UC_X86_REG_DS)==data>>4
                assert all(get(k)==v for k,v in (('v2_clock_pending',1),('v2_irq_inservice',0x12),('v2_pic_extra_irr',0x90),('v2_interrupt_shadow',1)))
                return u.reg_read(UC_X86_REG_AX),bool(u.reg_read(UC_X86_REG_EFLAGS)&1)
            value,failed=call('v2_graphics_menu_begin')
            if name=='retry-short-write':
                assert failed and value==0xff01 and not opened[0]
                assert files['XT386.UI$']==bytearray(original[:3*4:4])
                _,failed=call('v2_graphics_menu_begin')
                assert not failed and opened[0]
                assert counts['write']==1+262144//block
                assert files['XT386.UI$']==b''.join(original[p::4] for p in range(4))
                _,failed=call('v2_graphics_menu_end')
                assert not failed and not opened[0] and not files
                assert bytes(card.vram)==original and bytes(card.latch)==b'\x12\x34\x56\x78'
                assert all(getattr(card,k)==v for k,v in original_regs.items())
            elif name=='save-refused':
                assert failed and value==0xfe12 and not opened[0]
                assert get('v2_graphics_menu_active')==get('v2_graphics_restore_failed')==0
                assert counts==dict(read=262144//block,write=262144//block,close=1)
                assert bytes(card.vram)==original and bytes(card.latch)==b'\x12\x34\x56\x78'
                assert all(getattr(card,k)==v for k,v in original_regs.items())
                assert files['XT386.UI$']==b''.join(original[p::4] for p in range(4))
                assert [ax for number,ax in calls if number==0x10]==[0x1c00,0x1c01]
            elif name in('unsupported','chained-256','short-write'):
                assert failed and value==(0xff01 if name=='short-write' else 0xfe12)
                assert not opened[0] and bytes(card.vram)==original and bytes(card.latch)==b'\x12\x34\x56\x78'
                assert files==({'XT386.UI$':bytearray(original[:3*4:4])} if name=='short-write' else {})
                if name == 'chained-256':
                    assert not calls and all(getattr(card, k) == v for k, v in original_regs.items())
            else:
                assert not failed and get('v2_graphics_menu_active')==1 and opened[0] and len(files[snapshot_name])==262144
                if name == 'roundtrip':
                    # Simulate a full DOS FindFirst record and page-floor name
                    # while all 32 BIOS blocks are live in the graphics menu.
                    u.mem_write(data + sy['v2_ui_dta'], bytes(range(43)))
                    u.mem_write(data + sy['v2_ui_floor'], b'12345678.IMG' + bytes(1))
                    assert bytes(u.mem_read(bios_buffer, 2048)) == bytes([0xa5]) * 2048
                # Plane-major file,not an unverified raw RAM copy.
                assert files[snapshot_name]==b''.join(original[p::4]for p in range(4))
                value,failed=call('v2_graphics_menu_end')
                assert failed==(name not in roundtrips) and opened[0]==(name=='close-error')
                if name in('close-error','delete-error'):
                    assert value==5 and counts['close']==1 and len(files['XT386.UI$'])==262144 and card.vram==original
                    prior=counts['close'];_,bad=call('v2_graphics_menu_cleanup')
                    assert bad==(name=='close-error') and counts['close']==prior
                    rows.append(dict(name=name,PASS=True,counts=counts,calls=calls,recovery_bytes=len(files['XT386.UI$'])));save();continue
                if name in roundtrips:
                    assert files==({'XT386.UI$':b'FOREIGN'} if name=='collision' else {})
                    assert get('v2_graphics_menu_active')==0 and bytes(card.vram)==original and bytes(card.latch)==b'\x12\x34\x56\x78'
                    changes={k:dict(expected=list(v)if isinstance(v,(bytes,bytearray))else v,actual=list(getattr(card,k))if isinstance(getattr(card,k),(bytes,bytearray))else getattr(card,k))for k,v in original_regs.items()if getattr(card,k)!=v}
                    r['controller_changes']=changes;save()
                    assert not changes and bytes(u.mem_read(0x449,1))==b'\x03',changes
                else:
                    assert value==0xff01 and len(files['XT386.UI$'])==262144
                    partial=bytearray(b'\xcc'*262144);partial[-64:]=bytes(64)
                    if name=='late-short-read':
                        for plane in range(4):
                            length=65536 if plane<3 else 65536-block
                            partial[plane:length*4:4]=original[plane:length*4:4]
                    assert card.vram==partial,'Earlier restored plane/chunk bytes must survive a late file failure'
            rows.append(dict(name=name,PASS=True,counts=counts,calls=calls,recovery_bytes=len(files.get('XT386.UI$',b''))));save()
        r['complete']=True;print('PASS',len(rows),'native full-VGA snapshot/BIOS damage/IRQ/file-error literals',flush=True)
    except BaseException as e:r['error']=repr(e);raise
    finally:r['seconds']=time.monotonic()-START;save()


if __name__=='__main__':main()
