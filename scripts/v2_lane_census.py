"""Read-only inclusive guest-form accounting around the existing native profiler.

Every native callee/boundary cost stays with its initiating guest instruction.
A failed instruction can have cost without a retirement; it is not a PASS or
a fabricated retirement. No guest, FLAGS, IRQ or product writes.
"""
from collections import Counter
from capstone import Cs,CS_ARCH_X86,CS_MODE_16,CS_MODE_32
from capstone.x86 import X86_OP_REG,X86_OP_MEM,X86_OP_IMM


class GuestStringCensus:
    """Completed guest elements,distinct from native REP/frame-copy iterations."""
    def __init__(self):
        self.current=None;self.rows=Counter();self.decode_cache={}
        self.decoders={b:Cs(CS_ARCH_X86,CS_MODE_32 if b else CS_MODE_16)for b in(0,1)}
        for d in self.decoders.values():d.detail=True

    def close(self,registers):
        c=self.current
        if c and c['string']:
            count=((c['cx']-registers[1])&c['mask'])if c['repeat']else int(c['retired'])
            self.rows[(c['mode'],c['form'])]+=count
        self.current=None

    def begin(self,key,raw,code32,registers,mode):
        if self.current and self.current['key']==key and not self.current['retired']:return
        self.close(registers)
        decode_key=(bytes(raw),code32)
        decoded=self.decode_cache.get(decode_key)
        if decoded is None:
            ins=next(self.decoders[code32].disasm(raw,0,count=1),None)
            form=ins.mnemonic if ins else'';op=form.split()[-1]if form else''
            string=op in tuple(n+w for n in('movs','stos','lods','cmps','scas')for w in('b','w','d'))
            decoded=(form,string,form.startswith('rep'),0xffffffff if ins and ins.addr_size==4 else 65535)
            if len(self.decode_cache)<8192:self.decode_cache[decode_key]=decoded
        form,string,repeated,mask=decoded
        self.current=dict(key=key,string=string,form=form,mode=mode,repeat=repeated,
                          mask=mask,cx=registers[1],retired=False)

    def retire(self):
        if self.current:self.current['retired']=True

    def report(self,registers):
        self.close(registers)
        return dict(total_elements=sum(self.rows.values()),by_mode_form=[dict(mode=m,form=f,elements=n)for(m,f),n in sorted(self.rows.items())],
                    qualification='Guest CX/ECX progress for REP,including completed elements before fault;successful retirement for ordinary strings. Tight/checked retries coalesced. Not native REP iterations or unfinished-element byte writes.')


class LaneCensus:
    def __init__(self,cycles):
        self.cycles=cycles;self.current=None;self.rows={};self.lanes={}
        self.start=(0,0);self.decode_cache={}
        self.decoders={b:Cs(CS_ARCH_X86,CS_MODE_32 if b else CS_MODE_16)for b in(0,1)}
        for d in self.decoders.values():d.detail=True

    def form(self,raw,code32):
        key=(raw,code32)
        if key in self.decode_cache:return self.decode_cache[key]
        ins=next(self.decoders[code32].disasm(raw,0,count=1),None)
        if ins is None:return '<undecodable current bytes>'
        args=[]
        for o in ins.operands:
            if o.type==X86_OP_REG:args.append(ins.reg_name(o.reg))
            elif o.type==X86_OP_IMM:args.append('imm/target')
            elif o.type==X86_OP_MEM:
                segment=ins.reg_name(o.mem.segment)if o.mem.segment else 'default'
                args.append('m'+str(o.size*8)+'['+segment+']')
            else:args.append('other')
        value=ins.mnemonic+' '+','.join(args)
        self.decode_cache[key]=value;return value

    def _close(self):
        now=(self.cycles.running_low,self.cycles.running_high)
        lo,hi=now[0]-self.start[0],now[1]-self.start[1]
        if self.current:
            c=self.current;lane=c['lane'];form=c['form'];mode=c['mode'];count=int(c['retired'])
        else:lane='outside_instruction';form='<setup/boundary>';mode='setup';count=0
        for table,key in ((self.lanes,(mode,lane)),(self.rows,(mode,lane,form))):
            r=table.setdefault(key,dict(retirements=0,attempts=0,clocks_min=0,clocks_max=0))
            r['retirements']+=count;r['attempts']+=int(self.current is not None);r['clocks_min']+=lo;r['clocks_max']+=hi
        self.start=now

    def begin(self,key,form,mode):
        if self.current and not self.current['retired']and self.current['key']==key:
            return  # Tight probe -> checked/complex retry of the SAME instruction.
        self._close()
        self.current=dict(key=key,form=form,mode=mode,lane='complex',retired=False)

    def fast(self):
        if self.current:self.current['lane']='fast'

    def retire(self):
        if self.current is None or self.current['retired']:
            raise AssertionError('Unattributed/duplicate actual retirement')
        self.current['retired']=True

    def report(self):
        self._close();self.current=None
        lanes=[dict(mode=mode,lane=lane,**row)for(mode,lane),row in sorted(self.lanes.items())]
        forms=[dict(mode=mode,lane=lane,form=form,**row)for(mode,lane,form),row in self.rows.items()]
        complex_rows=sorted((r for r in forms if r['lane']=='complex'),key=lambda r:-r['clocks_max'])
        return dict(lanes=lanes,complex_top20=complex_rows[:20],complex_all=complex_rows,
                    total_retired=sum(r['retirements']for r in lanes),
                    clocks_min=sum(r['clocks_min']for r in lanes),clocks_max=sum(r['clocks_max']for r in lanes),
                    qualification='Inclusive native work from first decode attempt through next instruction boundary;checked retry is coalesced. Fault attempts have cost and zero retirement. Boundary/callees stay with prior instruction. Current source bytes classify forms;setup separate. OuterPython BIOS/DOS internals and actual bus overlap not measured.')


def current_code(u,m,pc,tight_entry,cold,read_backing,code32_offset,cursor_bias=None,mode_details=False,with_sources=False):
    """Current source bytes via actual native frame or read-only physical walk."""
    from unicorn.x86_const import UC_X86_REG_DX,UC_X86_REG_ES,UC_X86_REG_SI
    data=0x10100+m['data_file_offset'];a=bytes(u.mem_read(data+m['arch'],142))
    read=lambda off,n:int.from_bytes(a[off:off+n],'little')
    from v2_code_map import tight_cursor_ip
    fast=pc in tight_entry if isinstance(tight_entry,(set,frozenset))else pc==tight_entry
    ip=tight_cursor_ip(u,m,cursor_bias)if fast else read(128,4)
    cs=read(34,2);base=read(48,4);cr0=read(116,4);cr3=read(124,4);flags=read(132,4);cpl=a[141]
    mode='real'if not cr0&1 else'V86'if flags&0x20000 else'PM-CPL'+str(cpl)
    code32=u.mem_read(data+code32_offset,1)[0]
    if mode_details and cr0&1 and not flags&0x20000:mode='PM'+str(32 if code32 else 16)+'-CPL'+str(cpl)
    key=(cs,ip,base,cr0&0x80000001,cr3,code32,cpl)
    def physical(address,n):
        if not a[140]:address&=~0x100000
        if not 0<=address<8388608 or address//4096!=(address+n-1)//4096:raise ValueError('physical source boundary')
        page=address>>12;frame=int.from_bytes(u.mem_read(data+m['physical']+page*2,2),'little')
        if frame:return bytes(u.mem_read(frame*16+(address&4095),n))
        valid=u.mem_read(data+m['valid']+page//8,1)[0]&(1<<(page&7))
        if not valid:return cold[address:address+n]
        reader=getattr(read_backing,'read_slice',None)
        return reader(address,n)if reader else read_backing()[address:address+n]
    raw=bytearray();sources=[]
    def finish():
        result=(key,bytes(raw),mode,code32)
        return result+(tuple(sources),)if with_sources else result
    try:
        while len(raw)<15:
            off=len(raw)
            if ip+off>read(72,4):break  # actual hidden CS limit
            linear=(base+ip+off)&0xffffffff
            if cr0&0x80000000:
                slot=((linear>>12)&2047)*2
                rights=int.from_bytes(u.mem_read(data+m['tlb_page_rights']+slot,2),'little')if 'tlb_page_rights'in m else 0
                tag=int.from_bytes(u.mem_read(data+m['tlb_tags']+slot,2),'little')if rights&0x4000 else None
                if rights&0x4000 and tag==linear>>16:
                    # Original386 mappings survive a PTE edit until a real
                    # flush. Observe the actual CPU cache,not a fresh walk.
                    address=((rights&2047)<<12)+(linear&4095)
                else:
                    pde=int.from_bytes(physical((cr3&~4095)+(linear>>22)*4,4),'little')
                    if not pde&1:return finish()
                    pte=int.from_bytes(physical((pde&~4095)+((linear>>12)&1023)*4,4),'little')
                    if not pte&1:return finish()
                    address=(pte&~4095)+(linear&4095)
            else:address=linear
            count=min(15-len(raw),4096-(address&4095),read(72,4)-(ip+off)+1)
            raw.extend(physical(address,count))
            bus=address if a[140]else address&~0x100000
            sources.extend(range(bus,bus+count))
    except ValueError:pass
    return finish()
