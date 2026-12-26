"""Host-only 8088 table-clock estimates, not a prefetch/bus/cycle emulator.

Intel 9800722-03 (Oct1979), Table2-21, pp2-48..68: base clocks, EA,
transfers, REP. Add4 per word memory transfer for8088. Variable multiply
keeps a min/max interval. Unknown forms are UNPRICED, never assigned1.
Primary facsimile: https://studylib.net/doc/27791273/9800722-03-the-8086-family-users-manual-oct79
EA crosscheck: https://msarchive.pcjs.org/mspl13/masm/mref/
"""
from collections import Counter
from bisect import bisect_right
from threading import local
from capstone import Cs, CS_ARCH_X86, CS_MODE_16
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM
from unicorn import UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_CX, UC_X86_REG_CL, UC_X86_REG_EFLAGS

SOURCE = 'Intel9800722-03 Table2-21 pp2-48..68; 8088 word-transfer correction'
_cost_context = local()


def calibrated_fetch_estimate(record, retired, coefficient):
    """Aggregate empirical overlap prediction;leave all raw evidence intact."""
    if not 0<=coefficient<=1 or retired<=0 or not record['code_fetch']['enabled']:
        raise ValueError('Calibration requires raw code-byte costs and a valid fitted coefficient')
    fetch=record['code_fetch']['encoding_clocks']*coefficient
    lo=record['table_only_clocks_min']+fetch
    hi=record['table_only_clocks_max']+fetch+record['code_fetch']['discarded_prefetch_clocks_max']
    return dict(kind='EMPIRICAL_CODE_FETCH_OVERLAP_NOT_NATIVE_TIMING',coefficient=coefficient,
                estimated_clocks_min=lo,estimated_clocks_max=hi,
                estimated_clocks_per_guest_min=lo/retired,estimated_clocks_per_guest_max=hi/retired,
                qualification='Applies independent PIT-form fit to aggregate4clocks/encoding-byte demand;full speculative queue-discard upper bound retained. Raw exclusive/inclusive tables remain unscaled. Not a bus simulator or per-mode native validation.')


def decode_cost(raw, pc=0):
    """(low,high,dynamic,rate,description); dynamic additions counted at runtime."""
    decoder = getattr(_cost_context,'decoder',None)
    if decoder is None:
        decoder = Cs(CS_ARCH_X86, CS_MODE_16)
        decoder.detail = True
        _cost_context.decoder = decoder
    ins = next(decoder.disasm(raw, pc, count=1), None)
    if ins is None:
        return None
    data = bytes(ins.bytes)
    i = 0
    prefix = 0
    repeated = False
    while data[i] in (0x26,0x2e,0x36,0x3e,0xf0,0xf2,0xf3):
        if data[i] in (0xf2,0xf3):
            repeated = True
        else:
            prefix += 2
        i += 1
    op = data[i]
    # Later host instructions are not priced as8088 instructions.
    if op in (0x0f,0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0xc0,0xc1,0xc8,0xc9):
        return None
    operands = ins.operands
    memory = next((o for o in operands if o.type == X86_OP_MEM), None)
    word = bool(memory and memory.size == 2)
    ea = 0
    if memory:
        regs = {ins.reg_name(r) for r in (memory.mem.base,memory.mem.index) if r}
        displacement = ins.disp_size != 0
        if not regs:
            ea = 6
        elif len(regs)==1:
            ea = 9 if displacement else 5
        else:
            ea = (7 if regs in ({'bx','si'},{'bp','di'}) else 8) + (4 if displacement else 0)
    name = ins.mnemonic.split()[-1]
    def fixed(base, transfers=0, use_ea=False, high=None):
        extra = prefix + (ea if use_ea else 0) + 4*transfers
        return (base+extra,(base if high is None else high)+extra,None,0,ins.mnemonic+' '+ins.op_str)
    if op in (0xa4,0xa5,0xa6,0xa7,0xaa,0xab,0xac,0xad,0xae,0xaf):
        base,iteration,transfers = {0xa4:(18,17,2),0xa6:(22,22,2),0xaa:(11,10,1),0xac:(12,13,1),0xae:(15,15,1)}[op&0xfe]
        addition = 4*transfers if op&1 else 0
        if repeated:
            return (9+prefix,9+prefix,'rep',iteration+addition,ins.mnemonic)
        return fixed(base,transfers if op&1 else 0)
    if repeated:
        return None
    if 0x70 <= op <= 0x7f:
        return (prefix,prefix,'branch',16,(4,ins.size,int.from_bytes(data[-1:],'little',signed=True)))
    if op in (0xe0,0xe1,0xe2,0xe3):
        taken,not_taken = {0xe0:(19,5),0xe1:(18,6),0xe2:(17,5),0xe3:(18,6)}[op]
        return (prefix,prefix,'branch',taken,(not_taken,ins.size,int.from_bytes(data[-1:],'little',signed=True)))
    if op in (0xd0,0xd1,0xd2,0xd3):
        variable = op in (0xd2,0xd3)
        base = (20 if memory else 8) if variable else (15 if memory else 2)
        result = fixed(base,2 if word else 0,bool(memory))
        return result[:2]+('shift' if variable else None,4,result[4])
    if name=='mov':
        if 0xa0 <= op <= 0xa3:
            return fixed(10,1 if word else 0)
        if not memory:
            return fixed(4 if operands[-1].type==X86_OP_IMM else 2)
        base = 10 if operands[-1].type==X86_OP_IMM else (9 if operands[0].type==X86_OP_MEM else 8)
        return fixed(base,1 if word else 0,True)
    if name in ('add','adc','sub','sbb','and','or','xor','cmp'):
        immediate = operands[-1].type==X86_OP_IMM
        if not memory:
            return fixed(4 if immediate else 3)
        read_only = name=='cmp' or operands[0].type!=X86_OP_MEM
        base = (10 if immediate else 9) if read_only else (17 if immediate else 16)
        return fixed(base,(1 if read_only else 2) if word else 0,True)
    if name=='test':
        immediate = operands[-1].type==X86_OP_IMM
        return fixed((11 if immediate else 9) if memory else (4 if op in (0xa8,0xa9) else 5 if immediate else 3),1 if word else 0,bool(memory))
    if name in ('inc','dec'):
        return fixed(15 if memory else 2 if 0x40<=op<=0x4f else 3,2 if word else 0,bool(memory))
    if name in ('not','neg'):
        return fixed(16 if memory else 3,2 if word else 0,bool(memory))
    if name=='push':
        seg = operands[0].type==X86_OP_REG and ins.reg_name(operands[0].reg) in ('ds','es','ss','cs')
        return fixed(16 if memory else 10 if seg else 11,2 if memory else 1,bool(memory))
    if name=='pop':
        return fixed(17 if memory else 8,2 if memory else 1,bool(memory))
    if name=='xchg':
        return fixed(17 if memory else 3,2 if word else 0,bool(memory))
    if name=='lea':
        return fixed(2,0,True)
    if name in ('lds','les'):
        return fixed(16,2,True)
    if name=='mul':
        wide = operands[0].size==2
        return fixed((124 if wide else 76) if memory else (118 if wide else 70),1 if word else 0,bool(memory),
                     (139 if wide else 83) if memory else (133 if wide else 77))
    if name in ('call','lcall'):
        if name=='lcall':
            return fixed(37 if memory else 28,4 if memory else 2,bool(memory))
        return fixed(21 if memory else 19 if op==0xe8 else 16,2 if memory else 1,bool(memory))
    if name in ('jmp','ljmp'):
        return fixed((24 if name=='ljmp' else 18) if memory else 11 if operands[0].type==X86_OP_REG else 15,
                     (2 if name=='ljmp' else 1) if memory else 0,bool(memory))
    if op in (0xc3,0xc2,0xcb,0xca):
        return fixed({0xc3:8,0xc2:12,0xcb:18,0xca:17}[op],2 if op in (0xcb,0xca) else 1)
    if op in (0xcc,0xcd):
        return fixed(52 if op==0xcc else 51,5)
    if op==0xcf:
        return fixed(24,3)
    simple={0x90:3,0x98:2,0x99:5,0x9c:14,0x9d:12,0x9e:4,0x9f:4,
            0xf8:2,0xf9:2,0xf5:2,0xfa:2,0xfb:2,0xfc:2,0xfd:2,0xf4:2,
            0xd7:11,0x37:4,0x3f:4,0x27:4,0x2f:4}
    if op in simple:
        return fixed(simple[op])
    if op in (0xe4,0xe5,0xe6,0xe7,0xec,0xed,0xee,0xef):
        return fixed(10 if op<0xec else 8,1 if op&1 else 0)
    return None


class Cycle8088Profiler:
    def __init__(self, histogram, code_end, base=0x10000, code_start=256, segmented=False, code_fetch=False):
        self.hist=histogram;self.base=base;self.code_end=code_end;self.code_start=code_start
        self.segmented=segmented
        if not 0<=code_start<code_end<=(1048576 if segmented else 65536):raise ValueError('Invalid native code domain')
        self.models={};self.fixed_counts={};self.low=Counter();self.high=Counter()
        self.dynamic=Counter();self.rep_elements=Counter();self.rep_invocations=Counter()
        self.unknown=Counter();self.pending=None;self.hook=None;self.last_uc=None
        self.code_fetch=code_fetch;self.fetch=Counter();self.refill=Counter()
        self.code_bytes=Counter();self.flow=None
        self.flow_kind={}
        self.running_low=0;self.running_high=0

    def _flow_complete(self,next_pc):
        if self.flow is None:return
        pc,size,unconditional=self.flow
        # Taken branches, calls, returns and INT discard the 8088 queue.
        # Exact speculative queue occupancy isn't exposed by Unicorn: keep
        # 0..4 discarded bytes, not an invented full queue on every branch.
        if unconditional or(next_pc is not None and next_pc!=pc+size):
            self.refill[pc]+=1
            if self.code_fetch:self.running_high+=16
        self.flow=None

    def _flush(self, pc):
        model=self.models.get(pc)
        n=self.hist.pcs[pc]-self.fixed_counts.get(pc,0)
        if model is None:
            self.unknown[pc]+=n
        else:
            self.low[pc]+=n*model[0];self.high[pc]+=n*model[1]
        self.fixed_counts[pc]=self.hist.pcs[pc]

    def _write(self, uc, access, address, size, value, _):
        # Runtime route patching invalidates only overlapping priced encodings.
        for pc in range(max(self.code_start,address-self.base-14),min(self.code_end,address-self.base+size)):
            if pc in self.models:
                self._flush(pc)
                del self.models[pc]
                self.flow_kind.pop(pc,None)

    def _complete(self, uc, next_pc):
        self._flow_complete(next_pc)
        if self.pending is None:return
        pc,kind,rate,info,initial=self.pending
        if kind=='rep':
            n=initial-uc.reg_read(UC_X86_REG_CX)
            if not 0<=n<=initial:raise AssertionError('Native REP counter did not decrease monotonically')
            self.rep_elements[pc]+=n;self.rep_invocations[pc]+=1
            self.dynamic[pc]+=n*rate
            self.running_low+=n*rate;self.running_high+=n*rate
        elif kind=='branch':
            not_taken,size,displacement=info
            # Most branches are distinguished by the next actual native PC.
            # Zero displacement is ambiguous: keep the honest min/max interval.
            target = displacement+pc+size
            if next_pc is None or target==pc+size:
                self.low[pc]+=min(rate,not_taken);self.high[pc]+=max(rate,not_taken)
                self.running_low+=min(rate,not_taken);self.running_high+=max(rate,not_taken)
            else:
                fallthrough=pc+size if self.segmented else (pc+size)&65535
                self.dynamic[pc]+=not_taken if next_pc==fallthrough else rate
                n=not_taken if next_pc==fallthrough else rate
                self.running_low+=n;self.running_high+=n
        self.pending=None

    def observe(self, uc, pc, size, started):
        self.last_uc=uc
        if not started:return
        self._complete(uc,pc)
        if not self.code_start<=pc<self.code_end:return
        raw=None
        if self.hook is None:
            self.hook=uc.hook_add(UC_HOOK_MEM_WRITE,self._write,begin=self.base+self.code_start,end=self.base+self.code_end-1)
        if pc not in self.models:
            end=1048576 if self.segmented else 65536
            raw=bytes(uc.mem_read(self.base+pc,min(15,end-pc)))
            self.models[pc]=decode_cost(raw,pc)
        model=self.models[pc]
        # Linear disassembly can lose sync across inline metadata. The actual
        # fetched host encoding, including a runtime-patched route, decides
        # whether subsequent same-PC callbacks are REP extras.
        if model and model[2]=='rep':
            self.hist.rep_sites=self.hist.rep_sites|{pc}
            self.hist.last_rep=pc
        elif pc in self.hist.rep_sites:
            self.hist.rep_sites=self.hist.rep_sites-{pc}
            self.hist.last_rep=None
        if self.code_fetch:
            self.code_bytes[pc]+=size;self.fetch[pc]+=4*size
            self.running_low+=4*size;self.running_high+=4*size
            if pc not in self.flow_kind:
                if raw is None:raw=bytes(uc.mem_read(self.base+pc,size))
                k=next((i for i,v in enumerate(raw)if v not in(0x26,0x2e,0x36,0x3e,0xf0,0xf2,0xf3)),len(raw))
                op=raw[k]if k<len(raw)else None
                self.flow_kind[pc]=op in(0xe8,0xe9,0xea,0xeb,0x9a,0xc2,0xc3,0xca,0xcb,0xcf,0xcd,0xcc)or(op==0xff and k+1<len(raw)and 2<=(raw[k+1]>>3)&7<=5)
            self.flow=(pc,size,self.flow_kind[pc])
        if model is None:return
        low,high,kind,rate,info=model
        self.running_low+=low;self.running_high+=high
        if kind in ('rep','branch'):
            self.pending=(pc,kind,rate,info,uc.reg_read(UC_X86_REG_CX) if kind=='rep' else None)
        elif kind=='shift':
            self.dynamic[pc]+=rate*uc.reg_read(UC_X86_REG_CL)
            self.running_low+=rate*uc.reg_read(UC_X86_REG_CL);self.running_high+=rate*uc.reg_read(UC_X86_REG_CL)

    def report(self, symbols, guest):
        if self.last_uc is not None:self._complete(self.last_uc,None)
        for pc in self.models:self._flush(pc)
        starts,names=zip(*sorted(symbols));rows={}
        for pc in set(self.low)|set(self.high)|set(self.unknown)|set(self.fetch):
            i=bisect_right(starts,pc)-1;name=names[i] if i>=0 else '<before-first-symbol>'
            r=rows.setdefault(name,dict(routine=name,estimated_clocks_min=0,estimated_clocks_max=0,REP_elements=0,unpriced_instructions=0))
            r['estimated_clocks_min']+=self.low[pc]+self.dynamic[pc]+self.fetch[pc]
            r['estimated_clocks_max']+=self.high[pc]+self.dynamic[pc]+self.fetch[pc]+(16*self.refill[pc]if self.code_fetch else 0)
            r['REP_elements']+=self.rep_elements[pc];r['unpriced_instructions']+=self.unknown[pc]
        base_lo=sum(self.low.values())+sum(self.dynamic.values());base_hi=sum(self.high.values())+sum(self.dynamic.values())
        lo=base_lo+sum(self.fetch.values());hi=base_hi+sum(self.fetch.values())+(16*sum(self.refill.values())if self.code_fetch else 0)
        ordered=sorted(rows.values(),key=lambda r:(-r['estimated_clocks_max'],r['routine']))
        unseen=sum(n for pc,n in enumerate(self.hist.pcs) if n and pc not in self.fixed_counts)
        unpriced=sum(self.unknown.values())+self.hist.outside+unseen
        return dict(kind='ESTIMATED_8088_TABLE_CLOCKS_NOT_NATIVE_TIMING',source=SOURCE,
                    table_only_clocks_min=base_lo,table_only_clocks_max=base_hi,
                    code_fetch=dict(enabled=self.code_fetch,observed_encoding_bytes=sum(self.code_bytes.values()),clocks_per_byte=4,encoding_clocks=sum(self.fetch.values()),queue_refills=sum(self.refill.values()),discarded_prefetch_clocks_min=0,discarded_prefetch_clocks_max=16*sum(self.refill.values())if self.code_fetch else 0,qualification='Additive code-byte sensitivity model,NOT a bus emulator or calibrated estimate. Four-byte8088 queue is discarded on observed nonsequential transfers/explicit CALL-RET-INT-JMP. Unknown speculative occupancy gives0..4wastedbytes per refill. EU/BIU overlap and table-branch latency may overlap this term;native calibration required.'),
                    estimated_clocks_min=lo,estimated_clocks_max=hi,estimated_clocks_per_guest_min=lo/guest,
                    estimated_clocks_per_guest_max=hi/guest,REP_elements=sum(self.rep_elements.values()),
                    REP_invocations=sum(self.rep_invocations.values()),unpriced_instructions=unpriced,
                    priced_instructions=self.hist.instructions-unpriced,
                    top20=ordered[:20],all_routines=ordered,
                    omissions='Outer Python DOS/BIOS internals; prefetch starvation/overlap, bus wait states, interrupts outside observed host code. Multiply/ambiguous branches retain intervals. Unpriced forms excluded, never assumed free. Unicorn can replay a native instruction hook during translated-block invalidation: these estimates price observed starts, not certified native retirements/cycles.')


class BlockCycle8088Profiler:
    """Whole-run table accounting using cached native basic-block prefixes.

    Same decode_cost equations as the instruction observer. REP/CL counts
    are read at their actual instruction hooks;no guest or native writes.
    mark() splits a block at attribution boundaries before charging its tail.
    This estimates observed execution,not silicon cycles or BIU overlap.
    """
    def __init__(self, uc, raw, base=0x10100):
        from capstone import Cs,CS_ARCH_X86,CS_MODE_16
        from unicorn import UC_HOOK_BLOCK,UC_HOOK_CODE
        self.base=base;self.end=len(raw);self.cache={};self.pending=None
        self.running_low=0;self.running_high=0;self.starts=0;self.unknown=0
        self.rep=None;self.rep_elements=0;self.rep_invocations=0;self.blocks=0
        self.dynamic_sites=set();self.dynamic_models={}
        self.decoder=Cs(CS_ARCH_X86,CS_MODE_16);self.uc=uc;self.hooks=[]
        uc.hook_add(UC_HOOK_BLOCK,self._block,begin=base,end=base+self.end-1)
        uc.hook_add(UC_HOOK_MEM_WRITE,self._invalidate,begin=base,end=base+self.end-1)
        # Raw scanning cannot miss a real dynamic opcode because an earlier
        # inline constant confused linear disassembly. False candidates never
        # fire unless they really become an instruction start.
        for pc,b in enumerate(raw):
            if b not in (0xd2,0xd3,0xf2,0xf3,0x26,0x2e,0x36,0x3e):continue
            ins=next(self.decoder.disasm(raw[pc:pc+15],pc,count=1),None)
            model=decode_cost(bytes(ins.bytes),pc)if ins else None
            if model and model[2]in('rep','shift'):
                self.dynamic_sites.add(pc)
                self.hooks.append(uc.hook_add(UC_HOOK_CODE,self._dynamic,begin=base+pc,end=base+pc))

    def _invalidate(self,uc,access,address,size,value,unused):
        self.cache.clear()
        self.dynamic_models.clear()
        if self.pending:self.pending['modified']=True

    def _rep_complete(self,uc,pc):
        if self.rep is not None and pc!=self.rep[0]:
            at,initial,rate=self.rep;n=initial-uc.reg_read(UC_X86_REG_CX)
            assert 0<=n<=initial,'Nonmonotonic native REP counter'
            self.rep_elements+=n;self.running_low+=rate*n;self.running_high+=rate*n;self.rep=None

    def _decode(self,uc,pc,size):
        raw=bytes(uc.mem_read(self.base+pc,size));instructions=list(self.decoder.disasm(raw,pc))
        assert sum(x.size for x in instructions)==size,'Incomplete native block decoding'
        starts=[];prefix=[(0,0,0,0)];branch=None;flow=False
        for ins in instructions:
            starts.append(ins.address);model=decode_cost(bytes(ins.bytes),ins.address)
            lo,hi,count,unknown=prefix[-1];count+=1
            if model is None:unknown+=1
            else:
                a,b,kind,rate,info=model
                if kind in('rep','shift'):assert ins.address in self.dynamic_sites,'New dynamic native encoding needs reinitialization;not silently underpriced'
                if kind=='rep':a=b=0;count-=1 # actual dynamic hook charges once
                else:a+=4*ins.size;b+=4*ins.size
                lo+=a;hi+=b
                if kind=='branch':branch=(ins.address,rate,info)
            if model is None or model[2]!='rep':
                encoded=bytes(ins.bytes);j=0
                while j<len(encoded)and encoded[j]in(0x26,0x2e,0x36,0x3e,0xf0,0xf2,0xf3):j+=1
                op=encoded[j]if j<len(encoded)else 0
                flow=op in(0xe8,0xe9,0xea,0xeb,0x9a,0xc2,0xc3,0xca,0xcb,0xcf,0xcd,0xcc)or(op==0xff and j+1<len(encoded)and 2<=((encoded[j+1]>>3)&7)<=5)
            prefix.append((lo,hi,count,unknown))
        return starts,prefix,branch,flow

    def _consume(self,uc,pc,complete):
        p=self.pending
        if p is None:return
        from bisect import bisect_left
        starts,prefix,branch,flow=p['decoded'];n=len(starts)
        if not complete or(p['modified']and pc is not None and p['pc']<=pc<p['end']):
            n=bisect_left(starts,pc)if pc is not None else p['used']
        n=max(p['used'],n);a=prefix[p['used']];b=prefix[n]
        self.running_low+=b[0]-a[0];self.running_high+=b[1]-a[1]
        self.starts+=b[2]-a[2];self.unknown+=b[3]-a[3];p['used']=n
        if n==len(starts)and complete:
            repeat=self.rep is not None and pc==self.rep[0]
            taken=flow or(pc is not None and pc!=p['end']and not repeat)
            if branch:
                at,yes,(no,width,displacement)=branch
                ambiguous=pc is None or displacement==0
                lo=min(yes,no)if ambiguous else(yes if pc!=at+width else no)
                hi=max(yes,no)if ambiguous else lo
                self.running_low+=lo;self.running_high+=hi
                taken=not ambiguous and pc!=at+width
            if taken:self.running_high+=16 # unknown0..4discarded prefetch bytes
        if complete:self.pending=None

    def _block(self,uc,address,size,unused):
        pc=address-self.base
        # Unicorn emits another block callback for each REP element. Once
        # the block consists solely of that already-accounted REP,its prefix
        # has no static work left. Keep the real block count;the successor
        # still settles completed elements from the actual CX difference.
        p=self.pending
        if self.rep is not None and pc==self.rep[0] and p is not None and not p['modified'] and p['pc']==pc and p['end']==pc+size and p['decoded'][0]==[pc] and p['decoded'][1][-1]==(0,0,0,0):
            self.blocks+=1
            return
        self._rep_complete(uc,pc);self._consume(uc,pc,True)
        key=(pc,size)
        if key not in self.cache:self.cache[key]=self._decode(uc,pc,size)
        self.pending=dict(pc=pc,end=pc+size,decoded=self.cache[key],used=0,modified=False);self.blocks+=1

    def mark(self,uc,pc):
        self._rep_complete(uc,pc);self._consume(uc,pc,False)

    def _dynamic(self,uc,address,size,unused):
        pc=address-self.base
        # Unicorn calls the REP site for every element. Decode its static
        # encoding once,but still read CURRENT bytes and CX/CL on each event.
        # Native code writes expire the cache;dynamic counts are never cached.
        raw=bytes(uc.mem_read(address,size));key=(pc,raw)
        model=self.dynamic_models.get(key)
        if model is None:
            model=decode_cost(raw,pc);assert model
            self.dynamic_models[key]=model
        lo,hi,kind,rate,info=model
        if kind=='rep'and self.rep is not None and self.rep[0]==pc and(self.pending is None or not self.pending['modified']):
            return             # no prefix cost between elements;CX settles at exit
        self.mark(uc,pc)
        if kind not in('rep','shift'):return # a former dynamic site was patched
        if kind=='rep':
            if self.rep is None:
                self.rep=(pc,uc.reg_read(UC_X86_REG_CX),rate);self.rep_invocations+=1;self.starts+=1
                self.running_low+=lo+4*size;self.running_high+=hi+4*size
        else:
            clocks=rate*uc.reg_read(UC_X86_REG_CL);self.running_low+=clocks;self.running_high+=clocks

    def finish(self):
        from unicorn.x86_const import UC_X86_REG_CS,UC_X86_REG_IP
        pc=self.uc.reg_read(UC_X86_REG_CS)*16+self.uc.reg_read(UC_X86_REG_IP)-self.base
        self.mark(self.uc,pc)
        return dict(clocks_min=self.running_low,clocks_max=self.running_high,native_starts=self.starts,
            unpriced_starts=self.unknown,REP_elements=self.rep_elements,REP_invocations=self.rep_invocations,
            native_blocks=self.blocks,source=SOURCE,qualification=self.__doc__)


def routine_cost_rows(counters):
    return [dict(mode=mode,routine=name,clocks_min=lo,clocks_max=hi,entries=count,
                 unpriced_starts=unknown,clocks_per_entry_min=lo/count if count else None,
                 clocks_per_entry_max=hi/count if count else None)
            for (mode,name),(lo,hi,count,unknown) in counters.items()]


class SelfBlockCycle8088Profiler(BlockCycle8088Profiler):
    """Same block equations,partitioned by native routine and guest origin.

    Ranges use the existing DIR convention: global NASM labels are boundaries;
    aliases share one row. These are exclusive self costs,not call-tree costs.
    No per-native-instruction hook or CPU/memory write is added.
    """
    def __init__(self,uc,raw,symbols,base=0x10100):
        self.symbols=sorted(symbols);self.addresses=[v[0]for v in self.symbols]
        self.entry_addresses=set(self.addresses)
        self.context='setup';self.self_rows={};self.spans={};self.rep_row=None
        super().__init__(uc,raw,base)

    def select(self,mode):self.context=mode

    def _owner(self,pc):
        at=bisect_right(self.addresses,pc)-1
        return self.symbols[at][1]if at>=0 else'<before first native symbol>'

    def _row(self,name):
        key=(self.context,name);row=self.self_rows.get(key)
        if row is None:row=[0,0,0,0];self.self_rows[key]=row
        return row

    def _decode(self,uc,pc,size):
        decoded=super()._decode(uc,pc,size);starts,prefix=decoded[:2];groups=[];entries=[0]
        for index,where in enumerate(starts):
            name=self._owner(where)
            if groups and groups[-1][2]==name:groups[-1][1]=index+1
            else:groups.append([index,index+1,name])
            # REP is charged once by its dynamic start,not per Unicorn element.
            entries.append(entries[-1]+int(where in self.entry_addresses and prefix[index+1][2]>prefix[index][2]))
        # An old pending block retains its starts object across native SMC.
        # New decoding always replaces the entry if Python later reuses an id.
        self.spans[id(starts)]=groups,entries,{}
        return decoded

    def _consume(self,uc,pc,complete):
        p=self.pending
        if p is None:return
        first=p['used'];lo=self.running_low;hi=self.running_high
        super()._consume(uc,pc,complete)
        last=p['used'];starts,prefix,branch,flow=p['decoded'];groups,entries,cached=self.spans[id(starts)]
        rows=cached.get(self.context)
        if rows is None:rows=[self._row(g[2])for g in groups];cached[self.context]=rows
        low=self.running_low-lo;high=self.running_high-hi
        if len(groups)==1:
            row=rows[0];row[0]+=low;row[1]+=high;row[2]+=entries[last]-entries[first];row[3]+=prefix[last][3]-prefix[first][3]
            return
        for index,(a,b,name)in enumerate(groups):
            a=max(a,first);b=min(b,last)
            if a<b:
                row=rows[index];row[0]+=prefix[b][0]-prefix[a][0];row[1]+=prefix[b][1]-prefix[a][1];row[2]+=entries[b]-entries[a];row[3]+=prefix[b][3]-prefix[a][3]
        # Taken branch/queue cost belongs to its final native instruction.
        extra_lo=low-(prefix[last][0]-prefix[first][0]);extra_hi=high-(prefix[last][1]-prefix[first][1])
        if extra_lo or extra_hi:
            row=self._row(self._owner(branch[0]if branch else starts[-1]));row[0]+=extra_lo;row[1]+=extra_hi

    def _rep_complete(self,uc,pc):
        lo=self.running_low;hi=self.running_high;row=self.rep_row
        super()._rep_complete(uc,pc)
        if row is not None:row[0]+=self.running_low-lo;row[1]+=self.running_high-hi
        if self.rep is None:self.rep_row=None

    def _dynamic(self,uc,address,size,unused):
        pc=address-self.base;raw=bytes(uc.mem_read(address,size));key=(pc,raw)
        model=self.dynamic_models.get(key)
        if model is None:
            model=decode_cost(raw,pc);assert model;self.dynamic_models[key]=model
        lo,hi,kind,rate,info=model
        if kind=='rep'and self.rep is not None and self.rep[0]==pc and(self.pending is None or not self.pending['modified']):return
        self.mark(uc,pc)
        if kind not in('rep','shift'):return
        row=self._row(self._owner(pc))
        if kind=='rep':
            if self.rep is None:
                self.rep=(pc,uc.reg_read(UC_X86_REG_CX),rate);self.rep_row=row
                self.rep_invocations+=1;self.starts+=1;lo+=4*size;hi+=4*size
                row[2]+=int(pc in self.entry_addresses)
                self.running_low+=lo;self.running_high+=hi;row[0]+=lo;row[1]+=hi
        else:
            clocks=rate*uc.reg_read(UC_X86_REG_CL);self.running_low+=clocks;self.running_high+=clocks;row[0]+=clocks;row[1]+=clocks

    def finish(self):
        result=super().finish()
        rows=routine_cost_rows(self.self_rows)
        assert sum(r['clocks_min']for r in rows)==self.running_low
        assert sum(r['clocks_max']for r in rows)==self.running_high
        result['routine_self']=rows
        result['routine_self_qualification']=self.__doc__
        return result


class ModeCycle8088Profiler:
    """Price native work by guest instruction-origin mode, not mid-op FLAGS.

    A mode transition closes the previous bucket's pending native branch/REP
    with the actual next native PC. Setup has no guest-retirement denominator.
    Uses the same checked table estimator; no CPU or memory writes.
    """
    def __init__(self, code_end, base=0x10000, code_start=256, segmented=False, code_fetch=False, mode_names=None):
        from dos_harness import HostInstructionHistogram
        modes=tuple(mode_names)if mode_names is not None else('setup','real','protected','V86')
        if not modes or modes[0]!='setup'or len(set(modes))!=len(modes):
            raise ValueError('Unique mode buckets must start with setup')
        self.histograms = {mode: HostInstructionHistogram(address_space=1048576 if segmented else 65536) for mode in modes}
        self.profilers = {mode: Cycle8088Profiler(hist, code_end, base, code_start, segmented,code_fetch)
                          for mode, hist in self.histograms.items()}
        self.current = 'setup'

    def select(self, mode, uc, next_pc):
        if mode not in self.profilers:
            raise ValueError('Unknown guest-origin mode')
        if mode != self.current:
            self.profilers[self.current]._complete(uc, next_pc)
            self.current = mode

    def observe(self, uc, pc, size):
        histogram = self.histograms[self.current]
        started = histogram.observe(uc, pc, size)
        self.profilers[self.current].observe(uc, pc, size, started)

    def report(self, symbols, retirements):
        modes = {}
        for mode, profiler in self.profilers.items():
            count = retirements.get(mode, 0)
            row = profiler.report(symbols, max(1, count))
            histogram = self.histograms[mode]
            row.update(guest_retired=count, host_starts=histogram.instructions,
                       host_starts_per_guest=histogram.instructions/count if count else None)
            if not count:
                row['estimated_clocks_per_guest_min'] = None
                row['estimated_clocks_per_guest_max'] = None
            modes[mode] = row
        return dict(kind='MODE_SPLIT_ESTIMATED_8088_TABLE_CLOCKS_NOT_NATIVE_TIMING',
                    by_mode=modes,
                    estimated_clocks_min=sum(r['estimated_clocks_min'] for r in modes.values()),
                    estimated_clocks_max=sum(r['estimated_clocks_max'] for r in modes.values()),
                    host_starts=sum(r['host_starts'] for r in modes.values()),
                    unpriced_instructions=sum(r['unpriced_instructions'] for r in modes.values()),
                    qualification='Instruction-origin mode; setup separate. Timer-dependent cold retirements can differ from native. Python outer services, bus/prefetch/interrupt costs remain excluded.')
