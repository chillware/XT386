"""Fixed retirement-window accounting. Observes native execution;never edits it.

Native cost hooks are detached between windows. The installed Unicorn
code-cache invalidation API makes newly attached hooks cover warm blocks.
Guest boundary/memo callbacks remain gated;no guest state is changed.
"""
import re,struct,time
from bisect import bisect_right
from collections import Counter,defaultdict
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_DX,UC_X86_REG_DI,UC_X86_REG_BP,UC_X86_REG_SI,UC_X86_REG_SP,UC_X86_REG_SS,UC_X86_REG_CS,UC_X86_REG_IP,UC_X86_REG_CX,UC_X86_REG_EFLAGS
from capstone import Cs,CS_ARCH_X86,CS_MODE_16,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET,CS_GRP_INT,CS_GRP_IRET
from cycles8088 import BlockCycle8088Profiler,SelfBlockCycle8088Profiler,decode_cost,routine_cost_rows
from v2_code_map import native_routine_boundaries,tight_cursor_ip
from v2_lane_census import LaneCensus,current_code


def selected(index,width=200000,period=2000000,offset=0):
    assert 0<width<=period
    assert 0<=offset<period
    return (index-offset)%period<width


def install_timer_sample_counts(machine, layout, symbols, map_text, load_base):
    """Count actual clock samples reached from a native fast interval."""
    labels = {name: int(address, 16) for address, name in
              re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$', map_text, re.M)}
    data = load_base + layout['data_file_offset']
    arch = data + layout['arch']
    active = False
    pace_before = 0
    totals = Counter()
    by_mode = defaultdict(Counter)
    credit_transitions = []

    def field(name, width=1):
        return int.from_bytes(machine.mem_read(data + labels['v2_' + name], width), 'little')

    def entered_fast_boundary(*_):
        nonlocal active, pace_before
        active = True
        pace_before = field('clock_pace', 2)

    def new_interval(*_):
        nonlocal active
        active = False

    def sample(*_):
        nonlocal active
        totals['all'] += 1
        if not active:
            return
        active = False
        cr0 = int.from_bytes(machine.mem_read(arch + 116, 4), 'little')
        flags = int.from_bytes(machine.mem_read(arch + 132, 4), 'little')
        cpl = machine.mem_read(arch + 141, 1)[0]
        if not cr0 & 1:
            mode = 'real'
        elif flags & 0x20000:
            mode = 'V86'
        else:
            mode = f'PM{32 if field("code32") else 16}-CPL{cpl}'
        row = by_mode[mode]
        totals['from_fast_boundary'] += 1
        row['samples'] += 1
        pace_left = field('clock_pace', 2)
        if pace_before and not pace_left:
            row['pace due'] += 1
        elif field('serial_due'):
            row['serial'] += 1
        elif field('clock_credit'):
            row['credit'] += 1
        elif flags & 0x10100 or field('interrupt_shadow'):
            row['pending work'] += 1
        elif pace_left:
            row['pace active, not due'] += 1
        elif field('clock_pending') or field('clock_due', 4):
            row['pending work'] += 1
        else:
            row['idle'] += 1

    credit = data + labels['v2_clock_credit']

    def credit_write(_machine, _access, address, size, value, _unused):
        if address != credit or size != 1 or machine.mem_read(credit, 1)[0] == value:
            return
        cpu = bytes(machine.mem_read(arch, 142))
        cs, ss = struct.unpack_from('<HH', cpu, 34)
        ip, flags, retired = struct.unpack_from('<III', cpu, 128)
        sp = struct.unpack_from('<I', cpu, 16)[0]
        credit_transitions.append((retired, value, cs, ip, ss, sp, flags, cpu[141]))

    # In the split build, v2_clock_sample is the near-to-far bridge.
    # Count the body only; the bridge always calls it.
    sample_name = 'v2_checked_clock_sample' if layout.get('cold_bytes') else 'v2_clock_sample'
    for name, callback in (
            ('v2_tight_boundary', entered_fast_boundary),
            ('v2_complex_step.start', new_interval), ('v2_checked_step.start', new_interval),
            ('v2_tight_begin_fast', new_interval), ('v2_flat32_entry.ready', new_interval),
            (sample_name, sample)):
        pc = load_base + symbols[name]['PC']
        machine.hook_add(UC_HOOK_CODE, callback, begin=pc, end=pc)
    machine.hook_add(UC_HOOK_MEM_WRITE, credit_write, begin=credit, end=credit)

    def finish():
        return dict(totals=totals, by_mode=by_mode, credit_transitions=credit_transitions,
                    scope='Counts actual sample arrivals before the next decode after a fast interval. Expiring pace and active, non-expiring pace are distinct. This is an opportunity count, not proof that a deferred sample preserves timer or input behavior.')
    return finish


def memo_interval(proof,ea,width,kind):
    """Mirror only the published proof's bounds;never a new guest oracle."""
    first=int.from_bytes(proof[2:6],'little')
    if kind=='memory16':
        delta=(ea-first)&65535
        end=int.from_bytes(proof[20 if width==1 else 22:22 if width==1 else 24],'little')
        return delta<end
    if kind=='stack16':
        return ((ea-first)&65535)<int.from_bytes(proof[24:26],'little')
    delta=ea-first
    return bool(int.from_bytes(proof[:2],'little'))and 0<=delta and delta+width-1<=int.from_bytes(proof[6:8],'little')


def memo_miss_reason(q):
    """Disjoint observed blockers,with secondary facts retained separately.

    Priority here is a diagnostic taxonomy,not architectural fault order.
    A/D and residency are counted only when the checked path actually reaches
    the explicit operand's translation/map. Unknowns are never rights faults.
    """
    if q['crosses_page']:return'crosses_page'
    if q['past_normal_limit']:return'rights_or_limit_normal_limit'
    if q.get('operand_AD_masks'):return'first_dirty_or_accessed_update'
    if q.get('operand_nonresident'):return'frame_not_resident'
    if q['recent_fits_before_save']and not q['recent_fits_after_save']:
        return'recent_proof_overwritten_before_lookup'
    if q['recent_fits_before_save']and q['kind'].startswith('stack'):
        return'recent_bank_not_consulted_by_stack'
    if q['recent_fits_before_save']:return'other_matching_recent_proof'
    if q.get('bank_slot_other_page'):return'recent_bank_hash_conflict'
    if q.get('bank_slot_evicted_match'):return'matching_proof_invalidated_by_frame_eviction'
    if q.get('excluded_stack_size'):return'other_stack_size_domain'
    if q['bank_empty_after_expiry']:return'empty_bank_after_segment_or_context_expiry'
    return'page_not_in_bank'


class MemoMissCauses:
    """Read-only snapshots BEFORE L1 displacement,plus actual fallback events.

    The selected bank can be overwritten by scalar_recent's save. Reading it
    only at the final miss would erase that evidence. No new timing hooks run
    outside selected windows and no guest/native state is changed.
    """
    def __init__(self,u,data,labels,m,symbols=None):
        self.u=u;self.data=data;self.labels=labels;self.m=m;self.expiry={};self.rows={}
        self.recent_hits=Counter()
        self.clears=MemoClearCensus(u,data,labels,m,symbols)if symbols else None
    def read(self,name,width=2,delta=0):
        return int.from_bytes(self.u.mem_read(self.data+self.labels[name]+delta,width),'little')
    def proof(self,ptr):return bytes(self.u.mem_read(self.data+ptr,32))
    def expiry_event(self,segment=None,reason='context_clear'):
        for slot in range(12):
            if segment is None or slot//2==segment:self.expiry[slot]=reason
    def snapshot(self,key,ptr,kind):
        ea=self.u.reg_read(UC_X86_REG_DI)
        if kind.endswith('32'):ea|=self.u.reg_read(UC_X86_REG_AX)<<16
        width=2 if kind=='stack16'else 4 if kind=='stack32'else (4 if kind=='memory32'else 2)if self.u.reg_read(UC_X86_REG_CX)&1 else 1
        proof=self.proof(ptr)
        if memo_interval(proof,ea,width,kind):return None
        slot=('ES','CS','SS','DS','FS','GS').index(key[1])*2+(key[2]=='write')
        segment=slot//2;base=self.read('v2_segment_bases',4,segment*4)
        linear=(base+ea)&0xffffffff;owner=self.m.get('scalar_bank_metadata',0)+slot*64
        recent=None;mask=0;recent_ptr=0
        if owner and self.m.get('scalar_pages',1)==16:
            index=(linear>>12)&15
            if self.m.get('scalar_hash_fold'):
                for shift in(16,20,24,28):index^=linear>>shift&15
            recent_ptr=int.from_bytes(self.u.mem_read(self.data+owner+2+index*2,2),'little')
            maskptr=int.from_bytes(self.u.mem_read(self.data+owner+34,2),'little')
            mask=int.from_bytes(self.u.mem_read(self.data+maskptr,2),'little')
            if mask&(1<<index):recent=self.proof(recent_ptr)
        fits=bool(recent and memo_interval(recent,ea,width,kind))
        # Expand-down is not a normal upper-bound test. Keep it unknown here;
        # the guest checked path remains the sole authority for such rights.
        access=self.read('v2_segment_access',1,segment)if'v2_segment_access'in self.labels else 0
        normal=not(access&0x18==0x10 and access&4)
        physical=None
        if not self.read('v2_cr0',4)&0x80000000:
            physical=linear if self.read('v2_a20',1)else linear&~0x100000
        else:
            tlbslot=(linear>>12&2047)*2;rights=self.read('v2_tlb_page_rights',2,tlbslot)
            if rights&0x4000 and self.read('v2_tlb_tags',2,tlbslot)==linear>>16:
                physical=((rights&2047)<<12)|(linear&4095)
        same_page=recent is not None and ((base+int.from_bytes(recent[2:6],'little'))&0xffffffff)>>12==linear>>12
        return dict(kind=kind,ea=ea,width=width,linear=linear,slot=slot,recent_ptr=recent_ptr,
            recent_fits_before_save=fits,recent_fits_after_save=fits,
            bank_slot_other_page=recent is not None and bool(int.from_bytes(recent[:2],'little'))and not same_page,
            bank_slot_evicted_match=same_page and not int.from_bytes(recent[:2],'little'),
            excluded_stack_size=kind=='stack16'and bool(self.read('v2_segment_attributes',1,segment)&0x40),
            crosses_page=(linear&4095)+width>4096,
            past_normal_limit=normal and ea+width-1>self.read('v2_segment_limits',4,segment*4),
            bank_empty_after_expiry=not mask and slot in self.expiry,
            expiry=self.expiry.get(slot),clear_key=self.clears.last.get(slot)if self.clears else None,operand_AD_masks=0,operand_nonresident=False,
            operand_physical=physical)
    def after_save(self,q):
        if q:
            q['recent_lookup_observed']=True
            if q['recent_ptr']:
                q['recent_fits_after_save']=memo_interval(self.proof(q['recent_ptr']),q['ea'],q['width'],q['kind'])
    def walked(self,q):
        if q and self.read('v2_page_linear',4)==q['linear']:
            physical=(self.read('v2_page_pte',4)&0xfffff000)|(q['linear']&4095)
            q['operand_physical']=physical if self.read('v2_a20',1)else physical&~0x100000
    def mapped(self,q):
        if q is None:return
        physical=(self.u.reg_read(UC_X86_REG_DX)<<16)|self.u.reg_read(UC_X86_REG_AX)
        # Match the actual bus address against a valid TLB or the successful
        # checked walk. This excludes page-table/descriptor provider traffic.
        if physical!=q['operand_physical']:return
        if physical>>12>=2048:return
        q['operand_mapped']=True
        if 0xa0000<=physical<0xc0000:q['operand_video']=True
        if not self.read('v2_physical_frames',2,(physical>>12)*2):q['operand_nonresident']=True
    def segment_fault(self,q):
        if q and not self.read('v2_page_system',1):q['operand_fault']=True
    def page_fault(self,q):
        if q and not self.read('v2_page_system',1) and self.read('v2_page_linear',4)==q['linear']:
            q['operand_fault']=True
    def page_or(self,q):
        if q and self.read('v2_page_linear',4)==q['linear']:
            q['operand_AD_masks']|=self.read('v2_page_or_mask',1)
    def finish(self,key,q,retired=False):
        if q is None:return
        if self.clears and q.get('clear_key')in self.clears.rows:
            clear=self.clears.rows[q['clear_key']];clear['following_misses']+=1
            clear['empty_bank_misses']+=q['bank_empty_after_expiry']
        row=self.rows.setdefault(key,dict(reasons=Counter(),outcomes=Counter(),secondary=Counter(),expiry_sources=Counter()))
        row['reasons'][memo_miss_reason(q)]+=1
        if q.get('operand_fault'):outcome='detected_operand_fault'
        elif q['crosses_page']:outcome='crossing'
        elif q.get('operand_video'):outcome='video_device_page'
        elif q['operand_nonresident']:outcome='nonresident_frame'
        elif q.get('operand_mapped') and retired:outcome='resident_checked_and_retired'
        else:outcome='unclassified'
        row['outcomes'][outcome]+=1
        for name in('crosses_page','past_normal_limit','recent_fits_before_save','operand_nonresident','bank_empty_after_expiry','bank_slot_other_page','bank_slot_evicted_match','excluded_stack_size'):
            row['secondary'][name]+=bool(q[name])
        if q['operand_AD_masks']:row['secondary']['actual_operand_AD_update_attempt']+=1
        if q['expiry']:row['expiry_sources'][q['expiry']]+=1
    def report(self):
        return dict(rows=[dict(mode=k[0],segment=k[1],intent=k[2],**{n:dict(v)for n,v in row.items()})for k,row in self.rows.items()],clear_census=self.clears.report()if self.clears else None,
            recent_hits_after_L1_miss=[dict(mode=k[0],segment=k[1],intent=k[2],hits=count)for k,count in self.recent_hits.items()],
            qualification='Selected-window final failed fast probes only. Causes and outcomes are disjoint diagnostics, not architectural fault order. A resident completed outcome requires a matching actual operand resolver address and retirement. It does not establish that bypassing the checked decoder is safe. Expiry records an empty bank after a clear, not proof that the requested page was cached. Unknown paths remain unclassified and A/D attempts do not establish committed writes.')


class MemoClearCensus:
    """Read-only actual clears/callers and same-window subsequent misses.

    A following miss is temporal attribution,not proof a clear was avoidable.
    Lost proofs are counted before the existing native invalidation executes.
    """
    def __init__(self,u,data,labels,m,symbols):
        self.u=u;self.data=data;self.labels=labels;self.m=m;self.symbols=symbols
        self.owners={}
        for name,r in symbols.items():self.owners.setdefault(r['PC'],[]).append(name)
        self.starts=sorted(self.owners);self.calls=Counter();self.rows={};self.last={};self.pending=None
    def read(self,name,width=2,offset=0):return int.from_bytes(self.u.mem_read(self.data+self.labels[name]+offset,width),'little')
    def caller(self,helper):
        cs=self.u.reg_read(UC_X86_REG_CS);sp=self.u.reg_read(UC_X86_REG_SP);ss=self.u.reg_read(UC_X86_REG_SS)
        ret=int.from_bytes(self.u.mem_read(ss*16+sp,2),'little')
        stub=self.symbols.get(helper+'_cs_out_far');outer=self.symbols.get(helper+'_cs_out')
        # Unwind ONLY the verified producer's E8 helper / FF1E far bridge.
        # Unknown native frames stay a literal near return,never guessed.
        if stub and outer and cs==0x1010+stub['paragraph'] and ret==stub['offset']+3:
            words=struct.unpack('<4H',bytes(self.u.mem_read(ss*16+sp,8)))
            if bytes(self.u.mem_read(0x10100+stub['PC'],1))==b'\xe8'and bytes(self.u.mem_read(0x10100+outer['PC'],2))==b'\xff\x1e'and words[1]==outer['offset']+4 and words[2]==0x1010+outer['paragraph']:
                cs=words[2];ret=words[3]
        pc=cs*16+ret-0x10100;index=bisect_right(self.starts,pc)-1
        owner='|'.join(sorted(self.owners[self.starts[index]]))if index>=0 else'<outside code>'
        return owner+'@'+format(pc,'X')
    def mark(self,kind,helper):
        source=self.caller(helper)
        if kind=='mapping':kind='IRET'if'iret'in source else'interrupt_or_fault_entry'if'gate_vector'in source else'mode_or_privilege_change'
        elif kind=='TLB':kind='CR3_load'if'control_register'in source else'CR0_PE_PG_change'if'control_commit'in source else'A20_change'if'set_a20'in source else'TLB_flush'
        self.pending=(kind,source)
    def window(self):self.last.clear();self.pending=None
    def clear(self,kind,helper,mode,segment=None,frame=None):
        source=self.caller(helper)
        if kind=='all'and self.pending:kind,source=self.pending;self.pending=None
        self.calls[(mode,kind,source)]+=1
        for slot in range(12):
            if segment is not None and slot//2!=segment:continue
            l1=self.read('v2_scalar_memos',2,slot*32)
            mask=self.read('v2_scalar_masks',2,slot*2)if self.read('v2_scalar_saved_active',1)else 0
            owner=self.m['scalar_bank_metadata']+slot*64
            live=0
            for i in range(self.m['scalar_pages']):
                if not(mask>>i&1):continue
                ptr=int.from_bytes(self.u.mem_read(self.data+owner+2+i*2,2),'little')
                f=int.from_bytes(self.u.mem_read(self.data+ptr,2),'little')
                live+=bool(f)and(frame is None or f==frame)
            l1_lost=bool(l1)and(frame is None or l1==frame)
            if frame is not None and not(l1_lost or live):continue
            key=(mode,kind,source,slot)
            row=self.rows.setdefault(key,dict(calls=0,L1_live_before=0,recent_live_before=0,nonempty_banks_before=0,following_misses=0,empty_bank_misses=0))
            row['calls']+=1;row['L1_live_before']+=l1_lost;row['recent_live_before']+=live;row['nonempty_banks_before']+=bool(mask)
            self.last[slot]=key
    def report(self):
        return dict(calls=[dict(mode=m,kind=k,caller=s,calls=n)for(m,k,s),n in sorted(self.calls.items())],
            banks=[dict(mode=m,kind=k,caller=s,segment=('ES','CS','SS','DS','FS','GS')[slot//2],intent='write'if slot%2 else'read',**r)for(m,k,s,slot),r in sorted(self.rows.items())],
            qualification='Selected windows only;history resets at every window. Exact native return sites;only verified producer CS bridges are unwound. Categories use named callers;ambiguous TLB/mode causes remain broad. Counts precede actual clears. Following/empty-bank misses are temporal,not proof of unnecessary invalidation or a valid proof for the current context. Unobserved inter-window events are not attributed.')


def install_memo_rebuild_counts(u,data,labels,m,symbols):
    """Count successful L1 publications across the boot, separately from sampled misses."""
    clear_names=MemoClearCensus(u,data,labels,m,symbols)
    memos=labels['v2_scalar_memos'];stride=m['scalar_bank_bytes']
    last_clear={};prior={};seen=set();rows=Counter();events=Counter();calls=Counter()
    arch=data+m['arch'];code32=data+labels['v2_code32']

    def mode():
        if not u.mem_read(arch+116,1)[0]&1:return 'real'
        tail=u.mem_read(arch+134,8)
        if tail[0]&2:return 'V86'
        bits=32 if u.mem_read(code32,1)[0] else 16
        return f'PM{bits}-CPL{tail[7]}'

    def register(name,callback):
        at=0x10100+symbols[name]['PC']
        u.hook_add(UC_HOOK_CODE,callback,begin=at,end=at)

    def mark(kind,helper):
        def observed(*_):clear_names.mark(kind,helper)
        register(helper,observed)

    def cleared(kind,helper):
        def observed(machine,*_):
            reason=kind;caller=clear_names.caller(helper)
            if kind=='all' and clear_names.pending:
                reason,caller=clear_names.pending;clear_names.pending=None
            events[(reason,caller)]+=1
            if kind=='segment_load':
                first=machine.reg_read(UC_X86_REG_BX)
                slots=range(first,first+2)
            else:slots=range(12)
            frame=machine.reg_read(UC_X86_REG_AX)if kind=='frame_eviction' else None
            current=machine.mem_read(data+memos,12*stride)
            for slot in slots:
                proved=int.from_bytes(current[slot*stride:slot*stride+2],'little')
                if proved and (frame is None or proved==frame):last_clear[slot]=reason
        register(helper,observed)

    def before_publication(machine,*_):
        ptr=machine.reg_read(UC_X86_REG_SI);slot,rem=divmod(ptr-memos,stride)
        assert rem==0 and 0<=slot<12
        prior[slot]=bytes(machine.mem_read(data+ptr,6))

    def published(machine,*_):
        ptr=machine.reg_read(UC_X86_REG_SI);slot,rem=divmod(ptr-memos,stride)
        assert rem==0 and 0<=slot<12
        old=prior.pop(slot)
        raw=machine.mem_read(data+ptr,6)
        if not int.from_bytes(raw[:2],'little'):return
        old_frame=int.from_bytes(old[:2],'little');reason=last_clear.pop(slot,None)
        if old_frame:reason='displaced_interval'if old[2:6]!=raw[2:6]else'republished_interval'
        if reason is None:
            reason='first_publication'if slot not in seen else'other_or_unattributed'
        seen.add(slot)
        rows[(mode(),('ES','CS','SS','DS','FS','GS')[slot//2],'write'if slot%2 else 'read',reason)]+=1

    mark('mapping','v2_mapping_changed');mark('TLB','v2_tlb_flush')
    cleared('all','v2_scalar_clear')
    cleared('segment_load','v2_scalar_forget_segment')
    cleared('frame_eviction','v2_scalar_forget_frame')
    def count(name):
        def observed(*_):calls[name]+=1
        register(name,observed)
    for helper in ('v2_scalar_prepare','v2_scalar_save','v2_scalar_recent'):count(helper)
    register('v2_scalar_prepare.publish',before_publication)
    register('v2_scalar_prepare.ready',published)

    def report():
        return dict(helper_calls=dict(calls),publications=sum(rows.values()),rows=[dict(mode=md,segment=seg,intent=intent,cause=why,count=n)for(md,seg,intent,why),n in sorted(rows.items())],
                    invalidation_calls=[dict(cause=why,caller=caller,count=n)for(why,caller),n in sorted(events.items())],
                    qualification='Whole-run successful checked L1 publications only. Cause is the last observed invalidation of a live L1 proof before publication, or observed displacement; later hits may make timing attribution incidental. L2 copies are separate, publication after a same-page L2 lookup is not guaranteed to be avoidable, and an unattributed result stays explicit.')
    return report


class HookScope:
    """Register a batch of point observers behind one removable code hook.

    Unicorn otherwise tests hundreds of native hook ranges at each host
    instruction. The scope's ordered point callbacks have identical inputs;
    non-point hooks keep their original native API and lifetime.
    """
    def __init__(self,u):self.u=u;self.handles=[];self.points={};self.code_handle=None
    def __getattr__(self,name):return getattr(self.u,name)
    def hook_add(self,*args,**kwargs):
        begin=kwargs.get('begin');end=kwargs.get('end')
        if len(args)==2 and args[0]==UC_HOOK_CODE and begin is not None and begin==end and set(kwargs)<={'begin','end'}:
            self.points.setdefault(begin,[]).append(args[1])
            if self.code_handle is None:
                self.code_handle=self.u.hook_add(UC_HOOK_CODE,self._point);self.handles.append(self.code_handle)
            return self.code_handle
        h=self.u.hook_add(*args,**kwargs);self.handles.append(h);return h
    def _point(self,u,where,size,unused):
        for callback in tuple(self.points.get(where,())):callback(u,where,size,None)
    def close(self):
        for h in self.handles:self.u.hook_del(h)
        self.handles=[];self.points.clear();self.code_handle=None


class WindowProfiler(BlockCycle8088Profiler):
    """A removed hook may still be in the current Unicorn translated block.

    Disable before removing it,so late callbacks cannot price unselected work
    or complete a REP interval after unrelated code has changed CX.
    """
    def __init__(self,*args,**kwargs):
        self.enabled=True;self.late_callbacks=0
        super().__init__(*args,**kwargs)
        self.rep_completion_sites=set()
        for pc in self.dynamic_sites:
            ins=next(self.decoder.disasm(self.uc.mem_read(self.base+pc,min(15,self.end-pc)),pc,count=1))
            if decode_cost(bytes(ins.bytes),pc)[2]=='rep':
                after=self.base+pc+ins.size
                if after not in self.rep_completion_sites:
                    self.rep_completion_sites.add(after)
                    self.uc.hook_add(UC_HOOK_CODE,self._after_rep,begin=after,end=after)
    def _after_rep(self,u,address,size,unused):
        if not self.enabled:self.late_callbacks+=1;return
        if self.rep is None or address==self.base+self.rep[0]:return
        # Complete before POP CX or MOV CX in the same translated block can
        # restore the caller's counter. A block hook alone is insufficient.
        self.mark(u,address-self.base)
    def _block(self,*args):
        if not self.enabled:self.late_callbacks+=1;return
        return super()._block(*args)
    def _dynamic(self,*args):
        if not self.enabled:self.late_callbacks+=1;return
        return super()._dynamic(*args)
    def _invalidate(self,*args):
        if not self.enabled:self.cache.clear();return
        return super()._invalidate(*args)
    def _rep_complete(self,u,pc):
        try:return super()._rep_complete(u,pc)
        except AssertionError as e:
            raise AssertionError(f'{e}; REP={self.rep}; next_PC={pc:x}; CX={u.reg_read(UC_X86_REG_CX)}; enabled={self.enabled}; starts={self.starts}')from e


class WindowRoutineProfiler(WindowProfiler,SelfBlockCycle8088Profiler):
    """Use the whole-census self attribution inside detached sample windows."""


class WindowCosts:
    """Detach inactive pricing hooks;invalidate native JIT blocks on changes.

    Persistent mode is only the observer-equivalence test reference. This
    invalidates Unicorn's native-code cache,not XT386's guest TLB or RAM.
    """
    def __init__(self,u,raw,detached=True,owners=None):
        self.u=u;self.raw=raw;self.detached=detached;self.scope=None;self.profiler=None;self.live=None;self.closed=[]
        self.owners=owners;self.routines={}
        if not detached:
            self.scope=HookScope(u);self.profiler=self.make_profiler();self.profiler.enabled=False
        self.running_low=0;self.running_high=0;self.totals=Counter();self.saved=(0,0)
    def make_profiler(self):
        if self.owners is not None:return WindowRoutineProfiler(self.scope,self.raw,self.owners)
        return WindowProfiler(self.scope,self.raw)
    def start(self,pc):
        assert self.live is None
        if self.detached:
            self.scope=HookScope(self.u);self.profiler=self.make_profiler()
            self.u.ctl_remove_cache(0x10100,0x10100+len(self.raw))
        self.live=p=self.profiler
        p.pending=None;p.rep=None;p.running_low=p.running_high=p.starts=p.unknown=p.rep_elements=p.rep_invocations=p.blocks=0
        if self.owners is not None:
            p.self_rows.clear();p.spans.clear();p.cache.clear();p.rep_row=None
        p.enabled=True
        self.saved=(self.running_low,self.running_high)
        # The code hook is inside an already-started Unicorn block. Seed its
        # remaining prefix,so enabling sampling does not lose the first native
        # compare/branch. Real block hooks take over at its next terminator.
        decoder=Cs(CS_ARCH_X86,CS_MODE_16);decoder.detail=True;size=0
        for ins in decoder.disasm(self.raw[pc:pc+512],pc):
            size+=ins.size
            if any(ins.group(g)for g in(CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET,CS_GRP_INT,CS_GRP_IRET))or ins.mnemonic.startswith(('rep','hlt')):break
        assert size
        self.live._block(self.u,0x10100+pc,size,None)
    def mark(self,pc):
        if self.live:
            self.live.mark(self.u,pc)
            self.running_low=self.saved[0]+self.live.running_low
            self.running_high=self.saved[1]+self.live.running_high
    def stop(self,pc):
        if not self.live:return
        self.mark(pc);p=self.live
        self.totals.update(native_starts=p.starts,unpriced_starts=p.unknown,REP_elements=p.rep_elements,REP_invocations=p.rep_invocations,native_blocks=p.blocks)
        if self.owners is not None:
            for key,counts in p.self_rows.items():
                total=self.routines.setdefault(key,[0,0,0,0])
                for i,count in enumerate(counts):total[i]+=count
        p.enabled=False;p.pending=None;p.rep=None;self.live=None
        if self.detached:
            self.scope.close();self.closed.append(p);self.scope=None
            self.u.ctl_remove_cache(0x10100,0x10100+len(self.raw))
    def close(self):
        if self.scope:self.scope.close()
    def report(self):
        result=dict(clocks_min=self.running_low,clocks_max=self.running_high,inactive_hook_callbacks=sum(p.late_callbacks for p in self.closed)if self.detached else self.profiler.late_callbacks,hook_policy='detached_with_native_TB_invalidation'if self.detached else'persistent_gated_reference',**dict(self.totals))
        if self.owners is not None:
            rows=routine_cost_rows(self.routines)
            assert sum(row['clocks_min'] for row in rows)==self.running_low
            assert sum(row['clocks_max'] for row in rows)==self.running_high
            result.update(routine_self=rows,routine_self_qualification=SelfBlockCycle8088Profiler.__doc__)
        return result


def install(u,m,symbols,bias,cold,read_backing,record,save,due,*,target=30000002,width=200000,period=2000000,offset=0,coarse=False,memo_causes=True,routine_self=False,video_device=None,video_timeline=False,resolve_causes=False,snapshot_at_target=None,bulk_declines=False,tail_census=False,work_pending_census=False,resumed_at=0,sample_start=0,lane_audit=False):
    data=0x10100+m['data_file_offset'];arch=data+m['arch'];text=record.pop('_map_text')
    labels={n:int(at,16)for at,n in re.findall(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+(\S+)\s*$',text,re.M)}
    code32=data+labels['v2_code32'];safe=data+labels['v2_direct_safe_end']
    fast={v['PC']for n,v in symbols.items()if re.fullmatch(r'v2_tight_decode(?:_\d+)?',n)}
    starts=fast|{symbols[n]['PC']for n in('v2_complex_step.start','v2_checked_step.start')}
    tails={v['PC']for n,v in symbols.items()if re.fullmatch(r'v2_tight_retire_\d+',n)}
    ends=tails|{symbols[n]['PC']for n in('v2_complex_retire_publish','v2_checked_retire_publish')}
    end=max(m['code_end'],m.get('cold_file_offset',0)+m.get('cold_bytes',0),m.get('device_file_offset',0)+m.get('device_bytes',0))
    routine_self = routine_self or lane_audit
    work_pending_census = work_pending_census or lane_audit
    owners=native_routine_boundaries(symbols) if routine_self else None
    assert type(resumed_at) is int and 0<=resumed_at<target
    assert type(sample_start) is int and 0<=sample_start<target
    assert not sample_start or sample_start%period==offset
    costs=WindowCosts(u,bytes(u.mem_read(0x10100,end)),owners=owners);total=resumed_at;origin=None;active=False;scope=None;window=None
    audit = None
    if lane_audit:
        from v2_lane_audit import LaneAudit
        assert width == period, 'Lane audit requires a contiguous window'
        audit = LaneAudit(u, data, arch, labels, symbols, costs, lambda: total)
    modes=Counter();windows=[];forms={};memos={};resolves={};pending_memo=None;misses=[];pending_resolve=[];unfinished=Counter()
    resolution_by_cause=defaultdict(Counter)
    resolution_context=None
    invalidations=set()
    publish_cause=None
    bulk_counts=defaultdict(Counter)
    bulk_attempt=None
    page_tail_counts=defaultdict(Counter)
    pending_reason=None
    pending_steps=Counter()
    pending_byte=data+labels['v2_work_pending'] if work_pending_census else None
    video={};aperture_buckets=Counter();write_buckets_by_mode=defaultdict(Counter)
    last_video_retired=None;last_video_mode=None
    def video_access(kind,address,size,value):
        nonlocal last_video_retired,last_video_mode
        if video_timeline and kind=='MEM_WRITE' and 0xa0000<=address<0xc0000:
            declared=video_device.retired()
            if declared!=last_video_retired:
                last_video_retired=declared
                last_video_mode=mode_of(u.mem_read(arch,142),u.mem_read(code32,1)[0])
            bucket=declared//1000*1000
            write_buckets_by_mode[last_video_mode][bucket]+=size
            if last_video_mode=='PM32-CPL0' and address<0xb0000:
                aperture_buckets[bucket]+=size
        if active and origin is not None and not origin['retired']:
            events=origin.setdefault('video',Counter())
            events[kind]+=1;events[kind+'_bytes']+=size
    if video_device is not None:
        assert video_device.access_observer is None
        video_device.access_observer=video_access
    detail_scope=None;detailed=not coarse;detail_until=target;coarse_mode=None;next_live=(resumed_at//1000000+1)*1000000
    memo_base=labels['v2_scalar_memos']
    # The current runtime exports twelve contiguous26-byte proof records.
    # Validate the stride from the actual slots table rather than a guessed
    # distance to the next unrelated data symbol.
    slots=bytes(u.mem_read(data+labels['v2_scalar_slots'],12))
    stride=m.get('scalar_bank_bytes',(int.from_bytes(slots[2:4],'little')-int.from_bytes(slots[:2],'little'))//2)
    assert stride>=26 and stride%2==0
    causes=MemoMissCauses(u,data,labels,m,symbols)if memo_causes and stride==32 else None
    def mode_of(a,w):return'real'if not int.from_bytes(a[116:120],'little')&1 else'V86'if int.from_bytes(a[132:136],'little')&0x20000 else f'PM{32 if w else 16}-CPL{a[141]}'
    def memo_key(reg):
        pointer=u.reg_read(reg)
        slot=(pointer-memo_base)//stride
        if not 0<=slot<12 and 'scalar_saved_memos'in m:
            # A live-bank proof belongs to the same segment/intent as its
            # fixed record. Measure it without assuming that it was copied.
            offset=pointer-m['scalar_saved_memos']
            bank_bytes=m['scalar_saved_bank_bytes']
            assert 0<=offset<12*bank_bytes and not offset%stride
            slot=offset//bank_bytes
        assert 0<=slot<12
        return(origin['mode'],('ES','CS','SS','DS','FS','GS')[slot//2],'write'if slot%2 else'read')
    def mr(key):return memos.setdefault(key,dict(hits=0,misses=0,miss_clocks_min=0,miss_clocks_max=0,completed_misses=0))
    def site(name,callback):
        if name in symbols:
            pc=symbols[name]['PC'];scope.hook_add(UC_HOOK_CODE,guard(callback),begin=0x10100+pc,end=0x10100+pc)
    def guard(callback):
        def observed(*args):
            if active:return callback(*args)
        return observed
    def stamp():return(costs.running_low,costs.running_high)
    def probe(reg,kind):
        def enter(machine,where,size,unused):
            nonlocal pending_memo
            costs.mark(where-0x10100);key=memo_key(reg)
            pending_memo=(key,stamp(),causes.snapshot(key,machine.reg_read(reg),kind)if causes else None)
        return enter
    def outcome(hit,refill=False):
        def finish(machine,where,size,unused):
            nonlocal pending_memo
            if pending_memo is None:return
            costs.mark(where-0x10100);key,start,q=pending_memo;pending_memo=None;row=mr(key)
            if hit:
                row['hits']+=1
                if refill:row['resident_refills']=row.get('resident_refills',0)+1
                elif q and q.get('recent_lookup_observed'):
                    causes.recent_hits[key]+=1
            else:row['misses']+=1;misses.append((key,start,q))
        return finish
    def attach():
        nonlocal scope
        scope=HookScope(u)
        if audit:
            audit.attach(scope, lambda: active)
        if work_pending_census:
            def pending_written(_machine,_access,address,size,value,_unused):
                nonlocal pending_reason
                assert address<=pending_byte<address+size
                pending_reason='published without recheck' if (value>>(8*(pending_byte-address)))&255 else None

            def reason_taken(reason,mnemonic):
                def observed(machine,*_):
                    nonlocal pending_reason
                    flags=machine.reg_read(UC_X86_REG_EFLAGS)
                    zero,carry=bool(flags&64),bool(flags&1)
                    taken = {'jmp': True, 'ret': True, 'je': zero, 'jne': not zero,
                             'jae': not carry, 'ja': not (zero or carry)}
                    if taken[mnemonic]:
                        pending_reason=reason
                        if audit:
                            audit.reason(reason)
                return observed

            scope.hook_add(UC_HOOK_MEM_WRITE,guard(pending_written),begin=pending_byte,end=pending_byte)
            decoder=Cs(CS_ARCH_X86,CS_MODE_16)
            for name in ('v2_complex_recheck_work','v2_checked_recheck_work'):
                start=symbols[name]['PC']
                done=symbols[name+'.done']['PC']
                branches=[]
                cs_base=start&-65536
                # The checked segment's offsets are its linked near addresses.
                if name.startswith('v2_checked'):
                    cs_base=m['cold_file_offset']
                prior = None
                for ins in decoder.disasm(costs.raw[start:done],start-cs_base):
                    if ins.mnemonic.startswith('j') and ins.op_str==hex(done-cs_base):
                        sense = ins.mnemonic
                        if sense == 'jmp':
                            inverse = {'jne':'je', 'je':'jne', 'jb':'jae', 'jbe':'ja'}
                            assert prior is not None and prior.op_str == hex(ins.address + ins.size)
                            sense = inverse[prior.mnemonic]
                        branches.append((ins.address+cs_base, ins.mnemonic, sense))
                    prior = ins
                guarded_debt = name + '.blocked_debt' in symbols
                sequence = [('je','sample due'), ('jne','serial'), ('jne','RF'), ('jne','TF'), ('jne','shadow')]
                credit = [('je','clock credit')] * 3 if name + '.adaptive_return' in symbols else [('jne','clock credit')]
                if audit and len(credit) == 3:
                    credit = [('je', name) for name in ('BIOS timer credit', 'return context credit', 'adaptive context')]
                sequence.extend(credit)
                if not guarded_debt:
                    sequence.append(('jne','blocked with due'))
                sequence.extend((('jae','deliverable IRQ'), ('jne','fold'), ('ja','fold')))
                assert [sense for _,_,sense in branches]==[mnemonic for mnemonic,_ in sequence],(name,branches)
                for (pc,mnemonic,_),(_,reason) in zip(branches,sequence):
                    scope.hook_add(UC_HOOK_CODE,guard(reason_taken(reason,mnemonic)),begin=0x10100+pc,end=0x10100+pc)
                if guarded_debt:
                    block = symbols[name + '.blocked_debt']['PC']
                    limit = symbols[name.removesuffix('recheck_work') + 'retire_target']['PC']
                    last = list(decoder.disasm(costs.raw[block:limit], block-cs_base))[-1]
                    assert last.mnemonic == 'ret'
                    pc = 0x10100 + cs_base + last.address
                    scope.hook_add(UC_HOOK_CODE,guard(reason_taken('blocked with due','ret')),begin=pc,end=pc)
        if tail_census:
            def tail_bounds(machine):
                state=bytes(machine.mem_read(arch,142))
                mode=mode_of(state,0)
                si=machine.reg_read(UC_X86_REG_SI)
                remaining=machine.reg_read(UC_X86_REG_CX)
                if not 0<remaining<=14 or si+remaining!=4096:
                    return None
                if int.from_bytes(machine.mem_read(data+labels['v2_direct_page'],2),'little')==0xff:
                    return None
                frame=int.from_bytes(machine.mem_read(data+labels['v2_direct_frame'],2),'little')
                return mode,state,si,remaining,bytes(machine.mem_read(frame*16+si,remaining))

            def observed_tail(machine,*_):
                tail=tail_bounds(machine)
                if tail is None:
                    return
                mode,state,si,remaining,code=tail
                row=page_tail_counts[mode]
                row['checked page-tail entries']+=1
                op=code[0]
                register_length=1 if 0x40<=op<=0x4f else 2 if op==0x3c or 0x70<=op<=0x7f else 0
                if register_length and remaining>=register_length:
                    row['sole guard, short register form']+=1
                    row[f'sole guard {op:02X}']+=1
                    return
                if op not in (0x88,0xff) or remaining<4:
                    return
                modrm=code[1]
                if op==0xff and modrm&0x38:
                    return
                mod,rm=modrm>>6,modrm&7
                if mod==3:
                    row['sole guard, short register form']+=1
                    row[f'sole guard {op:02X}']+=1
                    return
                row[f'fitting memory form {op:02X}']+=1
                regs=struct.unpack_from('<8I',state)
                bx,bp,di,si=(regs[n] for n in (3,5,7,6))
                segment=2 if rm in (2,3) or rm==6 and mod else 3
                if mod==0 and rm==6:
                    offset=int.from_bytes(code[2:4],'little')
                else:
                    offset=(bx+si,bx+di,bp+si,bp+di,si,di,bp,bx)[rm]
                    if mod:
                        offset+=int.from_bytes(code[2:2+mod],'little',signed=True)
                address=labels['v2_scalar_memos']+(2*segment+1)*stride
                frame,first,high=struct.unpack_from('<3H',machine.mem_read(data+address,6))
                bound=int.from_bytes(machine.mem_read(data+address+(22 if op==0xff else 20),2),'little')
                if frame and not high and ((offset-first)&65535)<bound:
                    row['sole guard, live L1 proof']+=1
                    row[f'sole guard {op:02X}']+=1

            # Read the exact first store on the short-span fallback, between
            # the checked resolve and its ordinary ready branch.
            first=symbols['v2_tight_resume.resolve']['PC']
            last=symbols['v2_tight_resume.ready']['PC']
            mark=b'\x89\x36'+labels['v2_tight_checked_cursor'].to_bytes(2,'little')
            fragment=costs.raw[first:last]
            assert fragment.count(mark)==1,'Missing unambiguous short-window handoff'
            pc=0x10100+first+fragment.index(mark)
            scope.hook_add(UC_HOOK_CODE,guard(observed_tail),begin=pc,end=pc)
        if bulk_declines:
            def native_word(machine,name,width=2):
                return int.from_bytes(machine.mem_read(data+labels[name],width),'little')

            def bulk_entry(machine,*_):
                nonlocal bulk_attempt
                bulk_attempt=None
                if origin and native_word(machine,'v2_opcode',1)==0xa5 and native_word(machine,'v2_operand32',1):
                    bulk_attempt=dict(mode=origin['mode'],probes=[],reason='other')
                    bulk_counts[origin['mode']]['entered']+=1

            def probe_entry(machine,*_):
                if bulk_attempt is None:
                    return
                segment=machine.reg_read(UC_X86_REG_BX)
                assert 0<=segment<=20 and segment%4==0
                offset=machine.reg_read(UC_X86_REG_AX)|(machine.reg_read(UC_X86_REG_DX)<<16)
                base=int.from_bytes(machine.mem_read(arch+44+segment,4),'little')
                page_offset=(base+offset)&4095
                bulk_attempt['probes'].append(dict(page_offset=page_offset,frame=None))

            def probe_selected(machine,*_):
                if bulk_attempt is not None:
                    ptr=machine.reg_read(UC_X86_REG_DI)
                    bulk_attempt['probes'][-1]['frame']=int.from_bytes(machine.mem_read(data+ptr,2),'little')

            def branch(reason,mask,taken):
                def classify(machine,*_):
                    if bulk_attempt is None or bool(machine.reg_read(UC_X86_REG_EFLAGS)&mask)!=taken:
                        return
                    probes=bulk_attempt['probes']
                    if reason=='probe':
                        last=probes[-1]
                        measured=('page crossing' if last['page_offset']>4092 else
                                  'no memo' if last['frame']==0 else 'memo range or rights')
                    elif reason=='clipped span':
                        backwards=bool(int.from_bytes(machine.mem_read(arch+132,4),'little')&0x400)
                        near_end=any(p['page_offset']<4 if backwards else p['page_offset']>4088 for p in probes)
                        measured='page crossing' if near_end else reason
                    else:
                        measured=reason
                    bulk_attempt['reason']=measured
                return classify

            def finish_bulk(passed):
                def complete(machine,*_):
                    nonlocal bulk_attempt
                    if bulk_attempt is None:
                        return
                    counts=bulk_counts[bulk_attempt['mode']]
                    if passed:
                        counts['admitted']+=1
                        counts['admitted elements']+=native_word(machine,'v2_bulk_count')
                    else:
                        counts['declined']+=1
                        counts[bulk_attempt['reason']]+=1
                    bulk_attempt=None
                return complete

            for variant in ('v2_checked_', 'v2_complex_'):
                entry=variant+'repeat_bulk'
                site(entry,bulk_entry)
                site(variant+'bulk_probe',probe_entry)
                site(variant+'bulk_probe.selected',probe_selected)
                for location,reason,mask,taken in (
                        ('.pacing_exit','pacing',64,True),
                        ('.provider_exit','provider or system',64,False),
                        ('.short_count_exit','one remaining element',1,True),
                        ('.source_exit','probe',1,False),
                        ('.destination_exit','probe',1,False),
                        ('.overlap_exit','overlap',1,True),
                        ('.span_exit','clipped span',1,True)):
                    assert entry+location in symbols,entry+location
                    site(entry+location,branch(reason,mask,taken))
                site(entry+'.decline',finish_bulk(False))
                site(entry+'.references_done',finish_bulk(True))
        if resolve_causes:
            first=0x10100
            owner_rows=native_routine_boundaries(symbols)
            owner_starts,owner_names=zip(*owner_rows)
            pending=struct.pack('<H',labels['v2_work_pending'])

            def expires(machine,_access,_address,_width,value,_unused):
                if not active or value:
                    return
                pc=machine.reg_read(UC_X86_REG_CS)*16+machine.reg_read(UC_X86_REG_IP)
                index=bisect_right(owner_starts,pc-first)-1
                owner=owner_names[index] if index>=0 else ''
                if bytes(machine.mem_read(pc-5,5))==b'\xc6\x06'+pending+b'\x01':
                    invalidations.add('work pending')
                elif any(name in owner for name in ('operand_written','code_written','note_code_write')):
                    invalidations.add('guest code write')
                elif any(name in owner for name in ('v2_tight_branch','v2_flat32_branch_absolute')):
                    invalidations.add('near transfer')
                else:
                    invalidations.add('other invalidation')

            def resolve_attempt(machine,*_):
                nonlocal resolution_context,publish_cause
                a=bytes(machine.mem_read(arch,142))
                mode=mode_of(a,machine.mem_read(code32,1)[0])
                cs=(a[34:36],a[48:52],a[72:76],a[93],a[99],mode)
                offset=machine.reg_read(UC_X86_REG_AX)|(machine.reg_read(UC_X86_REG_DX)<<16)
                page=(int.from_bytes(a[48:52],'little')+offset)>>12
                old=int.from_bytes(machine.mem_read(data+labels['v2_direct_linear_page'],4),'little')>>12
                if resolution_context is None:
                    reason='first in sample'
                elif cs!=resolution_context:
                    reason='far or mode transfer'
                elif 'guest code write' in invalidations:
                    reason='guest code write'
                elif 'near transfer' in invalidations and page!=old:
                    reason='near transfer to another page'
                elif 'work pending' in invalidations:
                    reason='work pending'
                else:
                    reason='other page change' if page!=old else 'other same page'
                resolution_by_cause[(mode,reason)]['resolve']+=1
                publish_cause=(mode,reason,cs)
                invalidations.clear()

            def resolved(*_):
                nonlocal resolution_context,publish_cause
                if publish_cause is not None:
                    mode,reason,resolution_context=publish_cause
                    resolution_by_cause[(mode,reason)]['publish']+=1
                    publish_cause=None

            scope.hook_add(UC_HOOK_MEM_WRITE,expires,begin=safe,end=safe+1)
            site('v2_direct_resolve_ip',resolve_attempt)
            site('v2_tight_publish_code',resolved)
        if causes:causes.expiry.clear() # Expiry outside this window is MISSING.
        for entry,hit,miss,kind in(
            ('v2_tight_memory_preflight.memo','v2_tight_memory_preflight.span_ready','v2_tight_memory_miss','memory16'),
            ('v2_flat32_memory_decoded.proof','v2_flat32_memory_decoded.offset','v2_flat32_memory_decoded.miss','memory32')):
            site(entry,probe(UC_X86_REG_BP,kind));site(hit,outcome(True));site(miss,outcome(False))
        site('v2_flat32_fill_resident.published',outcome(True,refill=True))
        site('v2_tight_user_fill_resident.published',outcome(True,refill=True))
        # Stack proof success has no named label:decode its conditional exits
        # and find the first ADD DI,[BP+SC_OFFSET] after the checks.
        dec=Cs(CS_ARCH_X86,CS_MODE_16)
        for name in('v2_tight_stack_preflight','v2_flat32_stack_proof'):
            if name not in symbols:continue
            site(name,probe(UC_X86_REG_BP,'stack32'if'flat32'in name else'stack16'));site(name+'.miss',outcome(False))
            pc=symbols[name]['PC']
            hit=next(i.address for i in dec.disasm(costs.raw[pc:pc+100],pc)if i.mnemonic=='add'and i.op_str=='di, word ptr [bp + 8]')
            scope.hook_add(UC_HOOK_CODE,guard(outcome(True)),begin=0x10100+hit,end=0x10100+hit)
        if causes:
            # These are observations of existing expiry/fallback entries,
            # never extra calls into the product or changes to its state.
            site('v2_scalar_recent.lookup',lambda *args:causes.after_save(pending_memo[2])if pending_memo else None)
            def clearing(kind,helper):
                def event(machine,*args):
                    segment=machine.reg_read(UC_X86_REG_BX)//2 if kind=='segment_load'else None
                    frame=machine.reg_read(UC_X86_REG_AX)if kind=='frame_eviction'else None
                    causes.clears.clear(kind,helper,origin['mode']if origin else'<boundary>',segment,frame)
                    if frame is None:causes.expiry_event(segment,'segment_load'if segment is not None else'context_or_provider_clear')
                return event
            site('v2_mapping_changed',lambda *args:causes.clears.mark('mapping','v2_mapping_changed'))
            site('v2_tlb_flush',lambda *args:causes.clears.mark('TLB','v2_tlb_flush'))
            site('v2_scalar_forget_segment',clearing('segment_load','v2_scalar_forget_segment'))
            site('v2_scalar_clear',clearing('all','v2_scalar_clear'))
            site('v2_scalar_forget_frame',clearing('frame_eviction','v2_scalar_forget_frame'))
            def effect(method):
                def observed(*args):
                    for _,_,q in misses:method(q)
                return observed
            def paged_site(name,callback):
                found=False
                for spelling in(name,name.replace('v2_','v2_checked_',1),name.replace('v2_','v2_complex_',1)):
                    if spelling in symbols:site(spelling,callback);found=True
                assert found,('Missing actual paging observer site',name)
            paged_site('v2_page_walk.translated',effect(causes.walked))
            paged_site('v2_page_fault',effect(causes.page_fault))
            paged_site('v2_operand_ready.limit_fault',effect(causes.segment_fault))
            paged_site('v2_pm_memory_rights.invalid',effect(causes.segment_fault))
            site('v2_segment_resolve',effect(causes.mapped))
            site('v2_resolve_ram',effect(causes.mapped))
            paged_site('v2_page_byte_or',effect(causes.page_or))
        def resolve_enter(machine,where,size,unused):
            costs.mark(where-0x10100);sp=machine.reg_read(UC_X86_REG_SP);ss=machine.reg_read(UC_X86_REG_SS)
            ret=int.from_bytes(machine.mem_read(ss*16+sp,2),'little');pc=machine.reg_read(UC_X86_REG_CS)*16+ret
            old=tuple(bytes(machine.mem_read(data+labels[n],width))for n,width in(('v2_direct_linear_page',4),('v2_direct_page',2),('v2_direct_frame',2)))
            key=origin['mode'];pending_resolve.append((pc,(sp+2)&65535,key,stamp(),old))
            assert pc in return_sites,('Unlisted native resolver return site',hex(pc))
        def resolve_return(machine,where,size,unused):
            if not pending_resolve:return
            pc,sp,key,start,old=pending_resolve[-1]
            if pc!=where or machine.reg_read(UC_X86_REG_SP)!=sp:return
            pending_resolve.pop();costs.mark(where-0x10100)
            row=resolves.setdefault(key,dict(calls=0,changed_linear_page=0,changed_physical_page=0,changed_host_frame=0,failed=0,clocks_min=0,clocks_max=0))
            row['calls']+=1;row['failed']+=bool(machine.reg_read(UC_X86_REG_EFLAGS)&1)
            for index,(n,width,keyname)in enumerate((('v2_direct_linear_page',4,'changed_linear_page'),('v2_direct_page',2,'changed_physical_page'),('v2_direct_frame',2,'changed_host_frame'))):
                row[keyname]+=old[index]!=bytes(machine.mem_read(data+labels[n],width))
            row['clocks_min']+=costs.running_low-start[0];row['clocks_max']+=costs.running_high-start[1]
        target_pc=symbols['v2_tight_resolve']['PC'];return_sites=set()
        for pc in range(m['code_end']-2):
            if costs.raw[pc]==0xe8 and (pc+3+int.from_bytes(costs.raw[pc+1:pc+3],'little',signed=True))&65535==target_pc:
                at=0x10100+pc+3;return_sites.add(at);scope.hook_add(UC_HOOK_CODE,guard(resolve_return),begin=at,end=at)
        site('v2_tight_resolve',resolve_enter)
    def close_instruction(pc):
        nonlocal pending_memo
        if not active or origin is None:return
        costs.mark(pc);lo,hi=origin['cost'];row=forms.setdefault((origin['mode'],origin['form'],origin['lane']),dict(retired=0,attempts=0,clocks_min=0,clocks_max=0))
        row['retired']+=int(origin['retired']);row['attempts']+=1;row['clocks_min']+=costs.running_low-lo;row['clocks_max']+=costs.running_high-hi
        if audit:
            audit.close(origin, costs.running_low-lo, costs.running_high-hi, bool(misses))
        if origin['retired'] and origin['lane']=='complex' and 'pending_reason' in origin:
            pending_steps[(origin['mode'],origin['form'],origin['pending_reason'])]+=1
        q=window['by_mode'].setdefault(origin['mode'],dict(retired=0,fast=0,attempts=0,clocks_min=0,clocks_max=0))
        q['retired']+=int(origin['retired']);q['fast']+=int(origin['retired']and origin['lane']=='fast');q['attempts']+=1
        q['clocks_min']+=costs.running_low-lo;q['clocks_max']+=costs.running_high-hi
        if 'video' in origin:
            # Price each instruction origin once even if it does both I/O
            # and memory traffic, or visits the aperture many times in REP.
            v=video.setdefault((origin['mode'],origin['lane']),Counter())
            v.update(origin['video']);v['origins']+=1
            v['clocks_min']+=costs.running_low-lo;v['clocks_max']+=costs.running_high-hi
        for key,start,diagnostic in misses:
            q=mr(key);q['completed_misses']+=int(origin['retired']);q['miss_clocks_min']+=costs.running_low-start[0];q['miss_clocks_max']+=costs.running_high-start[1]
            if causes:causes.finish(key,diagnostic,origin['retired'])
        misses.clear();pending_memo=None
    decoder=LaneCensus(costs)
    def begin(machine,where,size,unused):
        nonlocal origin,active,scope,window,detailed,coarse_mode
        nonlocal resolution_context,publish_cause
        nonlocal bulk_attempt,pending_reason
        if not detailed:return
        pc=where-0x10100
        if pc in fast and machine.reg_read(UC_X86_REG_SI)>=int.from_bytes(machine.mem_read(safe,2),'little'):return
        a=bytes(machine.mem_read(arch,142));w=machine.mem_read(code32,1)[0];mode=mode_of(a,w)
        ip=tight_cursor_ip(machine,m,bias)if pc in fast else int.from_bytes(a[128:132],'little')
        key=(a[34:36],ip,a[48:52],a[72:76],a[93],a[99],a[116:128],w,a[140:142],mode)
        if origin and not origin['retired']and origin['key']==key:
            if audit and active and pc not in fast:
                audit.retry(pc)
            return
        close_instruction(pc)
        want=sample_start<=total<target and selected(total,width,period,offset)
        if active and not want:
            costs.stop(pc);window['end']=total;window['cost_end']=stamp();active=False
            unfinished['resolves_at_window_end']+=len(pending_resolve);pending_resolve.clear()
        if total>=target:
            record['capture_boundary']=dict(retired=total,EIP=ip,mode=mode,raw_arch_hex=a.hex(),qualification='Guest boundary observed without machine writes;raw published count/IP may lag the fast interval.')
            if snapshot_at_target is not None:
                assert total==target,'Passed the requested architectural retirement boundary'
                snapshot_at_target(machine,where,total)
            origin=None;save();raise TimeoutError('Fixed sampled-census retirement endpoint')
        if coarse and not want and total>=detail_until and target-total>256:
            # This boundary has not executed. Its retirement will be included
            # in the next published interval,starting at this exact count.
            origin=None;coarse_mode=mode;detailed=False
            detail_scope.close()
            if scope:scope.close();scope=None
            u.ctl_remove_cache(0x10100,0x10100+len(costs.raw))
            return
        if want and not active:
            resolution_context=publish_cause=None
            invalidations.clear()
            bulk_attempt=None
            pending_reason=None
            if causes:causes.clears.window()
            costs.start(pc);active=True;window=dict(start=total,cost_start=stamp(),by_mode={});windows.append(window)
        form=None
        if active:
            if routine_self:costs.live.select(mode)
            out=current_code(machine,m,pc,fast,cold,read_backing,code32-data,bias,mode_details=True)
            form=decoder.form(out[1],w)
        origin=dict(key=key,mode=mode,form=form,retired=False,lane='complex',cost=stamp())
        if audit and active:
            audit.begin(origin, out[1], pc in fast)
        if active and pending_byte is not None and machine.mem_read(pending_byte,1)[0]:
            origin['pending_reason']=pending_reason or 'prior classification outside window'
    def retired(machine,where,size,unused):
        nonlocal total
        if not detailed:return
        if origin is None or origin['retired']:return
        origin['retired']=True;origin['lane']='fast'if where-0x10100 in tails else'complex'
        total+=1;modes[origin['mode']]+=1
        if total%1000000==0:
            record['census_live']=dict(retired=total,by_mode=dict(modes),sampled_clocks_min=costs.running_low,seconds_remaining=due-time.monotonic());save();print('SAMPLED_CENSUS',total,flush=True)
            if time.monotonic()>=due:raise TimeoutError('Original sampled-census deadline')
    def arm_detail(until):
        nonlocal detail_scope,detailed,detail_until,origin
        detailed=True;detail_until=until;origin=None;detail_scope=HookScope(u)
        for pc in starts:detail_scope.hook_add(UC_HOOK_CODE,begin,begin=0x10100+pc,end=0x10100+pc)
        for pc in ends:detail_scope.hook_add(UC_HOOK_CODE,retired,begin=0x10100+pc,end=0x10100+pc)
        attach();u.ctl_remove_cache(0x10100,0x10100+len(costs.raw))
    def published():
        a=bytes(u.mem_read(arch,142));w=u.mem_read(code32,1)[0]
        return int.from_bytes(a[136:140],'little'),mode_of(a,w)
    def account_published(finishing=False):
        nonlocal total,coarse_mode,next_live
        count,mode=published();delta=count-total
        if finishing and delta<0:
            # A guard can interrupt the native fast interval before it has
            # published counts already observed at the last sample boundary.
            # Retain those known retirements;do not invent its unseen tail.
            unfinished['published_count_lags_last_observed_boundary']=total-count
            return
        assert 0<=delta<=256,('Unpublished interval exceeded native budget',count,total,mode,coarse_mode)
        if delta:modes[coarse_mode]+=delta;total=count
        coarse_mode=mode
        if total>=next_live:
            record['census_live']=dict(retired=total,by_mode=dict(modes),sampled_clocks_min=costs.running_low,seconds_remaining=due-time.monotonic());save();print('SAMPLED_CENSUS',total,flush=True)
            next_live=(total//1000000+1)*1000000
            if time.monotonic()>=due:raise TimeoutError('Original sampled-census deadline')
    def next_detail():
        if total<sample_start:return sample_start,min(target,sample_start+width)
        if selected(total,width,period,offset):return total,min(target,total+(width-(total-offset)%period))
        start=offset if total<offset else offset+((total-offset)//period+1)*period
        return min(start,target),min(start+width,target)
    def coarse_boundary(machine,where,size,unused):
        if detailed:return
        account_published();start,until=next_detail()
        if start-total<=256:arm_detail(until)
    if coarse:
        published_start,coarse_mode=published()
        if resumed_at:
            assert resumed_at==published_start
        # INT/IRET can publish a new mode and enter a fast interval directly
        # from the complex return. Account its retiring instruction in the
        # old mode,then publish the new origin BEFORE that interval runs.
        for name in ('v2_step','v2_complex_step.start','v2_checked_step.start',
                     'v2_tight_begin_fast','v2_flat32_entry.ready'):
            if name not in symbols:continue
            pc=symbols[name]['PC'];u.hook_add(UC_HOOK_CODE,coarse_boundary,begin=0x10100+pc,end=0x10100+pc)
        start,until=next_detail()
        if start-total<=256:arm_detail(until)
    else:arm_detail(target)
    def finish():
        nonlocal active,origin
        pc=u.reg_read(UC_X86_REG_CS)*16+u.reg_read(UC_X86_REG_IP)-0x10100
        if coarse and not detailed:account_published(finishing=True)
        close_instruction(pc);origin=None
        if active:
            costs.stop(pc);window['end']=total;window['cost_end']=stamp();active=False
        if scope:scope.close()
        if detail_scope:detail_scope.close()
        if video_device is not None:video_device.access_observer=None
        costs.close()
        pending_rows=defaultdict(Counter)
        observed_fast={(mode,form) for (mode,form,lane),row in forms.items() if lane=='fast' and row['retired']}
        for (mode,form,reason),retired_steps in pending_steps.items():
            row=pending_rows[(mode,reason)]
            row['slow_retirements']+=retired_steps
            if (mode,form) in observed_fast:
                row['forms_also_retired_fast']+=retired_steps
        return dict(retired=total,resumed_at=resumed_at,by_mode=dict(modes),width=width,period=period,offset=offset,sample_start=sample_start,windows=windows,
            **({'lane_audit': audit.report()} if audit else {}),
            forms=[dict(mode=key[0],form=key[1],lane=key[2],**v)for key,v in forms.items()],native_cost=costs.report(),coarse_outside_windows=coarse,
            memo=[dict(mode=k[0],segment=k[1],intent=k[2],**v)for k,v in memos.items()],memo_miss_causes=causes.report()if causes else None,code_resolves=[dict(mode=k,**v)for k,v in resolves.items()],
            code_resolve_causes=[dict(mode=k[0],cause=k[1],**v)for k,v in resolution_by_cause.items()] if resolve_causes else None,
            code_resolve_causes_scope='First in each window and unresolved sequential, invalidation or branch cases are separate. Near transfer means an observed native branch expiry to another page. A CS proof or mode change takes precedence.' if resolve_causes else None,
            rep_movsd_bulk=dict(bulk_counts) if bulk_declines else None,
            page_tail_counts=dict(page_tail_counts) if tail_census else None,
            work_pending=[dict(mode=mode,reason=reason,**row) for (mode,reason),row in sorted(pending_rows.items())] if work_pending_census else None,
            work_pending_scope='Sampled completed checked instructions with the latch set at decode. Reasons follow the executed recheck branch. Fast-form counts are lower bounds from the same form actually retiring fast in that mode; they do not prove the current operand would hit.' if work_pending_census else None,
            page_tail_scope='Actual CS16 checked page-tail entries. Sole-guard counts are lower bounds from audited complete plain operations and write operands with a current L1 proof.' if tail_census else None,
            rep_movsd_bulk_scope='Actual branches taken inside native REP MOVSD. The failed probe also checks linear page geometry. Counts are sampled calls and admitted elements, not guest retirements.' if bulk_declines else None,
            video=[dict(mode=k[0],lane=k[1],**v)for k,v in video.items()],video_qualification='Active sample windows only;inclusive host clocks of guest origins touching VGA,with each origin charged once. No clocks attributed to device events outside a guest origin.',
            kernel_vga_A000_bytes_by_1000_published_retirements=dict(aperture_buckets) if video_timeline else None,
            vga_write_bytes_by_mode_and_published_1000=write_buckets_by_mode if video_timeline else None,
            video_timeline_qualification='Locates aperture writes at published counts and modes. It includes transfers outside priced guest origins and counts may lag inside a fast interval.' if video_timeline else None,
            qualification='Fixed windows only:table+4 clocks/code byte with queue-discard interval;not native timing or full-boot priced clocks. Mode retirements cover the entire cold run. Fast memo attempts are counted once at the interval proof;miss cost runs from failed probe through next guest boundary,including fallback work. Unfinished probes/resolves remain explicit.',unfinished_memo=bool(pending_memo),unfinished_misses=len(misses),unfinished_resolves=len(pending_resolve),unfinished_window_intervals=dict(unfinished))
    return finish
