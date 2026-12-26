"""Whole cold-boot observations using the existing lane/code/table profilers.
No product,guest,device,FLAGS or IRQ writes. Translation is not implemented.
"""
import re,struct,time
from collections import Counter
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_AX,UC_X86_REG_SI,UC_X86_REG_ES
from v2_code_map import native_routine_boundaries,tight_cursor_ip
from v2_lane_census import LaneCensus,GuestStringCensus,current_code
from v2_code_lifetime import CodePageCensus
from cycles8088 import SelfBlockCycle8088Profiler


def install_empty_io_census(u, layout, symbols):
    """Count each executed empty ISA byte cycle by port and direction."""
    arch = 0x10100 + layout['data_file_offset'] + layout['arch']
    rows = {}

    def observe(direction):
        def cycle(machine, address, size, unused):
            port = machine.reg_read(UC_X86_REG_AX)
            key = (port, direction)
            if key not in rows:
                cs, = struct.unpack('<H', machine.mem_read(arch + 34, 2))
                ip, = struct.unpack('<I', machine.mem_read(arch + 128, 4))
                rows[key] = dict(port=port, direction=direction, count=0,
                                 first_cs=cs, first_ip=ip)
            rows[key]['count'] += 1
        return cycle

    hooks = []
    for direction in ('read', 'write'):
        pc = 0x10100 + symbols['v2_empty_io_' + direction]['PC']
        hooks.append(u.hook_add(UC_HOOK_CODE, observe(direction), begin=pc, end=pc))

    def report():
        for hook in hooks:
            u.hook_del(hook)
        return [rows[key] for key in sorted(rows)]
    return report


def install_bios87_census(u,m,symbols):
    """Count owned AH=87h entries and returned-success bytes, outside sampled windows too."""
    arch=0x10100+m['data_file_offset']+m['arch']
    counts=Counter(calls=0,requested_bytes=0,successful_copy_bytes=0,succeeded=0,rejected=0,native_failures=0,unfinished_calls=0)
    handles=[];requested=None

    def enter(machine,where,size,unused):
        nonlocal requested
        if requested is not None:counts['unfinished_calls']+=1
        requested=2*int.from_bytes(machine.mem_read(arch+4,2),'little')
        counts['calls']+=1
        counts['requested_bytes']+=requested

    def finish(outcome):
        def exit_service(machine,where,size,unused):
            nonlocal requested
            assert requested is not None
            counts[outcome]+=1
            if outcome=='succeeded':counts['successful_copy_bytes']+=requested
            requested=None
        return exit_service

    handlers=[name for name in ('v2_checked_bios87','v2_complex_bios87') if name in symbols]
    assert handlers
    for name in handlers:
        for suffix,callback in (('',enter),('.success',finish('succeeded')),
                                ('.bad',finish('rejected')),('.native',finish('native_failures'))):
            addr=0x10100+symbols[name+suffix]['PC']
            handles.append(u.hook_add(UC_HOOK_CODE,callback,begin=addr,end=addr))

    def report():
        for handle in handles:u.hook_del(handle)
        counts['unfinished_calls']+=requested is not None
        return dict(counts,qualification='Counts owned AH=87h service entries, all requested bytes, and bytes from successful calls. Bytes written by incomplete or failed copies are not counted in successful bytes.')
    return report


def install_disk_census(u,m,symbols):
    """Count owned INT 13h requests and price a fixed sample of their service.

    The guest requests and requested sectors are counted in full. Pricing
    covers native XT386 instructions between handler entry and result, excluding
    time in outer DOS/BIOS. It samples the first four and every 128th request
    per mode, drive and function. The recorded sample is not a native stopwatch.
    """
    from v2_sampled_census import WindowCosts

    base=0x10100;arch=base+m['data_file_offset']+m['arch']
    end=max(m['code_end'],m.get('cold_file_offset',0)+m.get('cold_bytes',0),
            m.get('device_file_offset',0)+m.get('device_bytes',0))
    handles=[];costs=WindowCosts(u,bytes(u.mem_read(base,end)))
    handler='v2_checked_bios_disk' if 'v2_checked_bios_disk' in symbols else 'v2_bios_disk'
    rows={};pending=None

    def regs(machine):
        return bytes(machine.mem_read(arch,142))

    def begin(machine,where,size,unused):
        nonlocal pending
        assert pending is None,'Unexpected nested owned disk service'
        state=regs(machine)
        if not state[116]&1:mode='real'
        elif state[134]&2:mode='V86'
        else:mode=f'PM{32 if state[99]&0x40 else 16}-CPL{state[141]}'
        command=state[1];drive=state[8]
        sectors=state[0] if command in (2,3,4) else 0
        row=rows.setdefault((mode,drive,command),Counter())
        row['requests']+=1;row['requested_sectors']+=sectors
        priced=row['requests']<=4 or row['requests']%128==0
        pending=(row,sectors,priced,costs.running_low,costs.running_high)
        if priced:costs.start(where-base)

    def finish_at(outcome):
        def finish(machine,where,size,unused):
            nonlocal pending
            if pending is None:return
            row,sectors,priced,low,high=pending;pending=None
            status=outcome
            if status=='returned':status='bios_error' if regs(machine)[132]&1 else 'ok'
            row[status]+=1
            if not priced:return
            costs.stop(where-base)
            row['priced_requests']+=1
            row['priced_clocks_min']+=costs.running_low-low
            row['priced_clocks_max']+=costs.running_high-high
            if status=='ok' and sectors:
                row['priced_ok_requested_sectors']+=sectors
                row['priced_sector_clocks_min']+=costs.running_low-low
                row['priced_sector_clocks_max']+=costs.running_high-high
        return finish

    def hook(name,callback):
        at=base+symbols[name]['PC']
        # These five sparse points should not dispatch Python on every
        # native instruction of the unpriced installation workload.
        handles.append(u.hook_add(UC_HOOK_CODE,callback,begin=at,end=at))

    hook(handler,begin)
    for label,outcome in (('returned','returned'),('native_error','native_error'),
                          ('ownership','ownership_error'),('frontier','frontier')):
        hook(handler+'.'+label,finish_at(outcome))

    def report():
        for handle in handles:u.hook_del(handle)
        costs.close()
        return dict(rows=[dict(mode=mode,drive=drive,function=command,**counts)
                          for (mode,drive,command),counts in sorted(rows.items())],
                    unfinished=pending is not None,qualification=install_disk_census.__doc__)
    return report


def install_after_reset(u,m,symbols,bias,cold,read_backing,record,save,due,target=30000002,video_device=None):
    """Arm once at startup;read physical tables only after native reset.

    The harness need not retain a no-op initializer on every guest boundary.
    This is the same install() and the same first post-reset observation.
    """
    installed=[];handle=[None]
    def start(machine,where,size,unused):
        machine.hook_del(handle[0])
        installed.append(install(machine,m,symbols,bias,cold,read_backing,record,save,due,target,video_device))
    at=0x10100+symbols['v2_step']['PC']
    handle[0]=u.hook_add(UC_HOOK_CODE,start,begin=at,end=at)
    def finish(registers):
        assert installed,'Whole census did not reach its post-reset start'
        return installed[0](registers)
    return finish


def install(u,m,symbols,bias,cold,read_backing,record,save,due,target=30000002,video_device=None):
    from v2_sampled_census import HookScope
    u=HookScope(u)                 # same observers,one native point dispatcher
    data=0x10100+m['data_file_offset'];arch=data+m['arch'];text=record.pop('_map_text')
    offset=lambda n:int(re.search(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+'+re.escape(n)+r'\s*$',text,re.M).group(1),16)
    code32=data+offset('v2_code32');safe=data+offset('v2_direct_safe_end')
    fast={v['PC']for n,v in symbols.items()if re.fullmatch(r'v2_tight_decode(?:_\d+)?',n)}
    starts=fast|{symbols[n]['PC']for n in('v2_complex_step.start','v2_checked_step.start')}
    tails={v['PC']for n,v in symbols.items()if re.fullmatch(r'v2_tight_retire_\d+',n)}
    ends=tails|{symbols[n]['PC']for n in('v2_complex_retire_publish','v2_checked_retire_publish')}
    end=max(m['code_end'],m.get('cold_file_offset',0)+m.get('cold_bytes',0),m.get('device_file_offset',0)+m.get('device_bytes',0))
    owners=native_routine_boundaries(symbols)
    costs=SelfBlockCycle8088Profiler(u,bytes(u.mem_read(0x10100,end)),owners)
    lanes=LaneCensus(costs);strings=GuestStringCensus();pages=CodePageCensus()
    modes=Counter();forms=Counter();loads=Counter();transfers=Counter();walks=Counter();translations=Counter();bulk=Counter();flushes=Counter()
    total=[0];origin=[None];epochs=Counter();cache={};form_costs={};previous_cost=[None]
    irq_candidate=[None];irq_stack=[];irq_rows=[];irq_unique=Counter();fault=[None];faults={}
    indirect={};pending_indirect=[None];video={};video_boundary=Counter();video_ports=Counter()
    def video_access(kind,address,size,value):
        c=origin[0]
        if c is None or c['retired']:
            video_boundary[kind]+=1;return
        row=c.setdefault('video',Counter());row[kind]+=1;row[kind+'_bytes']+=size
        if kind in('IN','OUT'):video_ports[c['mode'],kind,address,size,value]+=1
    if video_device is not None:
        assert video_device.access_observer is None
        video_device.access_observer=video_access
    mode_of=lambda a,w:'real'if not int.from_bytes(a[116:120],'little')&1 else'V86'if int.from_bytes(a[132:136],'little')&0x20000 else f'PM{32 if w else 16}-CPL{a[141]}'
    def context(a,ip,mode):return(mode,a[34:36],a[48:52],ip,a[36:38],a[16:20])
    def add_hook(name,callback):
        sites={v['PC']for n,v in symbols.items()if n==name or n in(name.replace('v2_','v2_complex_',1),name.replace('v2_','v2_checked_',1))}
        for pc in sites:u.hook_add(UC_HOOK_CODE,callback,begin=0x10100+pc,end=0x10100+pc)
        return sites
    indirect_available=all(n in symbols for n in('v2_flat32_indirect','v2_flat32_indirect_target','v2_flat32_indirect_memory_ready','v2_flat32_indirect_committed','v2_flat32_indirect_miss','v2_tight_fallback_cursor'))
    if indirect_available:
        ss_attributes=data+offset('v2_segment_attributes')+2
        def indirect_begin(machine,where,size,unused):
            modrm=machine.mem_read(machine.reg_read(UC_X86_REG_ES)*16+machine.reg_read(UC_X86_REG_SI),1)[0]
            group=(modrm>>3)&7
            if group not in(2,4):return
            mode=origin[0]['mode']if origin[0]else'setup'
            stack=32 if machine.mem_read(ss_attributes,1)[0]&0x40 else 16
            key=(mode,'CALL'if group==2 else'JMP',stack)
            row=indirect.setdefault(key,dict(attempts=0,operand_reads=0,targets=0,committed=0,fallbacks={}))
            row['attempts']+=1;pending_indirect[0]=[row,stack,group,False]
        def indirect_read(machine,where,size,unused):
            if pending_indirect[0]:pending_indirect[0][0]['operand_reads']+=1
        def indirect_target(machine,where,size,unused):
            if pending_indirect[0]:pending_indirect[0][0]['targets']+=1;pending_indirect[0][3]=True
        def indirect_committed(machine,where,size,unused):
            if pending_indirect[0]:pending_indirect[0][0]['committed']+=1;pending_indirect[0]=None
        def indirect_failed(machine,where,size,unused):
            if not pending_indirect[0]:return
            row,stack,group,reached=pending_indirect[0]
            if where-0x10100==symbols['v2_tight_fallback_cursor']['PC']:reason='EA/operand proof or crossing'
            elif group==2 and stack==16:reason='late SS16 admission'if reached else'early SS16 admission'
            else:reason='stack proof or crossing'if reached else'other admission'
            row['fallbacks'][reason]=row['fallbacks'].get(reason,0)+1;pending_indirect[0]=None
        for name,callback in(('v2_flat32_indirect',indirect_begin),('v2_flat32_indirect_memory_ready',indirect_read),('v2_flat32_indirect_target',indirect_target),('v2_flat32_indirect_committed',indirect_committed),('v2_flat32_indirect_miss',indirect_failed),('v2_tight_fallback_cursor',indirect_failed)):add_hook(name,callback)
    def close_cost(machine,pc):
        costs.mark(machine,pc)
        if previous_cost[0]:
            c,lo,hi=previous_cost[0];row=form_costs.setdefault((c['mode'],c['form']),dict(attempts=0,retirements=0,clocks_min=0,clocks_max=0))
            row['attempts']+=1;row['retirements']+=int(c['retired']);row['clocks_min']+=costs.running_low-lo;row['clocks_max']+=costs.running_high-hi
            if c.get('video'):
                key=(c['mode'],c.get('lane','complex'));q=video.setdefault(key,dict(instructions=0,retired=0,clocks_min=0,clocks_max=0,accesses=Counter()))
                q['instructions']+=1;q['retired']+=int(c['retired']);q['clocks_min']+=costs.running_low-lo;q['clocks_max']+=costs.running_high-hi;q['accesses'].update(c['video'])
            previous_cost[0]=None
    def begin(machine,where,size,unused):
        pc=where-0x10100
        if pc in fast and machine.reg_read(UC_X86_REG_SI)>=int.from_bytes(machine.mem_read(safe,2),'little'):return
        a=bytes(machine.mem_read(arch,142));width=machine.mem_read(code32,1)[0];mode=mode_of(a,width)
        ip=tight_cursor_ip(machine,m,bias)if pc in fast else int.from_bytes(a[128:132],'little')
        key=(a[34:36],ip,a[48:52],a[72:76],a[93],a[99],a[116:128],width,a[140:142],mode)
        if origin[0]and not origin[0]['retired']and origin[0]['key']==key:return
        close_cost(machine,pc)
        if total[0]>=target:
            record['census_endpoint']=dict(retired=total[0],qualification='Cold fixed retirement capture;not productexit or firstGUI count')
            record['capture_boundary']=dict(retired=total[0],EIP=ip,mode=mode,raw_arch_hex=a.hex(),
                qualification='Observed legal guest boundary;raw published EIP/count retained separately without machine writes.')
            save();raise TimeoutError('Whole-boot fixed retirement capture')
        ctx=context(a,ip,mode)
        while irq_stack and irq_stack[-1]['context']==ctx:
            row=irq_stack.pop();row['guest_instructions']=total[0]-row.pop('start');row.pop('context');irq_rows.append(row)
        if fault[0]and mode.startswith('PM')and a[141]==0:
            vector,lo,hi=fault[0];row=faults.setdefault(vector,dict(deliveries=0,clocks_min=0,clocks_max=0))
            row['deliveries']+=1;row['clocks_min']+=costs.running_low-lo;row['clocks_max']+=costs.running_high-hi;fault[0]=None
        cached=cache.get(key)
        if cached is None or any(epochs[p]!=v for p,v in cached[-1]):
            out=current_code(machine,m,pc,fast,cold,read_backing,code32-data,bias,mode_details=True,with_sources=True)
            raw=out[1];form=lanes.form(raw,width);ins=next(lanes.decoders[width].disasm(raw,ip,count=1),None)
            addresses=out[4][:(ins.size if ins else 0)];stamp=tuple((p,epochs[p])for p in set(x>>12 for x in addresses))
            cached=raw,form,addresses,stamp;cache[key]=cached
        raw,form,addresses,_=cached
        costs.select(mode)
        lanes.begin(key,form,mode);pages.begin(key,mode,addresses,
            (int.from_bytes(a[34:36],'little'),ip,raw[:len(addresses)],form),a[:68])
        strings.begin(key,raw,width,struct.unpack('<8I',a[:32]),mode)
        origin[0]=dict(key=key,mode=mode,form=form,retired=False,raw=raw)
        op,_,args=form.partition(' ')
        if op in('in','out'):
            operands=args.split(',');value_reg=operands[0]if op=='in'else operands[-1]
            size={'al':1,'ax':2,'eax':4}.get(value_reg)
            if size:
                port=int.from_bytes(a[8:10],'little')if 'dx'in operands else raw[len(addresses)-1]
                origin[0]['IO']=(op.upper(),port,size,int.from_bytes(a[:4],'little')&((1<<(size*8))-1))
        previous_cost[0]=(origin[0],costs.running_low,costs.running_high)
    def segment(form):
        op,_,args=form.partition(' ')
        return op in('les','lds','lss','lfs','lgs')or(op=='pop'and args in('es','ds','ss','fs','gs'))or(op=='mov'and args.split(',')[0]in('es','ds','ss','fs','gs'))
    def far(form,raw):
        op=form.split()[0]
        return op in('lcall','ljmp','retf','retfd','iret','iretd')or op.startswith('int')
    def retired(machine,where,size,unused):
        c=origin[0]
        if c is None or c['retired']:return
        c['retired']=True;mode=c['mode'];form=c['form'];modes[mode]+=1;forms[mode,form]+=1
        if where-0x10100 in tails:lanes.fast();c['lane']='fast'
        lanes.retire();strings.retire();pages.retire();total[0]+=1
        if 'IO'in c:
            direction,port,width,value=c['IO']
            if direction=='IN':value=int.from_bytes(machine.mem_read(arch,4),'little')&((1<<(width*8))-1)
            pages.io_event(direction,port,width,value)
        if irq_stack:irq_unique[mode]+=1
        if mode.startswith('PM')and segment(form):loads[mode,form]+=1
        if mode.startswith('PM')and far(form,c['raw']):transfers[mode,form]+=1
        if total[0]%100000==0:
            record['census_live']=dict(retired=total[0],by_mode=dict(modes),clocks_min=costs.running_low,seconds_remaining=due-time.monotonic());save()
            print('BOOT_CENSUS',total[0],dict(modes),flush=True)
            if time.monotonic()>=due:raise TimeoutError('Original whole-boot census deadline')
    for pc in starts:u.hook_add(UC_HOOK_CODE,begin,begin=0x10100+pc,end=0x10100+pc)
    for pc in ends:u.hook_add(UC_HOOK_CODE,retired,begin=0x10100+pc,end=0x10100+pc)
    table_at=data+m['physical'];table=bytearray(u.mem_read(table_at,4096))
    for p in range(2048):pages.map_page(p,int.from_bytes(table[p*2:p*2+2],'little'))
    def table_write(machine,access,address,size,value,unused):
        first=max(address,table_at);last=min(address+size,table_at+4096);raw=(value&((1<<(size*8))-1)).to_bytes(size,'little')
        table[first-table_at:last-table_at]=raw[first-address:last-address]
        for p in range((first-table_at)//2,(last-table_at-1)//2+1):
            frame=int.from_bytes(table[p*2:p*2+2],'little')
            if pages.mapping.get(p,0)!=frame:epochs[p]+=1
            pages.map_page(p,frame)
    def frame_write(machine,access,address,size,value,unused):
        from bisect import bisect_right
        i=bisect_right(pages.bases,address)-1
        if i>=0 and address<pages.bases[i]+4096:
            p=pages.reverse[pages.bases[i]]
            if p in pages.page_rows:epochs[p]+=1
            pages.write(address,size,origin[0]['mode']if origin[0]else'setup')
    u.hook_add(UC_HOOK_MEM_WRITE,table_write,begin=table_at,end=table_at+4095)
    frame_start=((((0x10000+m['DOS_allocation']+4095)&~4095)+4096+65535)&~65535)
    u.hook_add(UC_HOOK_MEM_WRITE,frame_write,begin=frame_start,end=0x9ffff)
    u.hook_add(UC_HOOK_MEM_WRITE,frame_write,begin=0xa0000,end=0xbffff)
    def flush(machine,where,size,unused):cache.clear();flushes['actual_flush_or_reset']+=1
    for name in('v2_tlb_flush','v2_memory_discard'):add_hook(name,flush)
    walk_at=data+m['paging_walk_count'];last_walk=[int.from_bytes(u.mem_read(walk_at,2),'little')]
    def walked(machine,access,address,size,value,unused):
        delta=((value&65535)-last_walk[0])&65535;last_walk[0]=value&65535;assert delta in(0,1)
        if delta:walks[origin[0]['mode']if origin[0]else'setup']+=1
    u.hook_add(UC_HOOK_MEM_WRITE,walked,begin=walk_at,end=walk_at+1)
    def translate(machine,where,size,unused):
        if int.from_bytes(machine.mem_read(arch+116,4),'little')&0x80000000:translations[origin[0]['mode']if origin[0]else'setup']+=1
    add_hook('v2_translate_linear',translate)
    def bulk_done(machine,where,size,unused):
        if origin[0]:bulk[origin[0]['mode']]+=int.from_bytes(machine.mem_read(data+offset('v2_bulk_count'),2),'little')
    assert add_hook('v2_repeat_bulk.count_done',bulk_done)
    def clock_origin(machine,where,size,unused):
        a=bytes(machine.mem_read(arch,142));w=machine.mem_read(code32,1)[0]
        irq_candidate[0]=context(a,int.from_bytes(a[128:132],'little'),mode_of(a,w))
    add_hook('v2_clock_origin',clock_origin)
    irq_at=data+offset('v2_irq_acceptances');last_irq=[int.from_bytes(u.mem_read(irq_at,2),'little')]
    def accepted(machine,access,address,size,value,unused):
        delta=((value&65535)-last_irq[0])&65535;last_irq[0]=value&65535;assert delta in(0,1)
        if delta:
            assert irq_candidate[0]is not None
            irq_stack.append(dict(context=irq_candidate[0],origin_mode=irq_candidate[0][0],start=total[0],nested_depth=len(irq_stack)))
    u.hook_add(UC_HOOK_MEM_WRITE,accepted,begin=irq_at,end=irq_at+1)
    def fault_entry(machine,where,size,unused):
        a=bytes(machine.mem_read(arch,142))
        if int.from_bytes(a[132:136],'little')&0x20000 and int.from_bytes(machine.mem_read(data+m['stop'],2),'little')==5 and fault[0]is None:
            costs.mark(machine,where-0x10100);vector=int.from_bytes(machine.mem_read(data+offset('v2_pm_fault_vector'),2),'little')
            fault[0]=(vector,costs.running_low,costs.running_high)
    add_hook('v2_gp_dispatch',fault_entry)
    def finish(registers):
        from unicorn.x86_const import UC_X86_REG_CS,UC_X86_REG_IP
        pc=u.reg_read(UC_X86_REG_CS)*16+u.reg_read(UC_X86_REG_IP)-0x10100
        close_cost(u,pc);native=costs.finish();lr=lanes.report();sr=strings.report(registers)
        for row in sr['by_mode_form']:row['bulk_elements']=None # aggregate split below;not guessed per form
        count=sum(modes.values());completed=sum(r['guest_instructions']for r in irq_rows)
        u.close()
        if video_device is not None:video_device.access_observer=None
        return dict(retired=count,by_mode=dict(modes),lane_costs=lr,
            protected_segment_loads=[dict(mode=m,form=f,count=n,**{k:v for k,v in form_costs.get((m,f),{}).items()if k not in('attempts','retirements')})for(m,f),n in sorted(loads.items())],
            protected_far_transfers=[dict(mode=m,form=f,count=n,**{k:v for k,v in form_costs.get((m,f),{}).items()if k not in('attempts','retirements')})for(m,f),n in sorted(transfers.items())],
            IRQ0=dict(deliveries=len(irq_rows)+len(irq_stack),completed=len(irq_rows),guest_instructions_inclusive=completed,average_guest_instructions_per_completed=completed/len(irq_rows)if irq_rows else None,unique_handler_instructions=dict(irq_unique),unique_share=sum(irq_unique.values())/count if count else None,unfinished=len(irq_stack),maximum_nested_depth=max((r['nested_depth']for r in irq_rows),default=0),qualification='Actual counter publication;return matches interrupted mode,CS/base/IP andSS/SP. Unique share does not doublecount nesting;incomplete intervals explicit.'),
            V86_reflected_faults={str(v):dict(**r,average_clocks_min=r['clocks_min']/r['deliveries'],average_clocks_max=r['clocks_max']/r['deliveries'])for v,r in faults.items()},unfinished_fault=bool(fault[0]),
            strings=sr,bulk_elements_by_mode=dict(bulk),code_reuse=pages.report(),page_walks=dict(walks),checked_paged_translation_entries=dict(translations),flushes=dict(flushes),native_cost=native,
            video_accesses=dict(available=video_device is not None,
                by_mode_lane=[dict(mode=k[0],lane=k[1],**v)for k,v in video.items()],
                boundary_or_setup=dict(video_boundary),ports=[dict(mode=k[0],direction=k[1],port=k[2],width=k[3],value=k[4],count=v)for k,v in video_ports.items()],
                qualification='Read-only selected-VGA fixture callbacks. Guest-origin native video transfers count transactions and bytes,not unique386 operands or bus timing. Ports count actual accepted fixture calls (a split wordOUT can call twice). Costs are inclusive initiating guest-instruction paths,not exclusive device latency;they overlap lane totals. Boundary/setup presentation is separate. Unavailable callers have missing data,not zero accesses.'),
            indirect_fast_path=dict(available=indirect_available,rows=[dict(mode=k[0],kind=k[1],stack_bits=k[2],**v,unattributed_attempts=v['attempts']-v['committed']-sum(v['fallbacks'].values()))for k,v in indirect.items()],unfinished=bool(pending_indirect[0]),qualification='Read-only actual native attempt/completion points. Fallback buckets describe the fast admission stage,not a guest fault or a fabricated specific miss cause. Unavailable layouts have no measurements;unattributed attempts remain explicit.'),
            qualification='Observed guest-boundary census and cached-block8088 table costs;completion is a separate result field,not native timing. Inclusive origin-mode costs include boundary work/fault entry. Code-fetch4clocks/byte and0..16queue discard interval;EU/BIU overlap/outerPython DOS-BIOS omitted. Current bytes classify forms;no consumed-byte provenance. Hardware/device effects are observed,never edited.')
    return finish
