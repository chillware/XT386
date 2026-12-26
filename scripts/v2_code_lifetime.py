"""Read-only executed physical-code-page lifetime census; no CPU/cache policy."""
from collections import Counter
from bisect import bisect_right,insort


class CodePageCensus:
    def __init__(self):
        self.rows={};self.page_rows={};self.current=None;self.retired=0
        self.mapping={};self.reverse={};self.bases=[]
        self.sources=Counter();self.source_samples={};self.edges=Counter();self.previous=None;self.ports=Counter()

    def map_page(self,page,segment):
        old=self.mapping.get(page,0)
        if old==segment:return
        if old:
            self.reverse.pop(old*16,None)
            self.bases.remove(old*16)
            for row in self.page_rows.get(page,()):row['discards']+=1
        if segment:
            # A published physical frame has exactly one physical owner.
            assert segment*16 not in self.reverse
            self.mapping[page]=segment;self.reverse[segment*16]=page
            insort(self.bases,segment*16)
        else:self.mapping.pop(page,None)

    def begin(self,key,mode,addresses,source=None,register_sample=None):
        if self.current and self.current['key']==key and not self.current['retired']:return
        self.current=dict(key=key,mode=mode,addresses=tuple(addresses),source=source,register_sample=register_sample,retired=False)

    def retire(self):
        c=self.current
        assert c is not None and not c['retired'],'Duplicate or unclassified retirement'
        c['retired']=True;self.retired+=1
        assert c['addresses'],'Retired instruction has no observed physical source'
        first=c['addresses'][0]
        here=(c['mode'],first)
        if self.previous is not None:self.edges[self.previous+here]+=1
        self.previous=here
        if c['source'] is not None:
            cs,ip,raw,form=c['source']
            key=(c['mode'],first,cs,ip,bytes(raw),form);self.sources[key]+=1
            count=self.sources[key]
            if c['register_sample']is not None and count&(count-1)==0:
                self.source_samples[key]=bytes(c['register_sample'])
        for page in set(a//4096 for a in c['addresses']):
            key=(c['mode'],page);row=self.rows.get(key)
            if row is None:
                row=dict(executions=0,reexecutions=0,instruction_starts=Counter(),writes=0,write_bytes=0,discards=0)
                self.rows[key]=row;self.page_rows.setdefault(page,[]).append(row)
            if row['executions']:row['reexecutions']+=1
            row['executions']+=1
            # Crossing-source pages count as page uses,not extra instructions.
            if page==first//4096:row['instruction_starts'][first]+=1

    def io_event(self,direction,port,width,value):
        """Successful guest IN/OUT replies;not host-device traffic or faults."""
        c=self.current;assert c is not None and c['retired']
        assert direction in('IN','OUT')and width in(1,2,4)and 0<=port<=65535
        self.ports[c['mode'],c['addresses'][0],direction,port,width,value]+=1

    def write(self,address,size,writer_mode):
        """Actual native stores into published frames; source fills are unmapped."""
        assert size>0
        while size:
            index=bisect_right(self.bases,address)-1
            if index<0 or address>=self.bases[index]+4096:
                if index+1==len(self.bases):return
                n=min(size,self.bases[index+1]-address)
            else:
                base=self.bases[index];n=min(size,base+4096-address)
                page=self.reverse[base]
                for row in self.page_rows.get(page,()):
                    row['writes']+=1;row['write_bytes']+=n
                    row.setdefault('writer_modes',Counter())[writer_mode]+=1
            address+=n;size-=n

    def report(self):
        modes={};pages=[]
        for (mode,page),row in sorted(self.rows.items()):
            starts=row['instruction_starts'];executions=sum(starts.values())
            out={k:v for k,v in row.items()if k!='instruction_starts'}
            out.update(mode=mode,physical_page=page,instruction_executions=executions,
                distinct_instruction_addresses=len(starts),
                average_executions_per_distinct_instruction=executions/len(starts)if starts else None)
            pages.append(out)
            total=modes.setdefault(mode,Counter())
            for name in ('executions','reexecutions','writes','write_bytes','discards'):
                total[name]+=row[name]
            total['instruction_executions']+=executions
            total['distinct_instruction_addresses']+=len(starts);total['distinct_pages']+=1
        for total in modes.values():
            n=total['distinct_instruction_addresses']
            total['average_executions_per_distinct_instruction']=total['instruction_executions']/n if n else None
        assert sum(t['instruction_executions']for t in modes.values())==self.retired
        hot={};details=[]
        for (mode,physical,cs,ip,raw,form),count in self.sources.items():
            hot.setdefault(mode,Counter())[physical]+=count
            sample=self.source_samples.get((mode,physical,cs,ip,raw,form))
            details.append(dict(mode=mode,physical=physical,CS=cs,EIP=ip,raw=raw.hex(),form=form,retirements=count,
                register_segment_sample_hex=sample.hex()if sample is not None else None))
        hottest={mode:[dict(physical=pc,retirements=count,mode_share=count/modes[mode]['instruction_executions'])
                       for pc,count in counts.most_common(30)]for mode,counts in hot.items()}
        selected={(mode,row['physical']):row for mode,items in hottest.items()for row in items}
        successors={key:[]for key in selected}
        for (mode,pc,to_mode,to_pc),count in self.edges.items():
            if(mode,pc)in successors:successors[mode,pc].append(dict(mode=to_mode,physical=to_pc,count=count))
        for key,row in selected.items():row['successors']=sorted(successors[key],key=lambda v:-v['count'])[:6]
        return dict(retired=self.retired,by_mode=modes,pages=pages,
            address_hotspots=dict(top30_by_mode=hottest,executed_sources=details,
                io_replies=[dict(mode=k[0],physical=k[1],direction=k[2],port=k[3],width=k[4],value=k[5],count=v)for k,v in self.ports.items()],
                retirement_edges=sum(self.edges.values()),
                qualification='Successful retirements per physical instruction start,actual CS:EIP/source versions and observed successor edges. Register/selector/base samples are the first68 raw architectural bytes sampled at powers of two;they are not a whole-boot trace. IO replies count successful guest instructions,not host BIOS traffic or fault attempts. No loop/wait cause is inferred from frequency alone. Missing source details in older callers are not zero counts.'),
            qualification='Actual successful instruction retirements,physical source bytes;fault attempts/redecode retries excluded. Reexecutions are page uses after its first use in that mode. Distinct addresses are physical start addresses,not decoded versions. Writes count actual native store transactions/bytes after the page has executed in that mode,including firmware and page-table effects;one store may affect multiple mode rows. Discards are published physical mappings removed/replaced after execution,not a simulated cache. Unmapped provider fills are excluded. Cross-page instructions use both pages but have one instruction start. No translation/cache implementation or native speed claim.')
