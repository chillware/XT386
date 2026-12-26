from cycles8088 import Cycle8088Profiler,decode_cost

def price_trace(trace,next_pc,rep_cx=None):
    total=0;i=0
    while i<len(trace):
        pc,raw=trace[i]
        model=decode_cost(raw,pc);assert model is not None,(pc,raw.hex())
        low,high,kind,rate,info=model;assert low==high
        total+=low
        if kind=='branch':
            following=trace[i+1][0]if i+1<len(trace)else next_pc
            total+=info[0]if following==pc+info[1]else rate
        elif kind=='rep':
            assert rep_cx is not None and len(rep_cx)==len(trace),(pc,'REP needs actual per-start CX')
            end=i+1
            while end<len(trace)and trace[end][0]==pc:end+=1
            counts=rep_cx[i:end]
            assert counts==list(range(counts[0],-1,-1)),(pc,counts,'Incomplete or interrupted REP trace')
            total+=counts[0]*rate;i=end;continue
        else:assert kind is None,(pc,kind)
        i+=1
    return total
