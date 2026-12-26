"""Literal lifetime accounting,alias/mode/write/crossing/retirement controls."""
from v2_code_lifetime import CodePageCensus


def main():
    c=CodePageCensus();c.map_page(3,0x2001);c.map_page(4,0x2101)
    c.begin('a','real',(0x3001,0x3002));c.begin('a','real',(0x3001,0x3002));c.retire()
    c.begin('a','real',(0x3001,0x3002));c.retire()
    c.begin('b','V86',(0x3001,));c.retire()  # Same physical source,another mode.
    c.begin('cross','PM32-CPL0',(0x3fff,0x4000));c.retire()
    c.write(0x2100f,2,'PM32-CPL0')
    c.write(0x23000,4,'real')  # No owner;provider fill must not count.
    c.map_page(3,0);c.write(0x20011,1,'real')  # Evicted,no owner.
    c.map_page(9,0x2001);c.write(0x20011,2,'real')  # Reused frame,not old code.
    c.map_page(4,0x2101)  # Same mapping is not a discard.
    r=c.report();assert r['retired']==4
    rows={(v['mode'],v['physical_page']):v for v in r['pages']}
    a=rows['real',3]
    assert (a['executions'],a['reexecutions'],a['writes'],a['write_bytes'],a['discards'])==(2,1,1,1,1)
    assert a['average_executions_per_distinct_instruction']==2
    assert rows['V86',3]['writes']==1 and rows['V86',3]['discards']==1
    assert rows['PM32-CPL0',4]['instruction_executions']==0
    assert r['by_mode']['PM32-CPL0']['instruction_executions']==1
    assert r['by_mode']['PM32-CPL0']['distinct_pages']==2
    assert rows['PM32-CPL0',4]['writes']==1 and rows['PM32-CPL0',4]['discards']==0
    try:c.retire()
    except AssertionError:pass
    else:raise AssertionError('Duplicate retirement accepted')
    # A nonretiring failed attempt does not create an executed code page.
    c.begin('fault','V86',(0x8000,));assert len(c.report()['pages'])==4
    h=CodePageCensus()
    for key,mode,pc,cs,ip,raw,form in (
        ('a','real',0x3001,0x300,1,b'\x90','nop'),
        ('b','real',0x3001,0x200,0x1001,b'\x90','nop'),
        ('c','V86',0x3001,0x300,1,b'\x90','nop'),
        ('d','real',0x3fff,0x300,0xfff,b'\x31\xc0','xor ax,ax')):
        h.begin(key,mode,(pc,pc+1)if len(raw)==2 else(pc,),source=(cs,ip,raw,form),register_sample=bytes(68));h.retire()
        if key=='a':h.io_event('IN',0x3da,1,8)
    h.begin('fault','real',(0x3001,),source=(0x300,1,b'\xcc','int3'))
    a=h.report()['address_hotspots'];assert a['top30_by_mode']['real'][0]==dict(physical=0x3001,retirements=2,mode_share=2/3,
        successors=[dict(mode='real',physical=0x3001,count=1),dict(mode='V86',physical=0x3001,count=1)])
    assert a['top30_by_mode']['V86'][0]['retirements']==1
    assert sum(v['retirements']for v in a['executed_sources'])==4
    assert not any(v['form']=='int3'for v in a['executed_sources'])
    assert a['retirement_edges']==3
    assert a['io_replies']==[dict(mode='real',physical=0x3001,direction='IN',port=0x3da,width=1,value=8,count=1)]
    assert all(v['register_segment_sample_hex']=='00'*68 for v in a['executed_sources'])
    print('PASS code lifetime:retry,mode alias,cross-page,actual writes,eviction,refill,duplicate/fault controls')


if __name__=='__main__':main()
