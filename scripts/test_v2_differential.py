import argparse,gzip,hashlib,json,struct,subprocess

from test_v2_core import architecture,owned_firmware,system_readback,paging_readback,literal

SIZE=8388608

def msd_input_complete(runs):
    return all(runs.get(v,{}).get('MSD_input',{}).get('processor_report')and
               runs[v]['MSD_input'].get('stage')==6 for v in('v1','v2'))

def logical_view(physical,state,tlb):
    """Read-only full8MiB view; unmapped pages have an explicit validity mask.

    Never executes a walk, mutates A/D or substitutes memory during execution.
    Cached translations override current entries, including stale entries.
    """
    bus=lambda p:p if state['A20'] else p&~0x100000
    out=bytearray(SIZE);valid=bytearray(256)
    cached={e['linear_page']:e['physical_page']for e in tlb}
    def entry(p):
        p=bus(p)
        return int.from_bytes(physical[p:p+4],'little')if 0<=p<=SIZE-4 else 0
    for page in range(2048):
        if not state['cr0']&0x80000000:p=bus(page*4096)
        elif page in cached:p=bus(cached[page]*4096)
        else:
            pde=entry((state['cr3']&0xfffff000)+4*(page>>10))
            if not pde&1:continue
            pte=entry((pde&0xfffff000)+4*(page&1023))
            if not pte&1:continue
            p=bus(pte&0xfffff000)
        if not 0<=p<=SIZE-4096:continue
        out[page*4096:(page+1)*4096]=physical[p:p+4096]
        valid[page//8]|=1<<(page%8)
    return bytes(out),bytes(valid)

def snapshot_v2(u,m,blob,cold,read_backing):
    data=0x10100+m['data_file_offset'];read=lambda at,n:bytes(u.mem_read(data+at,n))
    state=architecture(read(m['arch'],142));raw=read_backing();assert len(raw)==SIZE
    physical=bytearray(cold);valid=read(m['valid'],256)
    for p in range(2048):
        if valid[p//8]&(1<<(p%8)):physical[p*4096:(p+1)*4096]=raw[p*4096:(p+1)*4096]
    first=int.from_bytes(read(m['first_frame'],2),'little');count=int.from_bytes(read(m['frame_count'],2),'little')
    for slot,p in enumerate(struct.unpack('<'+'H'*count,read(m['tags'],count*2))):
        if p!=65535:physical[p*4096:(p+1)*4096]=u.mem_read((first+slot*256)*16,4096)
    physical[0xa0000:0xc0000]=u.mem_read(0xa0000,0x20000)
    # UI cells are host presentation, not guest RAM. Use actual saved cells;
    # never call restore or write the executing machine from the observer.
    if blob.count(b'V2HB0001')==1:
        hb=struct.unpack_from('<6H',blob,blob.index(b'V2HB0001')+8)
        if read(hb[3],1)[0]:physical[0xb8000+116:0xb8000+160]=read(hb[4],44)
    pg=paging_readback(blob,read)
    return state,system_readback(blob,read),bytes(physical),raw,pg['TLB']if pg else[]
