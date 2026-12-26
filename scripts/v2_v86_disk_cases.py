"""Cold guest monitor -> IRETD -> owned disk stub -> IRET literal oracles."""
import struct
from v2_v86_interrupt_cases import make
from v2_v86_execution_cases import BASE

STUB=bytes.fromhex('cdf35589e5509c5883e00136836606fe36094606585dcf')
DATA=bytes((i*37+11)&255 for i in range(512))


def cases(build,out,literal,nt=False,fixed_drive=False):
    vf=0x27002 if nt else 0x23002
    rows=[]
    for name,cross,shadow in [('identity',False,False),('noncontiguous',True,False),('shadow',False,True)]+[(n,False,False)for n in ('seek','read','short','readonly')]:
        failed=name in ('seek','read','short','readonly')
        regs=BASE.copy();regs[:5]=[0xaabb0201,0x11220002,0x55660080 if fixed_drive else 0x55660000,0x99aa1ff0 if cross else 0x99aa0800,0x12346000]
        entries={0xa004:7,0xa008:0x30007,0xa014:0x5007,0xa3fc:0x5007 if shadow else 0xff007}
        if name=='readonly':entries[0xa000]=5
        prep=['push ds','mov ax,0f000h','mov ds,ax','mov si,0fe00h','xor ax,ax','mov es,ax','mov di,5e00h','mov cx,23','rep movsb','pop ds']if shadow else[]
        handler=['mov dword [ss:esp],0fe00h','mov dword [ss:esp+4],0f000h','iretd']
        item=make('disk-'+('NT-'if nt else'')+name,build,out,literal,pg=True,vector=0x13,flags=vf,initial_regs=regs,regs=regs,
                  selectors=[0]*6,insn='9c0e680705cd13',after='90',handler=handler,entries=entries,prep_extra=prep)
        n,code,e,changes,extra,m=item
        e=literal(regs.copy(),ip=0x508,flags=vf,retired=m['entry_retired']+20)
        e['registers'][0]=0xaabb0001
        e.update(CPL=3,cr0=0x80000011,cr3=0x9000,tables=[[47,0x7dc8],[0x10f,0x3000]])
        # Actual kernel modifies its saved EIP/CS, retains all nine DWORD slots.
        for i,v in enumerate(struct.pack('<9I',0xfe00,0xf000,vf,0x12345ffa,0,0,0,0,0)):
            changes[0x30fdc+i]=bytes([v])
        # Three genuine VM word pushes, then the stub's own temporary words.
        frame_words=[(0x5ffa,0x507),(0x5ffc,0),(0x5ffe,vf&65535)]+([]if failed else[(0x5ff8,0x5678),(0x5ff6,1),(0x5ff4,vf&65535)])
        for at,v in frame_words:
            changes[at]=struct.pack('<H',v)
        if shadow:changes[0x5e00]=STUB
        start=regs[3]&65535
        for i,v in enumerate(b''if failed else DATA):
            la=start+i;pa=la if not cross else((la&4095)if la<0x2000 else 0x30000|(la&4095))
            changes[pa]=bytes([v])
        all_entries={0x9000:0xa007,0xa000:7,0xa00c:0x3003,0xa010:0x4003,0xa014:0x5007,0xa018:0x30003,0xa01c:0x7003,0xa040:0x10003}|entries
        used={0,3,4,5,6,7,16,255}|({1,2}if cross else set())
        dirty={5,6,7}|({1,2}if cross else{0})
        if name=='readonly':dirty.discard(0)
        for at,v in all_entries.items():
            page=(at-0xa000)//4
            changes[at]=struct.pack('<I',v|(0x20 if at==0x9000 or page in used else 0)|(0x40 if page in dirty else 0))
        m.update(stop=2,expected=e,TR=[24,0x10000,511,139,0,1],literal_only='The nonidentity buffer exceeds the retained v1 firmware profile; full literal CPU/RAM only,not GateA equality.'if cross else None)
        if failed:
            e=literal(regs.copy(),ip=0xfe00,flags=vf,retired=m['entry_retired']+7)
            e.update(CPL=3,cr0=0x80000011,cr3=0x9000,tables=[[47,0x7dc8],[0x10f,0x3000]])
            e['segments'][1]=0xf000;e['bases'][1]=0xf0000;e['registers'][4]-=6
            m.update(expected=e,stop=2 if name=='readonly'else 3,native_error=0 if name=='readonly'else(0xff02 if name=='short'else 5),page_reason=6 if name=='readonly'else 0,
                     disk_failure=None if name=='readonly'else name,literal_only='Literal native source failure or explicitly undelivered user-page frontier; full CPU/RAM/queued-IRQ oracle,not guest PF or matched v1 provider timing.',pending=(1,),devices='010000')
            m['input_expected']=[]if name=='readonly'else[dict(operation='seek',position=512)]
            if name in ('read','short'):m['input_expected'].append(dict(operation='read',position=512,requested=512,actual_native_buffer_bytes=77 if name=='read'else 511,error=5 if name=='read'else 0))
        if nt:m['literal_only']='Independent NT-data virtual-firmware CPU/RAM profile; no matched v1 protected device admission claimed.'
        if name!='shadow':
            # Eight-frame fixture: page7 spills before gate descriptorA stores,
            # page0 before disk input. Later resident changes are not those
            # earlier scratch writes. Keep both full independent byte domains.
            m.update(backing_spill_bytes={0x7ded:0x9a,0x7df5:0x92},backing_spill_zero_ranges=[(0xff0,16)if cross else(0x800,512)])
        else:
            # Shadow preparation dirties page5 before PE entry. Its early
            # spill has the caller frame but not later stub PUSH residues;
            # page7 was spilled before initial PE/SS/LTR accessed/busy stores.
            m.update(backing_spill_bytes={0x7dd5:0x9a,0x7ddd:0x92,0x7de5:0x89,0x7ded:0x9a,0x7df5:0x92},backing_spill_zero_ranges=[(0x800,512),(0x5ff4,6)])
        rows.append((n,code,e,changes,{512:DATA},m))
    rows.append(make('disk-ordinary-INTF3',build,out,literal,pg=True,vector=0xf3,idt_limit=0x7ff))
    return rows
