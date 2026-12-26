"""Explicit functional mode3 VGA port fixture,not a native card/timing proof.

MISC67 and the initial GC0F read0 were observed by the owned native275 query.
Other conventional mode3 register values remain DECLARED fixture inputs,not
a measurement of a physical card. Writes change subsequent defined reads.
Planar memory stays closed for frozen callers. Explicit planar=True enables
the selected86Box6 standard256KiB plane/latch backend (vid_svga.c decode,
read_common/write_common),with declared zero initial non-text VRAM. Text
presentation imports/exports the existing outer BIOS image at transitions.
Unsupported ports still stop. This is not a renderer/native-card proof;
the product always uses the actual native card.
"""
from v2_video_fixture import mode3_status,retired_ns


# The selected 86Box IBM VGA decodes the CRTC index, CRTC data and
# status/feature ports in each CRT range. Other byte cycles reach the
# standard VGA switch's default. The 3C0h bank has two unclaimed bytes.
ABSENT_VGA_BYTE_PORTS = frozenset(
    start + offset
    for start in (0x3b0, 0x3d0)
    for offset in range(16)
    if offset not in (4, 5, 10)
) | frozenset((0x3cb, 0x3cd))


def ibm_vga_options(raw):
    """Explicit pinned test-setup profile;NOT product card selection."""
    import hashlib
    assert len(raw)==32768 and hashlib.sha256(raw).hexdigest()=='51b49761f72780a696c36f3d2e74a8168c1c99b865070f7f90b8e621a8b5ae17'
    device=VgaPorts();bda=bytearray(40);bda[0]=24;bda[1]=16;bda[5]=0x11;bda[36:40]=bytes.fromhex('c60500c0')
    return dict(host_video_device=device,host_video_rom=raw[8192:],host_video_entry=(0xc000,0x6e1),host_video_vectors={0x6d:(0xc000,0x6e4),0x42:(0xf000,0xf065),0x43:(0xc000,0x378d),0x1f:(0xc000,0x3b8d)},host_video_bda=bytes(bda))


class VgaPorts:
    def aperture_snapshot(self,machine):
        """Read-only CURRENT device view,not Unicorn's stale CPU bus bytes.

        A copied latch bank/counters receive hypothetical reads;the executing
        card's latches,VRAM,registers and counters are never touched. Ordinary
        selected text memory retains the fixture's authoritative flat view.
        """
        import copy
        shadow=copy.copy(self);shadow.latch=bytearray(self.latch)
        low,high=self.aperture_range();out=bytearray(b'\xff'*131072)
        if not self.planar:raise RuntimeError('No planar aperture snapshot backend')
        for address in range(low,high):
            if address<0xb8000 or self.gc[6]&1:out[address-0xa0000]=shadow.memory_read(address)
            else:out[address-0xa0000]=machine.mem_read(address,1)[0]
        return bytes(out)

    def __init__(self, *, clock_ns=None, planar=False):
        # Explicit callers can share the PIT's elapsed time. The old default
        # is retained for frozen workloads; it is not a physical VGA clock.
        assert clock_ns is None or callable(clock_ns)
        self.clock_ns=clock_ns
        self.misc=0x67;self.feature=0;self.seq_index=0;self.gc_index=0;self.crt_index=0
        self.seq=[3,0,3,0,2]+[0]*11;self.gc=[0,0,0,0,0,0x10,0x0e,0,0xff]+[0]*7
        self.crt=[0]*32;self.attr=[0]*32;self.attr_index=0x20;self.attr_data=False
        self.dac=bytearray(768);self.dac_addr=0;self.dac_pos=0;self.dac_state=0;self.dac_rgb=[0]*3;self.dac_mask=255
        self.retired=lambda:0;self.events=[]
        # Opt-in selected IBM-VGA memory backend. Zero power-on VRAM is a
        # declared fixture input,not a dump/certification of the native card.
        self.planar=planar;self.vram=bytearray(262144)if planar else None
        self.latch=bytearray(4);self.planar_reads=0;self.planar_writes=0
        self._text_live=True
        self.access_observer=None       # optional read-only census,never a device reply
        self.snapshot_ready=lambda:True

    def install(self,u,m,data):
        from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
        self.retired=lambda:int.from_bytes(u.mem_read(data+m['arch']+136,4),'little')
        pending=set();after_write=[None]
        self.snapshot_ready=lambda:not pending and after_write[0] is None
        def finish_unselected_write(machine,pc,length,unused):
            # Unicorn's memory hook precedes its write. Restore ONLY absent
            # adapter bytes at the next native instruction,not guest RAM or
            # the selected aperture. No permanent per-instruction observer.
            for address in pending:machine.mem_write(address,b'\xff')
            pending.clear();machine.hook_del(after_write[0]);after_write[0]=None
        def memory(machine,access,address,size,value,unused):
            if self.access_observer is not None:
                self.access_observer('MEM_WRITE'if access==UC_MEM_WRITE else'MEM_READ',address,size,value if access==UC_MEM_WRITE else None)
            low,high=self.aperture_range()
            card_bytes=range(max(address,low),min(address+size,high))
            # Ordinary text aperture remains the existing byte-addressed model.
            # A000 font/graphics memory needs a planar device,not flat RAM.
            if card_bytes and(card_bytes.start<0xb8000 or self.gc[6]&1):
                if not self.planar:
                    raise TimeoutError(f'VGA fixture frontier: planar aperture {address:05X}/{size},GC5={self.gc[5]:02X},GC6={self.gc[6]:02X};no modeled effect')
                if self._text_live:
                    # The existing outer text BIOS writes through its flat
                    # text presentation. Import that actual image at the
                    # transition,using the selected card's odd/even layout.
                    text=bytes(machine.mem_read(0xb8000,32768))
                    for i,b in enumerate(text):self.vram[((i&~1)<<2)|(i&1)]=b
                    self._text_live=False
                for i in range(size):
                    at=address+i
                    if access==UC_MEM_WRITE:self.memory_write(at,(value>>(8*i))&255)
                    else:machine.mem_write(at,bytes([self.memory_read(at)]))
                # Native store happens after this callback. On a later read
                # the selected plane replaces its CPU-visible bus byte.
                return
            if self.planar and self._text_live is False and card_bytes:
                text=bytes(self.vram[((i&~1)<<2)|(i&1)]for i in range(32768))
                machine.mem_write(0xb8000,text);self._text_live=True
            absent=[at for at in range(max(address,0xa0000),min(address+size,0xc0000))if not low<=at<high]
            for at in absent:machine.mem_write(at,b'\xff')
            if absent and access==UC_MEM_WRITE:
                pending.update(absent)
                if after_write[0]is None:after_write[0]=machine.hook_add(UC_HOOK_CODE,finish_unselected_write)
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory,begin=0xa0000,end=0xbffff)

    def memory_read(self,address):
        """Selected86Box6 svga_decode_addr/read_common,standard256KiB VGA.

        No accelerator banks/extensions. Reads load all four latches before
        read-map selection or colour compare;writes never reload latches.
        """
        assert self.planar
        low,high=self.aperture_range()
        if not low<=address<high:return 255
        at=address-low;lat=at<<2;plane=self.gc[4]&3
        self.latch[:]=self.vram[lat:lat+4]if lat<262144 else b'\xff'*4
        if self.seq[4]&8:
            plane=at&3;at=((at&0xfffc)<<2)|((at&0x30000)>>14)|(at&~0x3ffff)
        elif self.gc[5]&0x10:plane=(plane&2)|(at&1);at=(at&~1)<<2
        else:at<<=2
        self.planar_reads+=1
        if at>=262144:return 255
        if self.gc[5]&8:
            result=255
            for p in range(4):
                if self.gc[7]&(1<<p):result&=self.latch[p]^(0 if self.gc[2]&(1<<p)else 255)
            return result
        return self.vram[at|plane]

    def memory_write(self,address,value):
        """Selected86Box6 standard VGA write modes0..3 and plane masks."""
        assert self.planar and 0<=value<=255
        low,high=self.aperture_range()
        if not low<=address<high:return
        at=address-low;planes=self.seq[2]&15
        if self.seq[4]&8:
            planes=1<<(at&3);at=((at&0xfffc)<<2)|((at&0x30000)>>14)|(at&~0x3ffff)
        elif not self.seq[4]&4:planes&=5<<(at&1);at=(at&~1)<<2
        else:at<<=2
        self.planar_writes+=1
        if at>=262144:return
        mode=self.gc[5]&3;count=self.gc[3]&7
        rotated=((value>>count)|(value<<(8-count)))&255
        mask=self.gc[8]&(rotated if mode==3 else 255)
        for p in range(4):
            if not planes&(1<<p):continue
            old=self.latch[p]
            if mode==1:self.vram[at|p]=old;continue
            if mode==2:source=255 if value&(1<<p)else 0
            elif mode==3 or self.gc[1]&(1<<p):source=255 if self.gc[0]&(1<<p)else 0
            else:source=rotated
            op=self.gc[3]&0x18
            if op==8:source&=old
            elif op==16:source|=old
            elif op==24:source^=old
            self.vram[at|p]=(source&mask)|(old&(~mask&255))

    def aperture_range(self):
        # Selected single IBM-VGA profile,no MDA or other adapter responding
        # outside this decode. 86Box6 svga_out GC6/memory map implements these
        # windows;unmapped memory readsFF and discards writes in mem.c.
        return((0xa0000,0xc0000),(0xa0000,0xb0000),(0xb0000,0xb8000),(0xb8000,0xc0000))[(self.gc[6]>>2)&3]

    def fail(self,port,size):
        raise TimeoutError(f'VGA fixture frontier: unmodeled port {port:04X}/{size};no invented reply/effect')

    def read(self,port,size):
        if size!=1:return self.fail(port,size)
        active=0x3d4 if self.misc&1 else 0x3b4
        if port==0x3c2:
            # Selected connected-monitor 86Box6 profile,svga_in case3C2:
            # DAC entry0 sum threshold0x4E. NOT a generic physical VGA oracle.
            value=0 if sum(self.dac[:3])>=0x4e else 0x10
        elif port==0x3cc:value=self.misc
        elif port==0x3c3:value=1 # selected VGA only,no8514/XGA
        elif port==0x3c6:value=self.dac_mask
        elif port==0x3c4:value=self.seq_index
        elif port==0x3ce:value=self.gc_index
        elif port==active:value=self.crt_index
        elif port in(0x3b4,0x3b5,0x3ba,0x3d4,0x3d5,0x3da)and port not in(active,active+1,active+6):value=255
        elif port==0x3c5:value=self.seq[self.seq_index&15]
        elif port==0x3cf and self.gc_index not in range(0xf8,0xfc):value=self.gc[self.gc_index&15]
        elif port==active+1:value=255 if self.crt_index&0x20 else self.crt[self.crt_index]
        elif port==active+6:
            now=retired_ns(self.retired())if self.clock_ns is None else self.clock_ns()
            assert type(now)is int and now>=0
            self.attr_data=False;value=mode3_status(now)
        elif port in ABSENT_VGA_BYTE_PORTS:value=255
        elif port==0x3c0:value=self.attr_index
        elif port==0x3c1 and self.attr_index&31<len(self.attr):value=self.attr[self.attr_index&31]
        elif port==0x3ca:value=self.feature
        elif port==0x3c7:value=self.dac_state
        elif port==0x3c8:value=self.dac_addr
        elif port==0x3c9:
            value=self.dac[((self.dac_addr-1)&255)*3+self.dac_pos];self.dac_pos+=1
            if self.dac_pos==3:self.dac_pos=0;self.dac_addr=(self.dac_addr+1)&255
        else:return self.fail(port,size)
        if len(self.events)<4096:self.events.append(['IN',port,value])
        if self.access_observer is not None:self.access_observer('IN',port,size,value)
        return value

    def write(self,port,size,value):
        if size!=1:return self.fail(port,size)
        active=0x3d4 if self.misc&1 else 0x3b4
        if port==0x3c2:self.misc=value
        elif port==0x3c3:pass # no companion accelerator to switch
        elif port==0x3c6:self.dac_mask=value
        elif port==0x3c4:self.seq_index=value
        elif port==0x3ce:self.gc_index=value
        elif port==active:self.crt_index=value&0x3f
        elif port==0x3c5:
            if self.seq_index<=15:self.seq[self.seq_index]=value
        elif port==0x3cf:self.gc[self.gc_index&15]=value
        elif port==active+1:
            # Exact selected86Box6 IBM-VGA profile:upper index half is absent;
            # CRTC11 protects0..6 andall of7 except its overflow bit4.
            index=self.crt_index
            if not index&0x20 and not(index<7 and self.crt[0x11]&0x80):
                if index==7 and self.crt[0x11]&0x80:value=(self.crt[7]&~0x10)|(value&0x10)
                self.crt[index]=value
        elif port==active+6:self.feature=value
        elif port in (0x3c1,0x3ca,0x3cc):pass # read-only on this card
        elif port in(0x3b4,0x3b5,0x3ba,0x3d4,0x3d5,0x3da):pass # inactive receiver
        elif port in ABSENT_VGA_BYTE_PORTS:pass
        elif port==0x3c0:
            if not self.attr_data:self.attr_index=value
            elif self.attr_index&31<len(self.attr):self.attr[self.attr_index&31]=value
            else:return self.fail(port,size)
            self.attr_data=not self.attr_data
        elif port in(0x3c7,0x3c8):self.dac_addr=(value+(port&1))&255;self.dac_pos=0;self.dac_state=port&3
        elif port==0x3c9:
            self.dac_rgb[self.dac_pos]=value&63;self.dac_pos+=1
            if self.dac_pos==3:
                self.dac[self.dac_addr*3:self.dac_addr*3+3]=bytes(self.dac_rgb);self.dac_pos=0;self.dac_addr=(self.dac_addr+1)&255
        else:return self.fail(port,size)
        if len(self.events)<4096:self.events.append(['OUT',port,value])
        if self.access_observer is not None:self.access_observer('OUT',port,size,value)
