"""Explicit synthetic outer INT33 driver for hosted frontend checks.

Events enter through the product's actual FAR callback. This models no guest
instruction, UART, PIC, or Windows driver and is not physical mouse evidence.
An optional input policy can offer a sample after the driver is ready.
The optional video-hook fixture models the documented1F/20 unhook/rehook API;
it never supplies a VGA reply or changes the guest's interrupt vectors.
"""
import struct
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *


class OuterMouse:
    snapshot_fields = (
        "events", "calls", "delivered", "callback", "x", "y", "buttons",
        "saved", "restored", "storage", "video_disabled",
    )

    def __init__(self, machine, events, retired, video_hook=False, driver_segment=0x9000):
        self.u=machine;self.retired=retired
        self.policy=events if callable(events) else None
        self.events=[] if self.policy is not None else list(events)
        for event in self.events:
            self._validate_event(event)
        assert [e[0]for e in self.events]==sorted(e[0]for e in self.events)
        self.calls=[];self.delivered=[];self.callback=(0,0);self.busy=False
        self.x=self.y=self.buttons=0;self.saved=False;self.restored=False
        self.payload=bytes((i*11+7)&255 for i in range(5000))
        self.storage=None
        # Reserved model driver memory, outside every owned DOS allocation.
        self.driver_segment = driver_segment
        machine.mem_write(0xcc,struct.pack('<HH',0,driver_segment))
        machine.mem_write(driver_segment * 16,b'\x90\xcf')
        self.video_hook=bool(video_hook);self.video_disabled=False
        if self.video_hook:
            self.video_original=bytes(machine.mem_read(0x40,4))
            assert self.video_original!=bytes(4),'Video-hook fixture needs a real underlying vector'
            machine.mem_write(0x40,struct.pack('<HH',0x80,driver_segment))

    def api(self):
        u=self.u
        ax,bx,cx,dx,es=[u.reg_read(r)for r in (UC_X86_REG_AX,UC_X86_REG_BX,UC_X86_REG_CX,UC_X86_REG_DX,UC_X86_REG_ES)]
        self.calls.append(ax)
        if ax==0x15:u.reg_write(UC_X86_REG_BX,len(self.payload))
        elif ax==0x16:
            assert not self.saved and bx==len(self.payload)
            self.storage=es*16+dx;u.mem_write(self.storage,self.payload);self.saved=True
        elif ax==0:
            assert self.saved
            self.x=self.y=self.buttons=0
            u.reg_write(UC_X86_REG_AX,65535);u.reg_write(UC_X86_REG_BX,2)
        elif ax==2:pass
        elif ax==0xb:
            u.reg_write(UC_X86_REG_CX,self.x);u.reg_write(UC_X86_REG_DX,self.y)
            self.x=self.y=0
        elif ax==3:
            u.reg_write(UC_X86_REG_BX,self.buttons)
            u.reg_write(UC_X86_REG_CX,320);u.reg_write(UC_X86_REG_DX,100)
        elif ax==0x14:
            old=self.callback;self.callback=(es,dx)if cx else (0,0)
            assert not cx or cx==0x1f
            u.reg_write(UC_X86_REG_CX,0);u.reg_write(UC_X86_REG_ES,old[0]);u.reg_write(UC_X86_REG_DX,old[1])
        elif ax==0x17:
            assert self.saved and not self.busy and self.callback==(0,0)
            assert bx==len(self.payload) and es*16+dx==self.storage
            assert bytes(u.mem_read(self.storage,len(self.payload)))==self.payload,'Opaque driver state overwritten by guest frame use'
            self.restored=True
        elif ax==0x1f and self.video_hook:
            assert self.saved and not self.video_disabled
            u.mem_write(0x40,self.video_original);self.video_disabled=True
        elif ax==0x20 and self.video_hook:
            assert self.video_disabled
            u.mem_write(0x40,struct.pack('<HH',0x80,self.driver_segment));self.video_disabled=False
        else:raise AssertionError(('Unsupported modeled outer INT33 API',hex(ax)))

    @staticmethod
    def _validate_event(event):
        assert len(event)==4 and all(type(value)is int for value in event)
        at,dx,dy,buttons=event
        assert at>=0 and -32768<=dx<=32767 and -32768<=dy<=32767 and 0<=buttons<=3

    def offer(self):
        u=self.u
        if self.policy is None and not self.events:return
        if self.busy or self.callback==(0,0) or not u.reg_read(UC_X86_REG_EFLAGS)&0x200:return
        count=self.retired()
        if self.policy is not None:
            sample=self.policy(u,count)
            if sample is None:return
            event=(count,*sample)
            self._validate_event(event)
        else:
            if count<self.events[0][0]:return
            event=self.events.pop(0)
        at,dx,dy,buttons=event
        old=self.buttons;self.buttons=buttons
        self.x=(self.x+dx)&65535;self.y=(self.y+dy)&65535
        cause=int(bool(dx or dy))
        for bit,down,up in ((1,2,4),(2,8,16)):
            if (old^buttons)&bit:cause|=down if buttons&bit else up
        # Native wrapper saves the interrupted host context and calls the
        # registered product callback. The wrapper itself restores it; Python
        # never restores virtual CPU state or writes a serial receive byte.
        code=bytearray(bytes.fromhex('9c505351525657551e06'))
        for opcode,value in ((0xb8,cause),(0xbb,buttons),(0xb9,320),(0xba,100),(0xbe,self.x),(0xbf,self.y)):
            code+=bytes([opcode])+struct.pack('<H',value)
        code+=b'\x9a'+struct.pack('<HH',self.callback[1],self.callback[0])
        code+=bytes.fromhex('071f5d5f5e5a595b589dcb')
        assert len(code)<=256
        start=self.driver_segment*16+0x100;end=start+len(code)-1
        u.mem_write(start,bytes(code))
        u.ctl_remove_cache(start,end+1) # this model-generated wrapper has new operands
        sp=(u.reg_read(UC_X86_REG_SP)-4)&65535
        u.mem_write(u.reg_read(UC_X86_REG_SS)*16+sp,struct.pack('<HH',u.reg_read(UC_X86_REG_IP),u.reg_read(UC_X86_REG_CS)))
        u.reg_write(UC_X86_REG_SP,sp);self.busy=True
        def finished(machine,address,size,unused):
            self.busy=False;machine.hook_del(hook)
        hook=u.hook_add(UC_HOOK_CODE,finished,begin=end,end=end)
        u.reg_write(UC_X86_REG_CS,self.driver_segment);u.reg_write(UC_X86_REG_IP,0x100)
        self.delivered.append(dict(requested_at=at,offered_at=count,dx=dx,dy=dy,buttons=buttons))

    def result(self):
        result=dict(scope=__doc__,calls=self.calls,events=self.delivered,remaining=self.events,
                    callback_registered=self.callback!=(0,0),callback_active=self.busy,
                    state_saved=self.saved,state_restored=self.restored)
        if self.video_hook:result.update(video_hook=True,video_disabled=self.video_disabled,
            underlying_video_vector=struct.unpack('<HH',self.video_original))
        return result

    def snapshot_identity(self):
        identity = dict(events=[list(event) for event in self.events],
                        dynamic=self.policy is not None, video_hook=self.video_hook)
        if self.driver_segment != 0x9000:
            identity['driver_segment'] = self.driver_segment
        return identity

    def snapshot_state(self):
        assert not self.busy
        return {name: getattr(self, name) for name in self.snapshot_fields}

    def restore_state(self, state):
        assert not self.busy and set(state) == set(self.snapshot_fields)
        for event in state["events"]:
            self._validate_event(event)
        for name in self.snapshot_fields:
            setattr(self, name, state[name])
