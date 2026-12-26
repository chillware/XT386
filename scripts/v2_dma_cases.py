"""Independent literal cold DMA programming oracles, not a transfer model.
Intel8237A231466-005 pp7..11; IBM5170SEP85 pp1-9..11.
"""
import struct


def reset_image():
    b=bytearray(100);b[39]=b[81]=15
    return b


def cases(literal):
    result=[]
    base=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x77887c00,0x12345678,0xabcdef01,0x88776655]
    def begin():
        return ['fa']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex() for i,v in enumerate(base)]+['68d70c','9d']
    def add(name,ops,ax,dx,state,values=b''):
        ins=begin()+ops+['f4'];code=bytes.fromhex(''.join(ins));r=base.copy();r[0]=0xaabbcc00|ax;r[2]=0x55660000|dx
        changes={0x7bfe:bytes.fromhex('d70c')}
        if values:changes[0x2fff]=values
        result.append(('DMA-'+name,code.hex(),literal(r,flags=0xcd7,ip=0x7c00+len(code),retired=len(ins)),changes,{},bytes(state).hex()))
    # Every address/count register, both controllers. Base and current bytes
    # have independent literal expectations; reads expose current only.
    for controller in range(2):
        for reg in range(8):
            port=reg if controller==0 else 0xc0+2*reg
            lo=0x31+reg;hi=0xa0+controller*8+reg;state=reset_image();off=42*controller+2*reg
            state[off:off+2]=state[off+16:off+18]=bytes([lo,hi])
            ops=[f'ba{port:02x}00',f'b0{lo:02x}','ee',f'b0{hi:02x}','ee','ec','a2ff2f','ec','a20030']
            add(f'pair-{controller}-{reg}',ops,hi,port,state,bytes([lo,hi]))
    for controller in range(2):
        def port(reg):return reg if controller==0 else 0xc0+2*reg
        def out(reg,value):return [f'ba{port(reg):02x}00',f'b0{value:02x}','ee']
        state=reset_image();off=42*controller
        # Shared read/write flip-flop across registers, including mixed reads.
        state[off]=state[off+16]=0x12;state[off+3]=state[off+19]=0xab
        ops=out(0,0x12)+out(1,0xab)+[f'ba{port(0):02x}00','ec','a2ff2f',f'ba{port(1):02x}00','ec','a20030']
        add(f'shared-pointer-{controller}',ops,0xab,port(1),state,b'\x12\xab')
        # MasterClear preserves programmed pairs, modes and page latches.
        state=reset_image();state[off:off+2]=state[off+16:off+18]=b'\x34\x12';state[off+34]=0x16;state[91]=0x55
        ops=out(0,0x34)+out(0,0x12)+out(11,0x5a)+['b055','e687']+out(8,0xfe)+out(15,0)+out(0,0x34)+out(13,0xff)+[f'ba{port(0):02x}00','ec','a2ff2f','ec','a20030',f'ba{port(13):02x}00','ec','a20130']
        add(f'master-clear-{controller}',ops,0,port(13),state,b'\x34\x12\0')
        state=reset_image();state[off+39]=0xa;state[off+36]=0xfe
        ops=out(14,0xff)+out(10,5)+out(10,7)+out(10,4)+out(10,0)+out(8,0xfe)
        add(f'mask-command-{controller}',ops,0xfe,port(8),state)
        state=reset_image();state[off+39]=5;state[off+32:off+36]=bytes([0,0x15,0x2a,0x3a])
        ops=out(15,0xf5)+sum((out(11,v) for v in (0,0x55,0xaa,0xeb)),[])+out(9,3)+[f'ba{port(8):02x}00','ec','a2ff2f','ec','a20030',f'ba{port(13):02x}00','ec','a20130']
        add(f'modes-status-temp-{controller}',ops,0,port(13),state,b'\0\0\0')
    state=reset_image();ops=[];values=[]
    for i,port in enumerate((0x87,0x83,0x81,0x82,0x8b,0x89,0x8a,0x8f)):
        value=0x80+i;state[84+(port&15)]=value
        ops += [f'b0{value:02x}',f'e6{port:02x}',f'66e4{port:02x}','a2'+struct.pack('<H',0x2fff+i).hex()];values.append(value)
    add('all-pages',ops,0x87,0x7788,state,bytes(values))
    # BIOS Test 2 uses non-channel latches at 84h, 85h and 86h as scratch.
    state=reset_image();ops=[];values=[]
    for index in range(16):
        port=0x80+index
        value=0xd0^index
        state[84+index]=value
        ops.extend((f'b0{value:02x}',f'e6{port:02x}'))
        values.append(value)
    for index in range(16):
        port=0x80+index
        ops.extend((f'ba{port:02x}00','ec','a2'+struct.pack('<H',0x2fff+index).hex()))
    add('AT-page-mapper',ops,values[-1],0x8f,state,bytes(values))
    state=reset_image();state[0]=state[16]=0x12;state[4]=state[20]=0x34;state[42]=state[42+16]=0x34;state[42+1]=state[42+17]=0x56
    ops=['b012','e600','b034','e6c0','b056','e6c0','e60c','b034','e602','e4d0']
    state[41]=1
    add('independent-controllers-clear-pointer',ops,0,0x7788,state)
    return result


def boundaries(literal):
    """Literal pre-effect frontiers. No injection of TC/request progress."""
    result=[]
    for name,port,bad,al in [('alias',0x187,'ec',0x5a),('odd-DMA2',0xc1,'ec',0x5a),('unmodeled-page-mirror',0x90,'ec',0x5a),('control-read',9,'ec',0x5a),('clear-pointer-read',12,'ec',0x5a),('wide-read',0,'ed',0x5a),('wide-write',0,'ef',0x5a),('dword-read',0,'66ed',0x5a),('memory-to-memory',8,'ee',1),('software-request',9,'ee',4),('invalid-mode',11,'ee',0x0c)]:
        ins=['fa','66b8'+struct.pack('<I',0xaabbcc00|al).hex(),'66ba'+struct.pack('<I',0x11220000|port).hex()]
        code=bytes.fromhex(''.join(ins)+bad+'f4')
        e=literal([0xaabbcc00|al,0,0x11220000|port,0,0x7c00,0,0,0],ip=0x7c00+sum(len(bytes.fromhex(s)) for s in ins),retired=3)
        result.append(('DMA-frontier-'+name,code,e,bad,reset_image().hex()))
    # Earlier committed programming survives a later excluded transfer request.
    ins=['fa','b05a','e687','b004','e609']
    code=bytes.fromhex(''.join(ins)+'f4');state=reset_image();state[91]=0x5a
    result.append(('DMA-frontier-prior-page-retained',code,literal([4,0,0,0,0x7c00,0,0,0],ip=0x7c07,retired=4),'e609',state.hex()))
    code=bytes.fromhex('fa68d70d9de487f4')
    e=literal(flags=0xdd7,ip=0x7c05,retired=3)
    result.append(('DMA-frontier-TF',code,e,'',reset_image().hex()))
    return result


def protected_cases(literal,build,out):
    rows=[]
    for wide in (False,True):
        head=bytes.fromhex('fa0f0116007d66b8110000000f22c0ea147c0800')
        tail=bytes.fromhex((''if wide else'66')+'b88012addeb055e687b000e487f4')
        raw=bytearray(510);raw[:len(head+tail)]=head+tail
        struct.pack_into('<HI',raw,0x100,0x17,0x7d08);raw[0x110:0x118]=bytes([255,255,0,0,0,0x9a,0x40 if wide else 0,0])
        e=literal([0xdead1255,0,0,0,0x7c00,0,0,0],ip=0x7c00+len(head+tail),retired=11)
        e.update(cr0=0x11,tables=[[0x17,0x7d08],[0x3ff,0]]);e['segments'][1]=8;e['attributes'][1]=0x41 if wide else 1
        state=reset_image();state[91]=0x55
        rows.append(('DMA-PE'+str(32 if wide else 16),raw.hex(),e,{0x7d15:b'\x9b'},{},state.hex()))
        # Exercise the delay loop from the same privilege and both CS sizes.
        tail=bytes.fromhex(('66' if wide else '')+'b90300b05ce684e484e2fcf4')
        raw[:0x100]=bytes(0x100)
        raw[:len(head+tail)]=head+tail
        e=literal([0x5c,0,0,0,0x7c00,0,0,0],ip=0x7c00+len(head+tail),retired=15)
        e.update(cr0=0x11,tables=[[0x17,0x7d08],[0x3ff,0]]);e['segments'][1]=8;e['attributes'][1]=0x41 if wide else 1
        state=reset_image();state[88]=0x5c
        rows.append(('DMA-PE'+str(32 if wide else 16)+'-84-delay',raw.hex(),e,{0x7d15:b'\x9b'},{},state.hex()))
    # Guest-built present PG mapping, repeated CR3 load, A20 disable/enable and
    # PE/PG return retain the device latch. No hidden-cache injection.
    prep=['cli','mov al,0a5h','out 87h,al','mov dword [9000h],0a003h','mov dword [0a01ch],7003h','lgdt [7da0h]','mov eax,9000h','mov cr3,eax','mov eax,80000011h','mov cr0,eax','jmp dword 8:7c80h']
    body=['mov eax,9000h','mov cr3,eax','mov al,0','out 92h,al','mov al,2','out 92h,al','mov eax,11h','mov cr0,eax','mov al,0','in al,87h','jmp stop']
    text='bits 16\norg 7c00h\n'+'\n'.join(prep)+'\ntimes 80h-($-$$) db 90h\nbits 32\n'+'\n'.join(body)+"""
times 0f0h-($-$$) db 90h
stop: hlt
times 180h-($-$$) db 0
dq 0
db 0ffh,0ffh,0,0,0,09ah,040h,0
times 1a0h-($-$$) db 0
dw 17h
dd 7d80h
times 510-($-$$) db 0
dw 0aa55h
"""
    asm=out/'dma-paged.asm';target=out/'dma-paged.sector';asm.write_text(text);build(asm,target);raw=target.read_bytes()
    e=literal([0xa5,0,0,0,0x7c00,0,0,0],ip=0x7cf1,retired=len(prep)+len(body)+1)
    e.update(cr0=0x11,cr3=0x9000,tables=[[0x17,0x7d80],[0x3ff,0]]);e['segments'][1]=8;e['attributes'][1]=0x41
    state=reset_image();state[91]=0xa5
    rows.append(('DMA-paging-CR3-A20-lifetime',raw[:510].hex(),e,{0x9000:struct.pack('<I',0xa023),0xa01c:struct.pack('<I',0x7063),0x7d8d:b'\x9b'},{},state.hex()))
    return rows
