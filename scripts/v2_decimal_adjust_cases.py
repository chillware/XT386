"""Independent retained decimal-profile equations, no product helper oracle."""
import struct
from v2_v86_execution_cases import BASE,make

def equation(op,eax,flags):
    a=eax&255;low=(a&15)>9 or bool(flags&16);high=a>0x99 or bool(flags&1)
    value=(a+(1 if op==0x27 else -1)*(6*low+0x60*high))&255
    carry=high or(op==0x2f and low and a<6)
    f=(flags&~0xd5)|int(low)*16|int(carry)|int(value==0)*64|(value&128)|int(value.bit_count()%2==0)*4
    return(eax&~255)|value,f

def cases(literal):
    rows=[]
    for op in(0x27,0x2f):
        for al in(0,5,9,10,15,16,0x7f,0x90,0x99,0x9a,0xa0,0xf9,0xfa,0xff):
            for bits in(0,1,16,17):
                regs=BASE.copy();regs[0]=0xaabbfe00|al;f=0xc46|bits
                instructions=['fa']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]+['68'+struct.pack('<H',f).hex(),'9d',bytes([op]).hex(),'f4']
                code=bytes.fromhex(''.join(instructions));regs[0],final=equation(op,regs[0],f)
                rows.append((f'decimal-{op:x}-{al:x}-{bits:x}',code.hex(),literal(regs,flags=final,ip=0x7c00+len(code),retired=len(instructions)),{0x6ffe:struct.pack('<H',f)}))
    for prefix in('66','2e66','662e'):
        regs=BASE.copy();regs[0]=0xdeadfe9a;f=0x7cd7
        instructions=['fa']+['66'+bytes([0xb8+i]).hex()+struct.pack('<I',v).hex()for i,v in enumerate(regs)]+['68'+struct.pack('<H',f).hex(),'9d',prefix+'27','f4']
        code=bytes.fromhex(''.join(instructions));regs[0],final=equation(0x27,regs[0],f)
        rows.append(('decimal-prefix-'+prefix,code.hex(),literal(regs,flags=final,ip=0x7c00+len(code),retired=len(instructions)),{0x6ffe:struct.pack('<H',f)}))
    return rows

def vm_cases(build,out,literal):
    rows=[]
    for op in(0x27,0x2f):
        regs=BASE.copy();eax=0xaabbfe9a;f=0x7cd7;regs[0],final=equation(op,eax,f)
        item=make('decimal-'+hex(op),['mov eax,'+str(eax),'push word '+str(f),'popf','daa'if op==0x27 else'das','nop'],regs,0x20000|final,literal,build,out,pg=True,touches=((6,True),))
        item[3][0x30ffe]=struct.pack('<H',f);rows.append(item)
    return rows
