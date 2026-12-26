def equation(op,eax,flags):
    a=eax&255; h=eax>>8&255
    low=int(a%16>9 or bool(flags&16)); high=int(a>153 or bool(flags&1))
    if op in (0x27,0x2f):
        sign=1 if op==0x27 else -1
        value=(a+sign*(6*low+96*high))%256
        carry=high or (op==0x2f and low and a<6)
        eax=eax&0xffffff00|value
        flags=flags&~0xd5 | low*16 | int(carry)
    elif op in (0x37,0x3f):
        value=((eax&65535)+(262 if op==0x37 else -262)*low)%65536
        eax=eax&0xffff0000 | value&0xff0f
        return eax, flags&~17 | low*17
    elif op==0xd4:
        q,r=divmod(a,10); value=r; eax=eax&0xffff0000 | q*256+r
        flags&=~0xc4
    elif op==0xd5:
        value=(a+10*h)%256; eax=eax&0xffff0000|value; flags&=~0xc4
    elif op==0x9e: return eax,flags&~0xd5 | h&0xd5
    elif op==0x9f: return eax&0xffff00ff | ((flags&0xd5)|2)*256, flags
    else: raise AssertionError(op)
    flags|= (value&128) | (64 if value==0 else 0) | (4 if value.bit_count()%2==0 else 0)
    return eax,flags
