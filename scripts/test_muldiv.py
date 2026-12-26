def signed(value,bits):
    value&=(1<<bits)-1
    return value-(1<<bits) if value>>(bits-1) else value

def equation(op,width,values,operand,flags=2,form='implicit',dest=0,immediate=None):
    bits=width*8; mask=(1<<bits)-1; regs=values.copy()
    operand&=mask
    if op in ('cbw','cwde','cwd','cdq'):
        if op=='cbw': regs[0]=values[0]&0xffff0000|signed(values[0],8)&65535
        elif op=='cwde': regs[0]=signed(values[0],16)&0xffffffff
        elif op=='cwd': regs[2]=values[2]&0xffff0000|(65535 if values[0]&0x8000 else 0)
        else: regs[2]=0xffffffff if values[0]&0x80000000 else 0
        return regs,flags,None
    if op in ('mul','imul'):
        left=(values[0]&mask) if form=='implicit' else (values[dest]&mask) if form=='two' else operand
        right=operand if form!='immediate' else immediate&mask
        product=left*right if op=='mul' else signed(left,bits)*signed(right,bits)
        overflow=product>>bits!=0 if op=='mul' else not -(1<<(bits-1))<=product<(1<<(bits-1))
        flags=flags&~0x801|(0x801 if overflow else 0)
        if form!='implicit': regs[dest]=values[dest]&~mask|product&mask
        elif width==1: regs[0]=values[0]&0xffff0000|product&65535
        else:
            regs[0]=values[0]&~mask|product&mask
            regs[2]=values[2]&~mask|(product>>bits)&mask
        return regs,flags,None
    dividend=values[0]&65535 if width==1 else ((values[2]&mask)<<bits)|(values[0]&mask)
    divisor=signed(operand,bits) if op=='idiv' else operand
    if divisor==0: return values.copy(),flags,'zero'
    full=signed(dividend,bits*2) if op=='idiv' else dividend
    # Correct truncation toward zero, independently of Python floor division.
    quotient=abs(full)//abs(divisor)
    if (full<0)!=(divisor<0): quotient=-quotient
    remainder=full-quotient*divisor
    assert quotient*divisor+remainder==full and abs(remainder)<abs(divisor)
    assert not remainder or (remainder<0)==(full<0)
    low,high=(-(1<<(bits-1)),(1<<(bits-1))-1) if op=='idiv' else (0,mask)
    if not low<=quotient<=high: return values.copy(),flags,'overflow'
    if width==1: regs[0]=values[0]&0xffff0000|(quotient&255)|((remainder&255)<<8)
    else:
        regs[0]=values[0]&~mask|quotient&mask
        regs[2]=values[2]&~mask|remainder&mask
    return regs,flags,None
