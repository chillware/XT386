ROTATES = ('rol','ror','rcl','rcr')
DOUBLE = ('shld','shrd')

def equation(op, value, source, width, raw, flags):
    """Unbounded concatenation/modulo equations, independent of native bit loops.

    Return monitor result/flags and precise later-Intel reference flag mask.
    Original manual does not guarantee double OF or the count==width boundary.
    """
    bits=width*8; modulus=1<<bits; mask=modulus-1; sign=modulus>>1
    value&=mask; source&=mask; m=raw&31
    if m==0: return value,flags,0xffff
    if op in DOUBLE and m>bits: return value,flags,0xffff&~0x8d5
    changed=0; computed=0; undefined=0
    if op in ROTATES:
        if op in ('rcl','rcr'):
            n=m%(bits+1)
            if n==0: return value,flags,0xffff&~0x800
            ring=value|((flags&1)<<bits); ringmask=(1<<(bits+1))-1
            rotated=((ring<<n)|(ring>>(bits+1-n)))&ringmask if op=='rcl' else ((ring>>n)|(ring<<(bits+1-n)))&ringmask
            result=rotated&mask; carry=(rotated>>bits)&1
        else:
            n=m%bits
            result=((value<<n)|(value>>(bits-n)))&mask if op=='rol' else ((value>>n)|(value<<(bits-n)))&mask
            carry=result&1 if op=='rol' else (result>>(bits-1))&1
        changed=1; computed=carry
        overflow=((result>>(bits-1))&1)^carry if op in ('rol','rcl') else ((result>>(bits-1))^(result>>(bits-2)))&1
    else:
        if op=='shl': result=(value<<m)&mask; carry=(value>>(bits-m))&1 if m<=bits else 0
        elif op=='shr': result=value>>m; carry=(value>>(m-1))&1
        elif op=='sar':
            signed=value-modulus if value&sign else value
            result=(signed>>m)&mask; carry=((signed>>(m-1))&1)
        elif op=='shld':
            result=(((value<<bits)|source)<<m>>bits)&mask; carry=(value>>(bits-m))&1
        elif op=='shrd':
            result=(((source<<bits)|value)>>m)&mask; carry=(value>>(m-1))&1
        else: raise AssertionError(op)
        changed=0xc5
        if op in ('shl','shr') and m>=bits:
            changed&=~1; undefined|=1
        computed=carry|(4 if (result&255).bit_count()%2==0 else 0)|(64 if result==0 else 0)|(128 if result&sign else 0)
        undefined|=0x10
        overflow=0 if op=='sar' else int(bool(value&sign)) if op=='shr' else int(bool((value^result)&sign))
    if m==1: changed|=0x800; computed|=overflow*0x800
    else: undefined|=0x800
    return result,(flags&~changed)|(computed&changed),0xffff&~undefined
