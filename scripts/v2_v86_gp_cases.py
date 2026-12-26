"""Original386 literal fault-frame oracles. No product helper computes them."""
import struct
from v2_v86_interrupt_cases import make
from v2_v86_execution_cases import BASE


def cases(build,out,literal,only=None):
    rows=[]
    configs=[('entry',{}),('prefix66',dict(insn='66cd1a')),
      ('prefix67',dict(insn='67cd1a')),('trap-IF',dict(gate=0x8f,flags=0x23202)),
      ('interrupt-IF',dict(flags=0x23202)),('IOPL-CLI',dict(insn='fa',flags=0x20002,error=0)),
      ('IOPL-INT',dict(flags=0x20002,error=0)),('SS32',dict(ss32=True)),
      ('SS16-high',dict(sp=0x12347000)),('PG',dict(pg=True)),
      ('CS32',dict(code32=True,code='ffff0000009a4000')),
      ('SS32-TSS-alias',dict(ss32=True,sp=0x10008,high_stack=True,stack='ffff00000092cf00')),
      ('descriptor-A1-alias',dict(sp=0x7e00,code='ffff0000009b0000',stack='ffff000000930000')),
      ('PG-supervisor-readonly',dict(pg=True,stack_page=0x30001)),
      ('PG-cross',dict(pg=True,sp=0x600c,cross=True)),
      ('alias-code',dict(pg=True,sp=0x528,stack_page=3)),
      ('handler-return',dict(handler=['add dword [ss:esp+4],2','add sp,4','iretd'],after='90',repair=True)),
      ('PG-handler-return',dict(pg=True,handler=['add dword [ss:esp+4],2','add sp,4','iretd'],after='90',repair=True)),
      ('HLT-GP',dict(insn='f4',error=0)),('PUSHF-IOPL',dict(insn='9c',flags=0x20002,error=0)),
      ('PUSHFD-IOPL',dict(insn='669c',flags=0x20002,error=0)),
      ('RF1-entry',dict(flags=0x33002)),
      ('RF1-PUSHFD',dict(flags=0x33002,handler=['pushfd','hlt'],rf_push=True)),
      ('RF1-POPFD',dict(flags=0x33002,handler=['popfd','db 0fh,0bh'],rf_pop=True)),
      ('RF1-REP-closed',dict(flags=0x33002,handler=['rep movsb'],rf_rep=True)),
      ('handler-STI-HLT',dict(handler=['sti','hlt'],sti_hlt=True)),
      ('pending',dict(pending=True)),
      ('refault-RF1',dict(handler=['add sp,4','iretd'],refault=True))]
    for name,cfg in configs:
        if only is not None and name not in only:continue
        c=dict(vector=13,insn='cd1a',gate=0x8e)|cfg
        item=make('GP-'+name,build,out,literal,**c)
        n,code,e,changes,extra,m=item
        flags=c.get('flags',0x23002);sp=c.get('sp',0x7000);pg=c.get('pg',False)
        # Fault instead of successful INT: same cold preparation, zero event retirement.
        e['retired']-=1;e['registers'][4]-=4
        start=(sp-40)&(0xffffffff if c.get('ss32')else 65535)
        frame=[c.get('error',0xd2),0x500,0,flags|0x10000,BASE[4],0x2000,0x1111,0x3000,0x4000,0x5000]
        def physical(at):
            if not pg:return at
            page=at>>12
            return ((c.get('stack_page',0x30003)&~4095)if page==6 else(0x32000 if page==5 and c.get('cross')else page*4096))|(at&4095)
        for i,v in enumerate(struct.pack('<10I',*frame)):changes[physical(start+i)]=bytes([v])
        if c.get('repair'):
            # ADD [frameEIP],2; ADD SP,4; IRETD; NOP. RF survives return, NOP clears it.
            e.update(m['old']);e['retired']=m['entry_retired']+4
            e['EIP']=0x503;e['EFLAGS']=flags
            for i,v in enumerate(struct.pack('<I',0x502)):changes[physical(start+4+i)]=bytes([v])
            # The handler's ADD instructions affect live flags only, discarded by IRETD.
            m['stop']=2
        if c.get('rf_push'):
            e['retired']+=1;e['EIP']=0x7d43;e['registers'][4]-=4
            for i,v in enumerate(struct.pack('<I',0x13002)):changes[start-4+i]=bytes([v])
        if c.get('rf_pop'):
            e['EIP']=0x7d42;e['registers'][4]+=4;e['EFLAGS']=0x100d2;m['stop']=2
        if c.get('rf_rep'):
            e['EIP']=0x7d40;e['retired']-=1;e['EFLAGS']=0x13002;m['stop']=2
        if c.get('sti_hlt'):
            e['EIP']=0x7d42;e['retired']+=1;e['EFLAGS']=0x3202
        if c.get('refault'):
            e['retired']=m['entry_retired']+2;e['EIP']=0x7d40;e['EFLAGS']=0x13002
            m.update(stop=0,stop_on_GP_count=2,literal_only='RF1 refault is outside retained v1 fault-entry profile; original12-7 rule and literal full state/RAM, not v1 equality.')
        m.update(GP_count=1,diagnostic=(13,c.get('error',0xd2),0),
                 frame=frame)
        if c.get('refault'):m['GP_count']=2
        if c.get('flags',0)&0x10000:m['literal_only']='RF1 fault input outside retained v1 profile; literal original12-7 state/RAM.'
        if c.get('pending'):m.update(pending=(1,),devices='010000',literal_only='Explicit native pending fixture, no physical IRQ acknowledgment claim.')
        rows.append((n,code,e,changes,extra,m))
    return rows


def boundaries(build,out,literal):
    rows=[]
    for name,c,secondary in [
      ('gate-type',dict(gate=0x82),(13,0x6a,2)),
      ('gate-NP',dict(gate=0x0e),(11,0x6a,2)),
      ('gate16',dict(gate=0x86),None),('task',dict(gate=0x85),None),
      ('CS-null',dict(cs=0),(13,0,2)),('CS-index',dict(cs=0x40),(13,0x40,2)),
      ('CS-NP-before-DPL',dict(code='ffff0000007a0000'),(11,0x20,2)),
      ('SS-NP',dict(stack='ffff000000120000'),(12,0x28,2)),
      ('stack-before-target',dict(stack='ff0f000000920000',target=0x10000),(12,0,2)),
      ('target-limit',dict(target=0x10000),(13,0,2)),
      ('TR-invalid',dict(noTR=True),None),('A0-alias',dict(sp=0x7e00),None)]:
        item=make('GP-nested-'+name,build,out,literal,vector=13,insn='cd1a',fault=True,
                  diag=(13,0xd2,0),stop=5 if secondary else 2,**(dict(gate=0x8e)|c))
        item[5].update(GP_count=0,secondary=secondary or (65535,0,0),pending=(1,),devices='010000')
        rows.append(item)
    return rows
