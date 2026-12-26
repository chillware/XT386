"""NASM code-domain addresses: file-relative PCs and CS-relative offsets.

The two columns coincide in mainCS. The cold, device and startup segments
have distinct file-relative and segment-relative addresses.
"""
import re
import struct


def tight_bias_offset(exe):
    tags=(b'V2TC0003',b'V2TC0004')
    if sum(exe.count(tag)for tag in tags)>1:raise ValueError('Duplicate tight cursor ABI tag')
    at=next((exe.find(tag)for tag in tags if tag in exe),-1)
    return struct.unpack_from('<H',exe,at+12)[0]if at>=0 else None


def tight_cursor_ip(machine,layout,bias_offset,consumed=0):
    """Read the declared native fast ABI;never publish or repair guest state."""
    from unicorn.x86_const import UC_X86_REG_DX,UC_X86_REG_SI
    if bias_offset is None:return machine.reg_read(UC_X86_REG_DX)
    data=0x10100+layout['data_file_offset']
    bias=int.from_bytes(machine.mem_read(data+bias_offset,4),'little')
    return(machine.reg_read(UC_X86_REG_SI)+bias-consumed)&0xffffffff


def code_symbols(text,layout):
    sections={'.text':(0,layout['code_end'])}
    for section,stem in (('.cold','cold'),('.devices','device'),('.translator','translator')):
        if stem+'_file_offset'in layout:
            sections[section]=(layout[stem+'_file_offset'],layout[stem+'_bytes'])
    if 'startup_file_offset' in layout:
        sections['.startup'] = (layout['startup_file_offset'], layout['startup_overlap_bytes'])
    result={};section=None;active=False
    for line in text.splitlines():
        if line.startswith('-- Symbols'):active=True
        match=re.match(r'---- Section (\S+) ',line)
        if match:section=match[1]
        if not active or section not in sections:continue
        row=line.split()
        if len(row)!=3 or not all(re.fullmatch('[0-9A-Fa-f]+',v)for v in row[:2]):continue
        actual,virtual=map(lambda v:int(v,16),row[:2]);base,length=sections[section]
        if actual!=base+virtual or not 0<=virtual<=length:
            raise ValueError('NASM code address/metadata disagreement: '+line)
        name=row[2]
        if name in result:raise ValueError('Duplicate code-domain symbol: '+name)
        result[name]=dict(section=section,PC=actual,offset=virtual,paragraph=base//16)
    return result


def native_routine_boundaries(symbols):
    """Group aliased native entry labels at their file-relative address."""
    aliases={}
    for name,row in symbols.items():
        if '.' not in name and row['section'] in ('.text','.cold','.devices'):
            aliases.setdefault(row['PC'],set()).add(name)
    return sorted((pc,'|'.join(sorted(names))) for pc,names in aliases.items())
