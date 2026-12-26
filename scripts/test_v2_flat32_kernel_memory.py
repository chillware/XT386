"""Literal CPL0 operand-size and immediate bit cases against cold builds."""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import time

from build_v2 import layout
from test_bios_post import initial
from test_v2_core import literal
from test_v2_floppy_media import owned_removable_firmware
from unicorn import UC_HOOK_CODE
from v2_code_map import code_symbols
from v2_harness import run


SOURCE = """cpu 386
bits 16
org 7c00h
    cli
    lgdt [gdtr]
    mov eax,11h
    mov cr0,eax
    jmp dword 8:entry
bits 32
entry:
    mov ax,10h
    mov ds,ax
    mov ss,ax
    mov es,ax
    mov eax,0aabb5678h
    mov ecx,08765a987h
    mov esp,17000h
    mov ebx,0
    mov esi,0
    mov edi,0
    mov ebp,0
    mov dword [{pointer}],11223344h
    mov edx,[{pointer}]
    std
    stc
    {instruction}
    hlt
endpoint:
align 8, db 0
table: dq 0,00cf9a000000ffffh,00cf92000000ffffh
gdtr: dw 23
      dd table
db "K32MEM"
dd endpoint,table
times 510-($-$$) db 0
dw 0aa55h
"""


def main():
    started = time.monotonic()
    p = argparse.ArgumentParser()
    for n in ("before", "after", "rom", "out"):
        p.add_argument("--"+n, required=True, type=Path)
    forms = p.add_mutually_exclusive_group()
    forms.add_argument("--table-forms", action="store_true")
    forms.add_argument("--register-cmp", action="store_true")
    a = p.parse_args()
    rom = a.rom.read_bytes()
    a.out.mkdir()
    records = []
    cases = (
        ("word-store", "mov word [{p}],ax", 0x20000, 0x11225678, 0x8765a987, 0x403, True),
        ("word-load", "mov cx,word [{p}]", 0x20000, 0x11223344, 0x87653344, 0x403, True),
        ("word-cmp", "cmp word [{p}],3344h", 0x20000, 0x11223344, 0x8765a987, 0x446, True),
        ("word-cmp-signed", "cmp word [{p}],byte -1", 0x20000, 0x11223344, 0x8765a987, 0x413, True),
        ("word-last-two", "mov word [{p}],ax", 0x20ffe, 0x11225678, 0x8765a987, 0x403, False),
        ("bt-index-wrap", "bt dword [{p}],53h", 0x20000, 0x11223344, 0x8765a987, 0x402, True),
        ("bts-high", "bts dword [{p}],31", 0x20000, 0x91223344, 0x8765a987, 0x402, True),
        ("btr-high", "btr dword [{p}],17", 0x20000, 0x11203344, 0x8765a987, 0x403, True),
        ("btr-cross-page", "btr dword [{p}],17", 0x20ffd, 0x11203344, 0x8765a987, 0x403, False),
    )
    table_cases = {}
    if a.table_forms:
        cases = (
            ("base-no-disp", "mov ecx,[ebx]", 0x20000, 0x11223344, 0x11223344, 0x403, True),
            ("ss-disp8", "mov [ebp-3],cl", 0x20000, 0x11223387, 0x8765a987, 0x403, True),
            ("word-disp32", "mov word [esi+1234h],ax", 0x20000, 0x11225678, 0x8765a987, 0x403, True),
            ("cmp-immediate-read", "cmp byte [edi-1],44h", 0x20000, 0x11223344, 0x8765a987, 0x446, True),
            ("or-immediate-write", "or byte [ebx],80h", 0x20000, 0x112233c4, 0x8765a987, 0x482, True),
            ("test-immediate-read", "test byte [ebx],44h", 0x20000, 0x11223344, 0x8765a987, 0x406, True),
            ("sib-stack", "mov cl,[esp+18h]", 0x20000, 0x11223344, 0x8765a944, 0x403, True),
        )
        table_cases = {
            "base-no-disp":("ebx",3,0,0x20000,"v2_flat32_ea_0_3"),
            "ss-disp8":("ebp",5,0,0x20003,"v2_flat32_ea_1_5"),
            "word-disp32":("esi",6,0,0x1edcc,"v2_flat32_ea_2_6"),
            "cmp-immediate-read":("edi",7,0,0x20001,"v2_flat32_ea_1_7"),
            "or-immediate-write":("ebx",3,0,0x20000,"v2_flat32_ea_0_3"),
            "test-immediate-read":("ebx",3,0,0x20000,"v2_flat32_form_test_rm"),
            "sib-stack":("esp",4,0x17000,0x1ffe8,"v2_flat32_memory_decoded.sib"),
        }
    if a.register_cmp:
        cases = (
            ("cmp-forward-high-byte", "db 3ah,0e9h", 0x20000, 0x11223344, 0x8765a987, 0x406, True),
            ("cmp-reverse-high-byte", "db 38h,0e9h", 0x20000, 0x11223344, 0x8765a987, 0x497, True),
            ("cmp-self-byte", "db 3ah,0c0h", 0x20000, 0x11223344, 0x8765a987, 0x446, True),
            ("cmp-memory-fallback", "cmp ah,byte [{p}]", 0x20000, 0x11223344, 0x8765a987, 0x406, False),
        )
    for name,op,pointer,data,ecx,flags,admit in cases:
        source=a.out/(name+".asm")
        sector=a.out/(name+".sector")
        code=SOURCE.format(pointer=pointer,instruction=op.format(p=pointer))
        symbol="v2_flat32_cmp8.register" if a.register_cmp else "v2_flat32_extra_memory"
        if a.table_forms:
            reg,index,old,value,symbol=table_cases[name]
            token=f"mov {reg},{old:x}"+("h" if old else "")
            assert token in code
            code=code.replace(token,f"mov {reg},{value:x}h",1)
        source.write_text(code)
        subprocess.run(["tools/nasm-2.16.03/nasm.exe","-f","bin","-o",sector,source],
                       check=True,timeout=8)
        boot=sector.read_bytes()
        ip,gdt=struct.unpack_from("<2I",boot,boot.index(b"K32MEM")+6)
        cold=owned_removable_firmware(initial(boot,rom,18))
        ram=bytearray(cold)
        ram[pointer:pointer+4]=struct.pack("<I",data)
        ram[gdt+13]=0x9b
        ram[gdt+21]=0x93
        regs=[0xaabb5678,ecx,0x11223344,0,0x17000,0,0,0]
        if a.table_forms:regs[index]=value
        want=literal(regs,flags=flags,ip=ip,retired=22)
        want.update(segments=[16,8,16,16,0,0],limits=[0xffffffff]*4+[65535]*2,
                    attributes=[0xc1]*4+[1]*2,cr0=0x11,tables=[[23,gdt],[1023,0]])
        prior=None
        for file in (a.before,a.after):
            raw=file.read_bytes()
            sites=code_symbols(file.with_name("native.map").read_text(),layout(raw[32:]))
            completion=sites.get(symbol)
            hits=[]
            def observe(u,*unused):
                if completion:
                    at=0x10100+completion["PC"]
                    u.hook_add(UC_HOOK_CODE,lambda *_:hits.append(True),begin=at,end=at)
            remaining=90-(time.monotonic()-started)
            assert remaining>0
            got=run(raw,boot.ljust(1474560,b"\0"),initial_RAM=cold,host_clock=lambda:0,
                    observer=observe,observer_points=("start",),native_guard=20000000,
                    seconds=min(remaining,10),retain_incomplete=True)
            state=got["state"]
            row=dict(name=name,exe=file.parent.name,state=state,expected=want,hits=len(hits),
                     RAM_equal=got["effective_RAM"]==ram,stop=got["stop"],exit=got["exit_code"])
            records.append(row)
            (a.out/"result.json").write_text(json.dumps(records,indent=2)+"\n")
            assert state==want,(name,state,want)
            assert row["RAM_equal"],(name,[i for i,(x,y) in enumerate(zip(got["effective_RAM"],ram)) if x!=y][:16])
            assert got["native_completed"] and got["stop"]==1 and got["exit_code"]==0
            assert not got["handles"] and not got["allocations"] and not got["scratch_exists"]
            assert got["pending"]==got["ISR"]==got["shadow"]==0
            assert len(hits)==int(bool(completion) and admit),(name,hits)
            if prior is not None:
                assert all(got[k]==prior[k] for k in ("state","effective_RAM","scratch","screen"))
            prior=got
        print("PASS",name)


if __name__=="__main__":
    main()
