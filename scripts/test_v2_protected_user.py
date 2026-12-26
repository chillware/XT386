"""Cold public protected-user fixture and pre-implementation literal oracle.

The boot sector reads its own eight-sector setup program through real INT13.
No register/cache state is injected. --setup-only checks the still-closed
domain; the default is a positive execution oracle for the next CPU batch.
"""
import time
START=time.monotonic()
import argparse,gzip,hashlib,json,os,re,struct,subprocess
from pathlib import Path
from common import ROOT
from test_v2_core import literal
from test_v2_outer_iret import descriptor
from test_bios_post import initial
from test_v2_floppy_media import owned_removable_firmware
from v2_harness import run


# Literal public programs and architectural endpoints, independent of the
# interpreter's decoder. Fault cases expect the first prefix IP and RF in
# the saved frame, but no retirement for the faulting user instruction.
CASES={
    'absent-fpu-probe':dict(code='dbe3d93e00019bd92e0001dbe1cd30',steps=6,flags=0x246,live=0x46),
    'absent-fpu-unmapped-operand':dict(code='67d93c25004100009bcd30',steps=3,flags=0x246,live=0x46,page_entries={0xd010:0xdead0198},final_entries={0xd010:0xdead0198}),
    'absent-fpu-outside-limit':dict(code='d93e0060dbe39bcd30',steps=4,flags=0x246,live=0x46),
    'nm-fld-em':dict(code='dd45f8',steps=0,flags=0x246,live=0x46,fault=7,npx_cr0=4),
    'nm-esc-before-operand-page':dict(code='6667dd0500010000',steps=0,flags=0x246,live=0x46,
        fault=7,npx_cr0=4,page_entries={0xd010:0xdead0198}),
    'nm-esc-mp-ts':dict(code='dbe3',steps=0,flags=0x246,live=0x46,fault=7,npx_cr0=0x0a),
    'nm-wait-mp-ts':dict(code='9b',steps=0,flags=0x246,live=0x46,fault=7,npx_cr0=0x0a),
    'nm-wait-pending-irq':dict(code='b900014975fd9b',steps=513,initial_flags=0x46,
        flags=0x46,live=0x46,registers={1:0x11220000},fault=7,fault_ip=0x106,npx_cr0=0x0a,clock_tick=True),
    'wait-em-alone':dict(code='9bcd30',steps=2,flags=0x246,live=0x46,npx_cr0=4),
    'nm-same-trap32-return':dict(code='dd45f890cd30',steps=6,flags=0x246,live=0x46,
        npx_cr0=4,same_gate=(7,0x8f),seeds=((0x2300,0x3c81),(0x2302,0x0024),(0x2304,0x0001),
            (0x2306,0x7500),(0x2308,0x8305),(0x230a,0x2404),(0x230c,0xcf03),(0x230e,0x00f4)),
        writes=((0x31f0,'030100001b00000046020100'),),stack_AD=True),
    'push-m16-warm':dict(code='5058a10001ff3600015bcd30',steps=6,flags=0x246,live=0x46,registers={0:0xaabb5678,3:0x99aa5678},seeds=((0x4100,0x5678),),writes=((0x31fa,'7856'),),stack_AD=True,final_entries={0xd010:0x34027}),
    'push-m16-es-warm':dict(code='505826a1000126ff3600015bcd30',steps=6,flags=0x246,live=0x46,
        registers={0:0xaabb5678,3:0x99aa5678},seeds=((0x4100,0x5678),),writes=((0x31fa,'7856'),),
        stack_AD=True,final_entries={0xd010:0x34027}),
    'push-m16-es-warm-last-word':dict(code='505826a1fe0f26ff36fe0f5bcd30',steps=6,flags=0x246,live=0x46,
        registers={0:0xaabb3276,3:0x99aa3276},seeds=((0x4ffe,0x3276),),writes=((0x31fa,'7632'),),
        stack_AD=True,final_entries={0xd010:0x34027}),
    'push-m16-cross-page':dict(code='5058a10001ff36ff0f5bcd30',steps=6,flags=0x246,live=0x46,registers={0:0xaabb1357,3:0x99aa7856},seeds=((0x4ffe,0x5634),(0x5000,0x1278)),writes=((0x31fa,'5678'),),stack_AD=True,data_limit=0x1fff,page_entries={0xd014:0x35007},final_entries={0xd010:0x34027,0xd014:0x35027}),
    'push-m16-stack-alias':dict(code='5058a1f801ff36f8015bcd30',steps=6,flags=0x246,live=0x46,data_base=0x3000,registers={0:0xaabb5599,3:0x99aa5599},seeds=((0x31f8,0x5599),),writes=((0x31fa,'9955'),),stack_AD=True),
    'push-m16-source-fault':dict(code='ff360001',steps=0,flags=0x246,live=0x46,initial_sp=1,fault=14,error=4,cr2=0x4100,page_entries={0xd010:0xdead0198}),
    # A valid ES remains usable after loading a null DS. Check the entire user stack.
    'push-m16-es-null-ds':dict(code='b800008ed826ff3600015bcd30',steps=5,flags=0x246,live=0x46,
        ds_null=True,registers={0:0xaabb0000,3:0x99aa1357},stack_AD=True,
        seeds=((0x31f8,0x8142),(0x31fc,0x3cc3)),writes=((0x31fa,'5713'),),final_entries={0xd010:0x34027}),
    # Both operands are invalid. The source decides the exception before any stack change.
    'push-m16-es-pf-before-stack':dict(code='26ff360001',steps=0,flags=0x246,live=0x46,
        initial_sp=1,fault=14,error=4,cr2=0x4100,page_entries={0xd010:0xdead0198}),
    'push-m16-es-gp-before-page-and-stack':dict(code='26ff36ff0f',steps=0,flags=0x246,live=0x46,
        initial_sp=1,fault=13,page_entries={0xd010:0xdead0198}),
    # A successful source translation sets A even when the ensuing stack write fails.
    'push-m16-es-stack-limit':dict(code='26ff360001',steps=0,flags=0x246,live=0x46,
        initial_sp=1,fault=12,final_entries={0xd010:0x34027}),
    'push-m16-es-stack-readonly':dict(code='26ff360001',steps=0,flags=0x246,live=0x46,
        fault=14,error=7,cr2=0x31fa,page_entries={0xd00c:0x33025},final_entries={0xd010:0x34027},
        seeds=((0x31fa,0x8142),(0x31fc,0x3cc3))),
    'memo-loop16':dict(code='b92c01b8000040a300018b1e0001535ae2f4cd30',steps=1803,flags=0x202,live=2,registers={0:0xaabb012c,1:0x11220000,2:0x5566012c,3:0x99aa012c},writes=((0x4100,'2c01'),(0x31fa,'2c01')),data_AD=True,stack_AD=True),
    # Both OR destinations fit in CS, but the 15-byte direct fetch window does not.
    'checked-binary-alu':dict(code='0bc0090600010bc0cd30',code_limit=0x109,
        steps=4,flags=0x286,live=0x86,
        seeds=((0x4100,0x1322),),writes=((0x4100,'ffdf'),),data_AD=True),
    'memo-read-limit':dict(code='a1fe008b1eff00',steps=1,flags=0x246,live=0x46,registers={0:0xaabb5678},fault=13,fault_ip=0x103,data_limit=0xff,seeds=((0x40fe,0x5678),),final_entries={0xd010:0x34027}),
    'memo-write-limit':dict(code='a3fe00891eff00',steps=1,flags=0x246,live=0x46,fault=13,fault_ip=0x103,data_limit=0xff,writes=((0x40fe,'ddcc'),),data_AD=True),
    'memo-stack-limit':dict(code='505050',steps=2,flags=0x246,live=0x46,fault=12,fault_ip=0x102,initial_sp=4,saved_sp=0,writes=((0x3000,'ddccddcc'),),stack_AD=True),
    'memo-code-alias':dict(code='c70611017856c7061101bc9aeb029090b83412cd30',steps=5,flags=0x246,live=0x46,registers={0:0xaabb9abc},data_base=0x2000,writes=((0x2111,'bc9a'),),final_entries={0xd008:0x2067}),
    'memo-unaligned16':dict(code='a1000183060001018b0e0001cd30',steps=4,flags=0x202,live=2,registers={0:0xaabb1357,1:0x11221358},data_base=0x4013,seeds=((0x4113,0x1357),),writes=((0x4113,'5813'),),data_AD=True),
    # Prime translation through ES; DS has no scalar interval yet.
    'resident-unaligned-read':dict(code='26a10001a10001cd30',steps=3,flags=0x246,live=0x46,registers={0:0xaabb1357},data_base=0x4013,seeds=((0x4113,0x1357),),final_entries={0xd010:0x34027}),
    'resident-dirty-write':dict(code='26a30001a30201cd30',steps=3,flags=0x246,live=0x46,writes=((0x4100,'ddccddcc'),),data_AD=True),
    'resident-first-dirty-write':dict(code='26a10001a30201cd30',steps=3,flags=0x246,live=0x46,registers={0:0xaabb1357},writes=((0x4102,'5713'),),data_AD=True),
    'resident-crossing-read':dict(code='26a10001a1ff0fcd30',steps=3,flags=0x246,live=0x46,registers={0:0xaabb7856},data_limit=0x1fff,seeds=((0x4ffe,0x5634),(0x5000,0x1278)),page_entries={0xd014:0x35007},final_entries={0xd010:0x34027,0xd014:0x35027}),
    'resident-limit-before-page':dict(code='26a1fe00a1ff00',steps=1,flags=0x246,live=0x46,registers={0:0xaabb5678},fault=13,fault_ip=0x104,data_limit=0xff,seeds=((0x40fe,0x5678),),final_entries={0xd010:0x34027}),
    'memo-small-read':dict(code='a10f00a10f00a11000',steps=2,flags=0x246,live=0x46,registers={0:0xaabb1357},fault=13,fault_ip=0x106,data_base=0x4013,data_limit=0x10,seeds=((0x4022,0x1357),),final_entries={0xd010:0x34027}),
    'memo-small-write':dict(code='a30f00a30f00a31000',steps=2,flags=0x246,live=0x46,fault=13,fault_ip=0x106,data_base=0x4013,data_limit=0x10,writes=((0x4022,'ddcc'),),data_AD=True),
    'basic':dict(code='b83412bb010001d8cd30',steps=4,flags=0x206,live=6,registers={0:0xaabb1235,3:0x99aa0001}),
    'memory':dict(code='a1000183060001018b0e0001cd30',steps=4,flags=0x202,live=2,registers={0:0xaabb1357,1:0x11221358},writes=((0x4100,'5813'),),data_AD=True),
    'stack':dict(code='505bcd30',steps=3,flags=0x246,live=0x46,registers={3:0x99aaccdd},writes=((0x31fa,'ddcc'),),stack_AD=True),
    'ordinary32-stack-not-segment':dict(code='6657665ecd30',steps=3,flags=0x246,live=0x46,registers={6:0x88776655},writes=((0x31f8,'55667788'),),stack_AD=True),
    'pushf':dict(code='9c5bcd30',steps=3,flags=0x246,live=0x46,registers={3:0x99aa0246},writes=((0x31fa,'4602'),),stack_AD=True),
    'popf-mask':dict(code='6802309d9c58cd30',steps=5,flags=0x202,live=2,registers={0:0xaabb0202},writes=((0x31fa,'0202'),),stack_AD=True),
    'cli-denied':dict(code='fa',steps=0,flags=0x246,live=0x46,fault=13),
    'warm-cli-denied':dict(code='90fa',steps=1,flags=0x246,live=0x46,fault=13,fault_ip=0x101),
    'warm-sti-denied':dict(code='90fb',steps=1,initial_flags=0x46,flags=0x46,live=0x46,fault=13,fault_ip=0x101),
    'warm-cli-allowed':dict(code='90fa90cd30',steps=4,initial_flags=0x3246,flags=0x3046,live=0x3046),
    'warm-sti-allowed':dict(code='90fb90cd30',steps=4,initial_flags=0x3046,flags=0x3246,live=0x3046),
    'warm-in-denied':dict(code='90e492',steps=1,flags=0x246,live=0x46,fault=13,fault_ip=0x101),
    'warm-movcr-denied':dict(code='900f20c0',steps=1,flags=0x246,live=0x46,fault=13,fault_ip=0x101),
    'warm-lldt-denied':dict(code='900f00160001',steps=1,flags=0x246,live=0x46,fault=13,fault_ip=0x101),
    'warm-hlt-denied':dict(code='90f4',steps=1,flags=0x246,live=0x46,fault=13,fault_ip=0x101),
    'warm-popf-mask':dict(code='906802309d9c58cd30',steps=6,flags=0x202,live=2,registers={0:0xaabb0202},writes=((0x31fa,'0202'),),stack_AD=True),
    'warm-pushf':dict(code='909c5bcd30',steps=4,flags=0x246,live=0x46,registers={3:0x99aa0246},writes=((0x31fa,'4602'),),stack_AD=True),
    'warm-int-gate-denied':dict(code='90cd30',steps=1,flags=0x246,live=0x46,fault=13,error=0x182,fault_ip=0x101,int_gate=0x0e),
    'sti-denied':dict(code='fb',steps=0,initial_flags=0x46,flags=0x46,live=0x46,fault=13),
    'cli-allowed':dict(code='fa90cd30',steps=3,initial_flags=0x3246,flags=0x3046,live=0x3046),
    'sti-allowed':dict(code='fb90cd30',steps=3,initial_flags=0x3046,flags=0x3246,live=0x3046),
    'in-denied':dict(code='e492',steps=0,flags=0x246,live=0x46,fault=13),
    'in-allowed':dict(code='e492cd30',steps=2,initial_flags=0x3246,flags=0x3246,live=0x3046,registers={0:0xaabbcc02}),
    'movcr-denied':dict(code='0f20c0',steps=0,flags=0x246,live=0x46,fault=13),
    'lldt-denied':dict(code='0f00160001',steps=0,flags=0x246,live=0x46,fault=13),
    'ltr-denied':dict(code='0f001e0001',steps=0,flags=0x246,live=0x46,fault=13),
    'sldt':dict(code='0f00060001cd30',steps=2,flags=0x246,live=0x46,writes=((0x4100,'3800'),),data_AD=True),
    'str':dict(code='0f000e0001cd30',steps=2,flags=0x246,live=0x46,writes=((0x4100,'2800'),),data_AD=True),
    'sgdt':dict(code='0f01060001cd30',steps=2,flags=0x246,live=0x46,writes=((0x4100,'3f00008a0000'),),data_AD=True),
    'smsw':dict(code='0f01260001cd30',steps=2,flags=0x246,live=0x46,writes=((0x4100,'1100'),),data_AD=True),
    'segment':dict(code='b81f008ed88b1e1000cd30',steps=4,flags=0x246,live=0x46,registers={0:0xaabb001f,3:0x99aa2468},writes=((0x501d,'f3'),),ds_ldt=True),
    # Actual LDT load followed by pure register work,away from page/CS ends.
    # CMP must agree with the literal increment before the not-taken JNE.
    'segment-register-reentry':dict(code='b81f008ed84381fbcdbb7503ba3412cd30',steps=7,flags=0x246,live=0x46,registers={0:0xaabb001f,2:0x55661234,3:0x99aabbcd},writes=((0x501d,'f3'),),ds_ldt=True,final_entries={0xd018:0x36007}),
    'segment-memory-same':dict(code='a102018e0602018e06020126a10001cd30',steps=5,flags=0x246,live=0x46,registers={0:0xaabb1357},seeds=((0x4102,0x33),),final_entries={0xd010:0x34027}),
    'segment-memory-LDT':dict(code='a102018e0602018e06020126a11000cd30',steps=5,flags=0x246,live=0x46,registers={0:0xaabb2468},seeds=((0x4102,0x1f),),writes=((0x501d,'f3'),),segment_updates=(('segments',0,0x1f),('bases',0,0x6000)),final_entries={0xd010:0x34027,0xd014:0x35061,0xd018:0x36027}),
    'segment-memory-denied':dict(code='a102018e060201',steps=1,flags=0x246,live=0x46,registers={0:0xaabb0010},seeds=((0x4102,0x10),),fault=13,error=0x10,fault_ip=0x103,final_entries={0xd010:0x34027}),
    'segment-memory-source-PF':dict(code='8e060201',steps=0,flags=0x246,live=0x46,seeds=((0x4102,0x10),),fault=14,error=4,cr2=0x4102,page_entries={0xd010:0xdead0198}),
    'segment-memory-limit-before-PF':dict(code='8e06ff0f',steps=0,flags=0x246,live=0x46,fault=13,page_entries={0xd010:0xdead0198}),
    'LES-memory-same':dict(code='a10401c41e040126a10001cd30',steps=4,flags=0x246,live=0x46,registers={0:0xaabb1357,3:0x99aa0100},seeds=((0x4104,0x100),(0x4106,0x33)),final_entries={0xd010:0x34027}),
    'LDS-memory-LDT':dict(code='a10401c51e04018b07cd30',steps=4,flags=0x246,live=0x46,registers={0:0xaabb2468,3:0x99aa0010},seeds=((0x4104,0x10),(0x4106,0x1f)),writes=((0x501d,'f3'),),ds_ldt=True,final_entries={0xd010:0x34027}),
    'LES-memory-denied':dict(code='a10401c41e0401',steps=1,flags=0x246,live=0x46,registers={0:0xaabb0100},seeds=((0x4104,0x100),(0x4106,0x10)),fault=13,error=0x10,fault_ip=0x103,final_entries={0xd010:0x34027}),
    'popES-LDT':dict(code='681f0036a1fa010726a11000cd30',steps=5,flags=0x246,live=0x46,registers={0:0xaabb2468},writes=((0x31fa,'1f00'),(0x501d,'f3')),stack_AD=True,segment_updates=(('segments',0,0x1f),('bases',0,0x6000)),final_entries={0xd014:0x35061,0xd018:0x36027}),
    'popES-denied':dict(code='68100036a1fa0107',steps=2,flags=0x246,live=0x46,registers={0:0xaabb0010},writes=((0x31fa,'1000'),),stack_AD=True,fault=13,error=0x10,fault_ip=0x107,saved_sp=0x1fa),
    'popSS-same':dict(code='68230036a1fa011790cd30',steps=5,flags=0x246,live=0x46,registers={0:0xaabb0023},writes=((0x31fa,'2300'),),stack_AD=True),
    'segment-FS':dict(code='b81f008ee064a11000cd30',steps=4,flags=0x246,live=0x46,registers={0:0xaabb2468},writes=((0x501d,'f3'),),segment_updates=(('segments',4,0x1f),('bases',4,0x6000),('limits',4,0xfff),('access',4,0xf3),('attributes',4,1)),final_entries={0xd014:0x35061,0xd018:0x36027}),
    'segment-GS':dict(code='b81f008ee865a11000cd30',steps=4,flags=0x246,live=0x46,registers={0:0xaabb2468},writes=((0x501d,'f3'),),segment_updates=(('segments',5,0x1f),('bases',5,0x6000),('limits',5,0xfff),('access',5,0xf3),('attributes',5,1)),final_entries={0xd014:0x35061,0xd018:0x36027}),
    'pending-segment-memory-denied':dict(code='b900014975fda102018e060201',steps=514,initial_flags=0x46,flags=0x46,live=0x46,registers={0:0xaabb0010,1:0x11220000},seeds=((0x4102,0x10),),fault=13,error=0x10,fault_ip=0x109,final_entries={0xd010:0x34027},clock_tick=True),
    'pending-segment-memory-same':dict(code='b900014975fda102018e060201cd30',steps=516,initial_flags=0x46,flags=0x46,live=0x46,registers={0:0xaabb0033,1:0x11220000},seeds=((0x4102,0x33),),final_entries={0xd010:0x34027},clock_tick=True),
    'far-descriptor-provider':dict(code='a10401ff2e0401',steps=1,flags=0x246,registers={0:0xaabb0110},seeds=((0x4104,0x110),(0x4106,0x1f)),descriptor_provider=True),
    'segment-descriptor-provider':dict(code='a102018e060201',steps=1,flags=0x246,registers={0:0xaabb001f},seeds=((0x4102,0x1f),),descriptor_provider=True),
    'descriptor-data-alternation':dict(code='b81f008ed88ec08ed88ec08b1e1000cd30',steps=7,flags=0x246,live=0x46,registers={0:0xaabb001f,3:0x99aa2468},writes=((0x501d,'f3'),),ds_ldt=True,segment_updates=(('segments',0,0x1f),('bases',0,0x6000)),descriptor_probe_ips=(0x103,0x105,0x107,0x109)),
    'descriptor-data-not-SS':dict(code='b843008ed88ec08ed0',steps=3,flags=0x246,live=0x46,registers={0:0xaabb0043},extra_descriptor=(0x6000,0xfff,0xf0),writes=((0x8a45,'f1'),),segment_updates=(('segments',0,0x43),('bases',0,0x6000),('access',0,0xf1),('segments',3,0x43),('bases',3,0x6000),('access',3,0xf1)),fault=13,error=0x40,fault_ip=0x107),
    'descriptor-data-not-CS':dict(code='b843008ed88ec0ea00004300',steps=3,flags=0x246,live=0x46,registers={0:0xaabb0043},extra_descriptor=(0x6000,0xfff,0xf2),writes=((0x8a45,'f3'),),segment_updates=(('segments',0,0x43),('bases',0,0x6000),('segments',3,0x43),('bases',3,0x6000)),fault=13,error=0x40,fault_ip=0x107),
    # Descriptor RAM writes do not reload a hidden segment. An explicit
    # reload of the SAME selector must see the new base,rights or cleared A.
    # ES maps the writable public LDT;all edits are ordinary guest stores.
    'descriptor-same-selector-base':dict(code='b81f008ed88b1e100026c7061a1000408b0e10008ed88b161000cd30',steps=8,flags=0x246,live=0x46,registers={0:0xaabb001f,3:0x99aa2468,1:0x11222468,2:0x5566beef},writes=((0x501a,'0040'),(0x501d,'f3')),seeds=((0x4010,0xbeef),),data_limit=0x1fff,ds_ldt=True,segment_updates=(('bases',3,0x4000),),page_entries={0xd014:0x35007},final_entries={0xd010:0x34027,0xd014:0x35067,0xd018:0x36027}),
    'descriptor-clear-accessed':dict(code='b81f008ed88b1e100026c6061d10f28b0e10008ed88b161000cd30',steps=8,flags=0x246,live=0x46,registers={0:0xaabb001f,3:0x99aa2468,1:0x11222468,2:0x55662468},writes=((0x501d,'f3'),),data_limit=0x1fff,ds_ldt=True,page_entries={0xd014:0x35007},final_entries={0xd014:0x35067,0xd018:0x36027}),
    'descriptor-reload-readonly':dict(code='b81f008ed826c6061d10f0c7061000adde8ed8c7061000efbe',steps=5,flags=0x246,live=0x46,registers={0:0xaabb001f},fault=13,fault_ip=0x113,writes=((0x501d,'f1'),(0x6010,'adde')),data_limit=0x1fff,ds_ldt=True,segment_updates=(('access',3,0xf1),),page_entries={0xd014:0x35007},final_entries={0xd014:0x35067,0xd018:0x36067}),
    'segment-denied':dict(code='b810008ed8',steps=1,flags=0x246,live=0x46,registers={0:0xaabb0010},fault=13,error=0x10,fault_ip=0x103),
    'null-data':dict(code='b800008ed8a10001',steps=2,flags=0x246,live=0x46,registers={0:0xaabb0000},fault=13,fault_ip=0x105,ds_null=True),
    'data-limit':dict(code='a10001',steps=0,flags=0x246,live=0x46,fault=13,data_limit=0xff),
    'stack-limit':dict(code='50',steps=0,flags=0x246,live=0x46,fault=12,initial_sp=1),
    'stack-limit-high':dict(code='50',steps=0,flags=0x246,live=0x46,fault=12,initial_sp=0x12340001),
    'popss':dict(code='6823001790cd30',steps=4,flags=0x246,live=0x46,writes=((0x31fa,'2300'),),stack_AD=True),
    'popss-denied':dict(code='68100017',steps=1,flags=0x246,live=0x46,fault=13,error=0x10,fault_ip=0x103,saved_sp=0x1fa,writes=((0x31fa,'1000'),),stack_AD=True),
    'ud-prefix':dict(code='660fa6',steps=0,flags=0x246,live=0x46,fault=6),
    'lar':dict(code='b81f000f02c8cd30',steps=3,initial_flags=0x206,flags=0x246,live=0x46,registers={0:0xaabb001f,1:0x1122f200},ldt_read=True),
    'lsl':dict(code='b81f000f03c8cd30',steps=3,initial_flags=0x206,flags=0x246,live=0x46,registers={0:0xaabb001f,1:0x11220fff},ldt_read=True),
    'lsl32':dict(code='b81f00660f03c8cd30',steps=3,initial_flags=0x206,flags=0x246,live=0x46,registers={0:0xaabb001f,1:0xfff},ldt_read=True),
    'verr':dict(code='b81f000f00e0cd30',steps=3,initial_flags=0x206,flags=0x246,live=0x46,registers={0:0xaabb001f},ldt_read=True),
    'verw':dict(code='b81f000f00e8cd30',steps=3,initial_flags=0x206,flags=0x246,live=0x46,registers={0:0xaabb001f},ldt_read=True),
    'verw-code':dict(code='b81b000f00e8cd30',steps=3,flags=0x206,live=6,registers={0:0xaabb001b}),
    'verr-null':dict(code='b800000f00e0cd30',steps=3,flags=0x206,live=6,registers={0:0xaabb0000}),
    'pf-read':dict(code='a10001',steps=0,flags=0x246,live=0x46,fault=14,error=4,cr2=0x4100,page_entries={0xd010:0xdead0198}),
    'pf-write':dict(code='c70600013412',steps=0,flags=0x246,live=0x46,fault=14,error=6,cr2=0x4100,page_entries={0xd010:0xdead0198}),
    'pf-fetch':dict(code='90',steps=0,flags=0x246,live=0x46,fault=14,error=4,cr2=0x2100,page_entries={0xd008:0xdead0198},code_absent=True),
    'pf-directory-high':dict(code='a10001',steps=0,flags=0x246,live=0x46,fault=14,error=4,cr2=0xfee04100,data_base=0xfee04000),
    'pf-user-supervisor':dict(code='a10001',steps=0,flags=0x246,live=0x46,fault=14,error=5,cr2=0x4100,page_entries={0xd010:0x34063}),
    'pf-user-readonly':dict(code='c70600013412',steps=0,flags=0x246,live=0x46,fault=14,error=7,cr2=0x4100,page_entries={0xd010:0x34065}),
    'pf-user-readonly-clean':dict(code='a30001',steps=0,flags=0x246,live=0x46,fault=14,error=7,cr2=0x4100,page_entries={0xd010:0x34025}),
    'pf-user-supervisor-clean-stack':dict(code='50',steps=0,flags=0x246,live=0x46,initial_sp=0x1000,fault=14,error=7,cr2=0x3ffc,page_entries={0xd00c:0x33021},seeds=((0x3ffc,0x55aa),(0x3ffe,0xa55a))),
    'read-user-readonly-clean':dict(code='a10001cd30',steps=2,flags=0x246,live=0x46,registers={0:0xaabb1357},page_entries={0xd010:0x34025}),
    'pf-user-readonly-unaccessed-boundary':dict(code='a30001',steps=0,page_entries={0xd010:0x34005},walk_boundary=6),
    'pf-implicit-descriptor':dict(code='b81f008ed8',steps=1,flags=0x246,live=0x46,registers={0:0xaabb001f},fault=14,error=0,cr2=0x5018,fault_ip=0x103,page_entries={0xd014:0xdead0198}),
    'supervisor-stack-override':dict(code='b83412bb010001d8cd30',steps=4,flags=0x206,live=6,registers={0:0xaabb1235,3:0x99aa0001},page_entries={0xd078:0x5e001},final_entries={0xd078:0x5e061}),
    'np-data':dict(code='b843008ed8',steps=1,flags=0x246,live=0x46,registers={0:0xaabb0043},fault=11,error=0x40,fault_ip=0x103,extra_descriptor=(0x6000,0xfff,0x72)),
    'ss-not-present':dict(code='b843008ed0',steps=1,flags=0x246,live=0x46,registers={0:0xaabb0043},fault=12,error=0x40,fault_ip=0x103,extra_descriptor=(0x6000,0xfff,0x72)),
    'gp-before-np':dict(code='b843008ed8',steps=1,flags=0x246,live=0x46,registers={0:0xaabb0043},fault=13,error=0x40,fault_ip=0x103,extra_descriptor=(0x6000,0xfff,0x12)),
    'np-software-gate':dict(code='cd30',steps=0,flags=0x246,live=0x46,fault=11,error=0x182,int_gate=0x6e),
    'gp-before-gate-np':dict(code='cd30',steps=0,flags=0x246,live=0x46,fault=13,error=0x182,int_gate=0x0e),
    'rep-partial-pf':dict(code='b843008ec0b90200befe0fbf0001f3a5',steps=5,flags=0x246,live=0x46,fault=14,error=4,cr2=0x5000,fault_ip=0x10e,data_limit=0x1fff,extra_descriptor=(0x6000,0xfff,0xf2),seeds=((0x4ffe,0xbbaa),),page_entries={0xd014:0xdead0198},final_entries={0xd010:0x34027,0xd018:0x36067},registers={0:0xaabb0043,1:0x11220001,6:0xabcd1000,7:0x88770102},segment_updates=(('segments',0,0x43),('bases',0,0x6000),('limits',0,0xfff)),writes=((0x6100,'aabb'),(0x8a45,'f3'))),
    'far-frame-warm':dict(code='50589a10011b00cd30'+'90'*7+'bb3412cb',steps=6,flags=0x246,live=0x46,next_ip=0x109,registers={3:0x99aa1234},writes=((0x31f8,'07011b00'),),stack_AD=True),
    'far-frame-code-alias':dict(code='50589a10011b00cd30'+'90'*7+'bb3412cb',steps=6,flags=0x246,live=0x46,next_ip=0x109,registers={3:0x99aa1234},writes=((0x31f8,'07011b00'),),stack_AD=True,page_entries={0xd00c:0x2007},physical_pages={3:0x2000},final_entries={0xd00c:0x2067}),
    'far-frame-code-SMC':dict(code='50589a10011b00b83412cd30'+'90'*4+'36a1f80136c70608017856cb',steps=8,flags=0x246,live=0x46,next_ip=0x10c,registers={0:0xaabb5678},writes=((0x31f8,'07011b00'),(0x2108,'7856')),stack_AD=True,page_entries={0xd00c:0x2007},physical_pages={3:0x2000},final_entries={0xd00c:0x2067}),
    'far-frame-accessed-clear':dict(code='50589a10014300cd30'+'90'*7+'bb3412cb',steps=6,flags=0x246,live=0x46,next_ip=0x109,registers={3:0x99aa1234},writes=((0x31f8,'07011b00'),(0x8a45,'fb')),stack_AD=True,extra_descriptor=(0x2000,0xfff,0xfa)),
    'far-return-code-alias':dict(code='909a10011b00cd30'+'90'*8+'36a1f801bb3412cb',steps=6,flags=0x246,live=0x46,next_ip=0x108,registers={0:0xaabb0106,3:0x99aa1234},writes=((0x31f8,'06011b00'),),stack_AD=True,page_entries={0xd00c:0x2007},physical_pages={3:0x2000},final_entries={0xd00c:0x2067}),
    'far-return-code-SMC':dict(code='909a10011b00b83412cd30'+'90'*5+'36a1f80136c70607017856cb',steps=7,flags=0x246,live=0x46,next_ip=0x10b,registers={0:0xaabb5678},writes=((0x31f8,'06011b00'),(0x2107,'7856')),stack_AD=True,page_entries={0xd00c:0x2007},physical_pages={3:0x2000},final_entries={0xd00c:0x2067}),
    'far-return-warm-null':dict(code='909a10011b00cd30'+'90'*8+'36a1f80136c706fa010000cb',steps=4,flags=0x246,live=0x46,registers={0:0xaabb0106},writes=((0x31f8,'06010000'),),stack_AD=True,fault=13,fault_ip=0x11b,saved_sp=0x1f8),
    'far-return-warm-target-limit':dict(code='909a10011b00cd30'+'90'*8+'36a1f80136c706f8010010cb',steps=4,flags=0x246,live=0x46,registers={0:0xaabb0106},writes=((0x31f8,'00101b00'),),stack_AD=True,fault=13,fault_ip=0x11b,saved_sp=0x1f8),
    'pending-far-call-warm':dict(code='b900014975fd9a10011b00cd30'+'90'*3+'bb3412cb',steps=517,initial_flags=0x46,flags=0x46,live=0x46,next_ip=0x10d,registers={1:0x11220000,3:0x99aa1234},writes=((0x31f8,'0b011b00'),),stack_AD=True,clock_tick=True),
    'far-call-stack-before-target':dict(code='909affff1b00',steps=1,flags=0x246,live=0x46,initial_sp=1,fault=12,fault_ip=0x101),
    'far-call-NP-before-stack':dict(code='909a10014300',steps=1,flags=0x246,live=0x46,initial_sp=1,extra_descriptor=(0x2000,0xfff,0x7a),fault=11,error=0x40,fault_ip=0x101),
    'far-call-target-limit':dict(code='909a00101b00',steps=1,flags=0x246,live=0x46,fault=13,fault_ip=0x101),
    'far-call-null':dict(code='909a10010000',steps=1,flags=0x246,live=0x46,fault=13,fault_ip=0x101),
    'far-call-warm':dict(code='909a10011b00cd30'+'90'*8+'bb3412cb',steps=5,flags=0x246,live=0x46,next_ip=0x108,registers={3:0x99aa1234},writes=((0x31f8,'06011b00'),),stack_AD=True),
    'far-return-warm':dict(code='909a10011b00cd30'+'90'*8+'36a1f801bb3412cb',steps=6,flags=0x246,live=0x46,next_ip=0x108,registers={0:0xaabb0106,3:0x99aa1234},writes=((0x31f8,'06011b00'),),stack_AD=True),
    'far-memory-warm':dict(code='a10401ff1e0401cd30'+'90'*7+'bb3412cb',steps=5,flags=0x246,live=0x46,next_ip=0x109,registers={0:0xaabb0110,3:0x99aa1234},seeds=((0x4104,0x110),(0x4106,0x1b)),writes=((0x31f8,'07011b00'),),stack_AD=True,final_entries={0xd010:0x34027}),
    'far-jump-warm':dict(code='90ea10011b00'+'90'*10+'bb3412cd30',steps=4,flags=0x246,live=0x46,next_ip=0x115,registers={3:0x99aa1234}),
    'far-call':dict(code='9a10011b00cd30'+'90'*9+'bb3412cb',steps=4,flags=0x246,live=0x46,next_ip=0x107,registers={3:0x99aa1234},writes=((0x31f8,'05011b00'),),stack_AD=True),
    'same-iret':dict(code='6802300e681001cf'+'90'*8+'cd30',steps=5,flags=0x202,live=2,next_ip=0x112,writes=((0x31f6,'10011b000230'),),stack_AD=True),
    'same-iretd':dict(code='666802300100660e66681001000066cf90cd30',steps=6,flags=0x202,live=2,next_ip=0x113,writes=((0x31f0,'100100001b00000002300100'),),stack_AD=True),
    'pf-retry':dict(code='a10001cd30',steps=10,flags=0x246,live=0x46,cr2=0x4100,registers={0:0xaabb1357},page_entries={0xd010:0xdead0198,0xd034:0xd003},final_entries={0xd010:0x34027,0xd034:0xd063},writes=((0x1efe8,'04000000'),(0x1efe4,'ddccbbaa')),retry=True),
    'failed-leaf-A0-source-boundary':dict(code='c706000007d0a10010',steps=1,data_base=0x6000,data_limit=0x1fff,page_entries={0xd018:0xc007,0xd01c:0xdead0198},source_boundary=True),
    'far-return-inner-denied':dict(code='6a08680001cb',steps=2,flags=0x246,live=0x46,fault=13,error=8,fault_ip=0x105,saved_sp=0x1f8,writes=((0x31f8,'00010800'),),stack_AD=True),
    'iret-inner-denied':dict(code='6846026a08680001cf',steps=3,flags=0x246,live=0x46,fault=13,error=8,fault_ip=0x108,saved_sp=0x1f6,writes=((0x31f6,'000108004602'),),stack_AD=True),
    'segment-before-pf':dict(code='a10001',steps=0,flags=0x246,live=0x46,fault=13,data_limit=0xff,page_entries={0xd010:0xdead0198}),
    'pf-cross-kernel-frame':dict(code='a10001',steps=0,flags=0x246,live=0x46,fault=14,error=4,cr2=0x4100,kernel_sp=0x1f008,page_entries={0xd010:0xdead0198,0xd07c:0x6f003},final_entries={0xd07c:0x6f063}),
    'rep-partial-retry':dict(code='b843008ec0b90200befe0fbf0001f3a5cd30',steps=15,flags=0x246,live=0x46,cr2=0x5000,data_limit=0x1fff,extra_descriptor=(0x6000,0xfff,0xf2),seeds=((0x4ffe,0xbbaa),),page_entries={0xd014:0xdead0198,0xd034:0xd003},final_entries={0xd010:0x34027,0xd014:0x35027,0xd018:0x36067,0xd034:0xd063},registers={0:0xaabb0043,1:0x11220000,6:0xabcd1002,7:0x88770104},segment_updates=(('segments',0,0x43),('bases',0,0x6000),('limits',0,0xfff)),writes=((0x6100,'aabb0000'),(0x8a45,'f3'),(0x1efe8,'04000000'),(0x1efe4,'4300bbaa')),retry=True,repair_at=0xd014,repair_value=0x35007),
    'pending-pf':dict(code='b900014975fda10001',steps=513,initial_flags=0x46,flags=0x46,live=0x46,registers={1:0x11220000},fault=14,error=4,cr2=0x4100,fault_ip=0x106,page_entries={0xd010:0xdead0198},clock_tick=True),
    'same-gate16':dict(code='cd31cd30',steps=4,flags=0x246,live=0x46,registers={3:0x99aa1234},same_gate=(0x31,0xe7),seeds=((0x2300,0x34bb),(0x2302,0xcf12)),writes=((0x31f6,'02011b004602'),),stack_AD=True),
    'same-gate32':dict(code='cd31cd30',steps=4,flags=0x246,live=0x46,registers={3:0x99aa1234},same_gate=(0x31,0xef),seeds=((0x2300,0x34bb),(0x2302,0x6612),(0x2304,0x00cf)),writes=((0x31f0,'020100001b00000046020000'),),stack_AD=True),
    'same-GP16':dict(code='fa90cd30',steps=5,flags=0x246,live=0x46,same_gate=(13,0xe7),seeds=((0x2300,0x8336),(0x2302,0xf606),(0x2304,0x0101),(0x2306,0xc483),(0x2308,0xcf02)),writes=((0x31f4,'000001011b004602'),),stack_AD=True),
    'same-GP32':dict(code='fa90cd30',steps=5,flags=0x246,live=0x46,same_gate=(13,0xef),seeds=((0x2300,0x8336),(0x2302,0xf006),(0x2304,0x0101),(0x2306,0xc483),(0x2308,0x6604),(0x230a,0x00cf)),writes=((0x31ec,'00000000010100001b00000046020100'),),stack_AD=True),
    'inport-iopl':dict(code='ba3e02eccd30',steps=3,initial_flags=0x3246,flags=0x3246,live=0x3046,registers={0:0xaabbccff,2:0x5566023e}),
    'inport-bitmap':dict(code='ba3e02eccd30',steps=3,flags=0x246,live=0x46,registers={0:0xaabbccff,2:0x5566023e},allow_ports=(0x23e,)),
    'inport-denied':dict(code='ba3e02ec',steps=1,flags=0x246,live=0x46,registers={2:0x5566023e},fault=13,fault_ip=0x103),
    'data-bit21':dict(code='b843008ed88b1e1000cd30',steps=4,flags=0x246,live=0x46,registers={0:0xaabb0043,3:0x99aa2468},extra_descriptor=(0x6000,0xfffff,0xf2,0xe0),writes=((0x8a45,'f3'),),final_entries={0xd018:0x36027},segment_updates=(('segments',3,0x43),('bases',3,0x6000),('limits',3,0xffffffff),('attributes',3,0xc1))),
    'SS-bit21':dict(code='b843008ed0505b90cd30',steps=6,flags=0x246,live=0x46,registers={0:0xaabb0043,3:0x99aa0043},extra_descriptor=(0x6000,0xfffff,0xf2,0xe0),writes=((0x8a45,'f3'),(0x61fa,'4300')),final_entries={0xd018:0x36067},saved_ss=0x43),
    'NP-data-bit21':dict(code='b843008ed8',steps=1,flags=0x246,live=0x46,registers={0:0xaabb0043},extra_descriptor=(0x6000,0xfffff,0x72,0xe0),fault=11,error=0x40,fault_ip=0x103),
    'code-bit21-closed':dict(code='b843008ec0',steps=1,registers={0:0xaabb0043},extra_descriptor=(0x6000,0xfffff,0xfa,0xe0),descriptor_boundary=True),
    'bootstrap-data-bit21':dict(code='b83412bb010001d8cd30',steps=4,flags=0x206,live=6,registers={0:0xaabb1235,3:0x99aa0001},initial_data_flags=0x20),
    'outer-SS-bit21':dict(code='b83412bb010001d8cd30',steps=4,flags=0x206,live=6,registers={0:0xaabb1235,3:0x99aa0001},initial_stack_flags=0x20),
}

CASES['mov-segment-to-r32-index']=dict(code='bbf40000808cd381e3f8ffffffd1ebcd30',steps=5,
    flags=0x202,live=2,registers={3:0x10})
CASES['mov-segment-to-r16-preserves-high']=dict(code='668cd3cd30',steps=2,
    flags=0x246,live=0x46,registers={3:0x99aa0023})
CASES['mov-segment-prefixed-r32']=dict(code='668cd3cd30',steps=2,
    flags=0x246,live=0x46,registers={3:0x23})
CASES['mov-segment-memory-word']=dict(code='8c1500010000cd30',steps=2,
    flags=0x246,live=0x46,seeds=((0x4102,0xbeef),),writes=((0x4100,'2300'),),data_AD=True)

# Original INT selector table can be GDT or the already loaded LDT. Literal
# same-level frames below still save the original GDT CS,not the handler CS.
EXPAND_DOWN_DS=(('segments',3,0x43),('bases',3,0x6000),('limits',3,0xff),('access',3,0xf7))
CASES['expand-down-lower-valid']=dict(code='b843008ed8a100018b1e0001cd30',steps=5,
    flags=0x246,live=0x46,registers={0:0xaabb1357,3:0x99aa1357},
    extra_descriptor=(0x6000,0xff,0xf6),segment_updates=EXPAND_DOWN_DS,
    seeds=((0x6100,0x1357),),writes=((0x8a45,'f7'),),final_entries={0xd018:0x36027})
CASES['expand-down-limit-before-page']=dict(code='b843008ed8a1ff00',steps=2,
    flags=0x246,live=0x46,registers={0:0xaabb0043},fault=13,fault_ip=0x105,
    extra_descriptor=(0x6000,0xff,0xf6),segment_updates=EXPAND_DOWN_DS,
    writes=((0x8a45,'f7'),),page_entries={0xd018:0xdead0198})
CASES['expand-down-allowed-before-page']=dict(CASES['expand-down-limit-before-page'],
    code='b843008ed8a10001',fault=14,error=4,cr2=0x6100)
CASES['expand-down-16-upper-crossing']=dict(CASES['expand-down-limit-before-page'],
    code='b843008ed8a1ffff',page_entries={})
CASES['expand-down-32-above-64k']=dict(code='b843008ed867a100000100cd30',steps=4,
    flags=0x246,live=0x46,registers={0:0xaabb1234},extra_descriptor=(0x6000,0xff,0xf6,0x40),
    segment_updates=EXPAND_DOWN_DS+(('attributes',3,0x41),),seeds=((0x16000,0x1234),),
    writes=((0x8a45,'f7'),),page_entries={0xd058:0x56007},final_entries={0xd058:0x56067})
CASES['expand-down-32-upper-crossing']=dict(CASES['expand-down-limit-before-page'],
    code='b843008ed86766a1feffffff',extra_descriptor=(0x6000,0xff,0xf6,0x40),
    segment_updates=EXPAND_DOWN_DS+(('attributes',3,0x41),),page_entries={})
# A base ending in 003h puts the first offset of the 16000h page at FFFDh.
# The page starting at the DS base contains the limit, even for a legal read.
CASES['expand-down-memo-unaligned']=dict(CASES['expand-down-32-above-64k'],
    code='b843008ed867a100000100678b1d00000100cd30',steps=5,
    extra_descriptor=(0x6003,0xff,0xf6,0x40),seeds=((0x16003,0x1234),),
    segment_updates=EXPAND_DOWN_DS+(('bases',3,0x6003),('attributes',3,0x41)),
    registers={0:0xaabb1234,3:0x99aa1234},memo_segment=3,memo_intervals={(0xfffd,4095,0)})
CASES['expand-down-memo-limit-page']=dict(CASES['expand-down-lower-valid'],
    extra_descriptor=(0x6000,0xff,0xf6,0x40),
    segment_updates=EXPAND_DOWN_DS+(('attributes',3,0x41),),memo_segment=3,memo_intervals=set())
CASES['expand-down-memo-rep-page-fault']=dict(
    code='b843008ed8bef8dfbf0002b90600f3a5',steps=5,flags=0x246,live=0x46,
    fault=14,error=4,cr2=0x14000,fault_ip=0x10e,
    extra_descriptor=(0x6000,0xff,0xf6,0x40),
    segment_updates=EXPAND_DOWN_DS+(('attributes',3,0x41),),
    seeds=((0x13ff8,0x1122),(0x13ffa,0x3344),(0x13ffc,0x5566),(0x13ffe,0x7788)),
    page_entries={0xd04c:0x53007,0xd050:0xdead0198},physical_pages={0x13:0x53000},
    final_entries={0xd04c:0x53027,0xd010:0x34067},
    registers={0:0xaabb0043,1:0x11220002,6:0xabcde000,7:0x88770208},
    writes=((0x8a45,'f7'),(0x4200,'2211443366558877')),
    memo_segment=3,memo_intervals={(0xd000,4095,0)})
CASES['expand-down-granular-readonly']=dict(code='b843008ed8a10010a30010',steps=3,
    flags=0x246,live=0x46,registers={0:0xaabb1234},fault=13,fault_ip=0x108,
    extra_descriptor=(0x6000,0,0xf4,0x80),
    segment_updates=EXPAND_DOWN_DS+(('limits',3,0xfff),('access',3,0xf5),('attributes',3,0x81)),
    seeds=((0x7000,0x1234),),writes=((0x8a45,'f5'),),page_entries={0xd01c:0x37007},
    physical_pages={7:0x37000},final_entries={0xd01c:0x37027})
CASES['expand-down-rep-source']=dict(code='b843008ed8be0001bf0002b90200f3a5cd30',steps=7,
    flags=0x246,live=0x46,registers={0:0xaabb0043,1:0x11220000,6:0xabcd0104,7:0x88770204},
    extra_descriptor=(0x6000,0xff,0xf6),segment_updates=EXPAND_DOWN_DS,
    seeds=((0x6100,0x1234),(0x6102,0x5678)),writes=((0x8a45,'f7'),(0x4200,'34127856')),
    data_AD=True,final_entries={0xd018:0x36027})
CASES['expand-down-rep-destination-partial']=dict(code='b843008ec0be0001bf0001b90200fdf3a5',steps=6,
    flags=0x646,live=0x446,registers={0:0xaabb0043,1:0x11220001,6:0xabcd00fe,7:0x887700fe},
    fault=13,fault_ip=0x10f,extra_descriptor=(0x6000,0xff,0xf6),
    segment_updates=tuple((field,0,val)for field,_,val in EXPAND_DOWN_DS),
    writes=((0x8a45,'f7'),(0x6100,'5713')),final_entries={0xd010:0x34027,0xd018:0x36067})
CASES['expand-down-after-descriptor-reload']=dict(
    code='b81f008ed88b1e100026c6061d00f68b0e10008ed88b161000',steps=6,
    flags=0x246,live=0x46,registers={0:0xaabb001f,1:0x11222468,3:0x99aa2468},
    data_base=0x5000,ds_ldt=True,segment_updates=(('access',3,0xf7),),
    writes=((0x501d,'f7'),),page_entries={0xd014:0x35007},final_entries={0xd014:0x35067},
    fault=13,fault_ip=0x115)
EXPAND_DOWN_STACK=dict(flags=0x246,live=0x46,saved_ss=0x43,
    extra_descriptor=(0x6000,0xff,0xf6,0x40),final_entries={0xd018:0x36067})
CASES['expand-down-SS32-switch']=dict(EXPAND_DOWN_STACK,
    code='bf4300668ed766bcfc0100006650665bcd30',steps=6,initial_sp=0x80,saved_sp=0x1fc,
    registers={3:0xaabbccdd,7:0x88770043},writes=((0x8a45,'f7'),(0x61f8,'ddccbbaa')))
CASES['expand-down-SS32-warm-page']=dict(CASES['expand-down-SS32-switch'],
    code='bf4300668ed766bcfc1100006650665bcd30',saved_sp=0x11fc,
    page_entries={0xd01c:0x37007},physical_pages={7:0x37000},final_entries={0xd01c:0x37067},
    writes=((0x8a45,'f7'),(0x71f8,'ddccbbaa')))
CASES['expand-down-SS32-pop-memory']=dict(EXPAND_DOWN_STACK,
    code='b84300668ed067668f442404cd30',steps=4,saved_sp=0x200,
    registers={0:0xaabb0043},seeds=((0x61fc,0x1234),(0x61fe,0x5678)),
    writes=((0x8a45,'f7'),(0x6204,'34127856')))
CASES['expand-down-SS32-far-return']=dict(EXPAND_DOWN_STACK,
    code='b843008ed066cb'+'90'*9+'cd30',steps=4,saved_sp=0x204,
    registers={0:0xaabb0043},seeds=((0x61fc,0x110),(0x6200,0x1b)),
    writes=((0x8a45,'f7'),),final_entries={0xd018:0x36027})
CASES['expand-down-SS32-far-return-limit-first']=dict(EXPAND_DOWN_STACK,
    code='b843008ed066cb',steps=2,initial_sp=0xff,fault=12,fault_ip=0x105,
    registers={0:0xaabb0043},page_entries={0xd018:0xdead0198},final_entries={},writes=((0x8a45,'f7'),))
CASES['expand-down-SS32-INT-and-IRETD']=dict(EXPAND_DOWN_STACK,
    code='b843008ed090cd31cd30',steps=7,same_gate=(0x31,0xef),
    registers={0:0xaabb0043,3:0x99aa1234},seeds=((0x2300,0x34bb),(0x2302,0x6612),(0x2304,0xcf)),
    writes=((0x8a45,'f7'),(0x61f0,'080100001b00000046020000')))
CASES['expand-down-SS32-ENTER-allocation-limit']=dict(EXPAND_DOWN_STACK,
    code='b843008ed066c8000100',steps=2,fault=12,fault_ip=0x105,
    registers={0:0xaabb0043},writes=((0x8a45,'f7'),),final_entries={})
CASES['expand-down-SS32-ENTER-LEAVE']=dict(EXPAND_DOWN_STACK,
    code='b843008ed066c810000066c9cd30',steps=5,registers={0:0xaabb0043},
    writes=((0x8a45,'f7'),(0x61f8,'78563412')))
CASES['expand-down-SS16-upper-crossing']=dict(EXPAND_DOWN_STACK,
    code='b843008ed058',steps=2,initial_sp=0xffff,fault=12,fault_ip=0x105,
    extra_descriptor=(0x6000,0xff,0xf6),registers={0:0xaabb0043},writes=((0x8a45,'f7'),),final_entries={})
CASES['expand-down-SS-closed']=dict(code='b843008ed0',steps=1,registers={0:0xaabb0043},
    extra_descriptor=(0x6000,0xff,0xf6),descriptor_boundary=True,descriptor_stop_reason=5)
CASES['nm-expand-down-SS32-return']=dict(EXPAND_DOWN_STACK,
    code='66b843008ed090dd45f890cd30',steps=9,npx_cr0=4,same_gate=(7,0x8f),
    seeds=((0x2300,0x3c81),(0x2302,0x0724),(0x2304,0x0001),(0x2306,0x7500),
        (0x2308,0x8305),(0x230a,0x2404),(0x230c,0xcf03),(0x230e,0x00f4)),
    registers={0:0xaabb0043},writes=((0x8a45,'f7'),(0x61f0,'0a0100001b00000046020100')))

for _name,_base in (('same-gate16-LDT','same-gate16'),('same-gate32-LDT','same-gate32'),('same-GP16-LDT','same-GP16')):
    _c=dict(CASES[_base]);_c.update(gate_ldt=True,same_selector=0x27,ldt_read=True,
        writes=(*_c['writes'],(0x5025,'fb')),final_entries={0xd014:0x35061})
    CASES[_name]=_c
# Interrupt gate clearsIF. CPL3>IOPL0 IRET cannot set it again;the first
# six-byte frame still contains0246,while the later inner INT saves0046.
CASES['same-interrupt16-LDT']=dict(CASES['same-gate16-LDT'],same_gate=(0x31,0xe6),initial_flags=0x246,flags=0x46)
for _name,_cfg in (
    ('limit',dict(same_selector=0x1007,fault=13,error=0x1004)),
    ('NP',dict(ldt_code_access=0x7a,fault=11,error=0x24,ldt_read=True)),
    ('type',dict(ldt_code_access=0xf2,fault=13,error=0x24,ldt_read=True))):
    CASES['same-gate16-LDT-'+_name]=dict(code='cd31',steps=0,flags=0x246,live=0x46,
        fault_ip=0x100,same_gate=(0x31,0xe7),gate_ldt=True,same_selector=0x27)|_cfg

# LAR reads descriptor metadata,not the gate's target. Original LAR table
# admits6/7/E/F;presence is not tested,visibility still uses CPL/RPL/DPL.
for _type in (6,7,14,15):
    for _present in (False,True):
        _access=0x60|_type|(0x80 if _present else 0)
        CASES[f'lar-gate-{_type:X}-P{int(_present)}']=dict(code='b827000f02d8cd30',steps=3,
            initial_flags=0x206,flags=0x246,live=0x46,gate_ldt=True,ldt_code_access=_access,
            ldt_read=True,registers={0:0xaabb0027,3:0x99aa0000|(_access<<8)},final_entries={0xd014:0x35021})
CASES['lar-gate-invisible']=dict(code='b827000f02d8cd30',steps=3,flags=0x206,live=6,
    gate_ldt=True,ldt_code_access=0x0f,ldt_read=True,registers={0:0xaabb0027},final_entries={0xd014:0x35021})
CASES['lar-gate-dword']=dict(CASES['lar-gate-E-P1'],code='b82700660f02d8cd30',registers={0:0xaabb0027,3:0xee00})
CASES['lar-gate-memory']=dict(CASES['lar-gate-E-P1'],code='b82700a300010f021e0001cd30',steps=4,
    writes=((0x4100,'2700'),),data_AD=True)

# These programs include eight CPL0 repair-handler instructions in 'steps'.
# Successful user instructions are MOV+INT,or five setup MOVs+REP+INT.
# The old count-user oracle compared user-only observations with both modes.
CASES['pf-retry']['user_retirements']=2
CASES['rep-partial-retry']['user_retirements']=7
for _iopl in (1,2):
    CASES[f'warm-cli-iopl{_iopl}-denied']=dict(CASES['warm-cli-denied'],initial_flags=(_iopl<<12)|0x246,flags=(_iopl<<12)|0x246,live=(_iopl<<12)|0x46)
    CASES[f'warm-sti-iopl{_iopl}-denied']=dict(CASES['warm-sti-denied'],initial_flags=(_iopl<<12)|0x46,flags=(_iopl<<12)|0x46,live=(_iopl<<12)|0x46)

# Independent CS.D32 encodings; the kernel remains CS32/SS32 in all tests.
CODE32={
    'basic':dict(code='b834120000bb0100000001d8cd30',registers={0:0x1235,3:1}),
    'memory':dict(code='a100010000830500010000018b0d00010000cd30',registers={0:0x1357,1:0x1358},writes=((0x4100,'58130000'),)),
    'stack':dict(code='505bcd30',registers={3:0xaabbccdd},writes=((0x31f8,'ddccbbaa'),)),
    'pushf':dict(code='9c5bcd30',registers={3:0x246},writes=((0x31f8,'46020000'),)),
    'pf-read':dict(code='a100010000'),
    'pf-write':dict(code='c7050001000034120000'),
    'pf-fetch':dict(code='90'),
    'pf-user-supervisor':dict(code='a100010000'),
    'pf-user-readonly':dict(code='c7050001000034120000'),
    'far-call':dict(code='9a100100001b00cd30'+'90'*7+'bb34120000cb',next_ip=0x109,registers={3:0x1234},writes=((0x31f4,'070100001b000000'),)),
}
CODE32_SAME={'cli-denied','sti-denied','cli-allowed','sti-allowed','in-denied','in-allowed','movcr-denied','ud-prefix'}
CODE32_SAME.update(('mov-segment-to-r32-index','mov-segment-to-r16-preserves-high','mov-segment-memory-word'))
CODE32_SAME.add('pf-user-supervisor-clean-stack')
CODE32_SAME.update(('nm-fld-em','nm-same-trap32-return','nm-expand-down-SS32-return'))

# The segment offset remains within its descriptor limit. Only base+offset
# carries out of the 32-bit linear address, which must reach paging at 4100h.
WRAPPED_DS = dict(flags=0x246, live=0x46, data_base=0xfffff000, data_limit=0x6001)
CASES['wrapped-ds-push32'] = dict(WRAPPED_DS, code='ff35005100005bcd30', steps=3,
    seeds=((0x4102,0xa1b2),), registers={3:0xa1b21357},
    writes=((0x31f8,'5713b2a1'),), stack_AD=True, final_entries={0xd010:0x34027})
CASES['wrapped-ds-push32-cross-page'] = dict(WRAPPED_DS,
    code='ff35fe5f00005bcd30', steps=3, registers={3:0x24681357},
    seeds=((0x4ffe,0x1357),(0x5000,0x2468)), writes=((0x31f8,'57136824'),),
    stack_AD=True, page_entries={0xd014:0x35007}, final_entries={0xd010:0x34027,0xd014:0x35027})
CASES['wrapped-ds-push32-limit-before-page'] = dict(WRAPPED_DS,
    code='ff3500510000', steps=0, data_limit=0x5102, fault=13,
    page_entries={0xd010:0x34006})
CASES['wrapped-ds-push32-source-before-stack'] = dict(WRAPPED_DS,
    code='ff3500510000', steps=0, initial_sp=1, fault=14, error=4, cr2=0x4100,
    page_entries={0xd010:0x34006})
CASES['wrapped-ds-mov32'] = dict(WRAPPED_DS, code='a100510000a304510000cd30', steps=3,
    seeds=((0x4102,0xa1b2),), registers={0:0xa1b21357},
    writes=((0x4104,'5713b2a1'),), data_AD=True)
CODE32_SAME.update(name for name in CASES if name.startswith('wrapped-ds-'))

# The bitmap fault read a word at offset 1A0Dh. AVL is separate from
# the high limit nibble. A short segment faults before an absent page.
BITMAP_SELECTOR = (('segments',3,0x43),('bases',3,0x4000),('attributes',3,0x11))
CASES['bitmap-selector-short-limit'] = dict(code='b843008ed8be0d1a8b04', steps=3,
    flags=0x246, live=0x46, fault=13, fault_ip=0x108, registers={0:0xaabb0043,6:0xabcd1a0d},
    extra_descriptor=(0x4000,0x153f,0xf3,0x10),
    segment_updates=BITMAP_SELECTOR+(('limits',3,0x153f),), page_entries={0xd014:0x35006})
CASES['bitmap-selector-high-limit'] = dict(code='b843008ed8be0d1a8b04cd30', steps=5,
    flags=0x246, live=0x46, registers={0:0xaabb5678,6:0xabcd1a0d},
    extra_descriptor=(0x4000,0x1153f,0xf3,0x10),
    segment_updates=BITMAP_SELECTOR+(('limits',3,0x1153f),), seeds=((0x5a0d,0x5678),),
    page_entries={0xd014:0x35007}, final_entries={0xd014:0x35027})
# LAR EAX,[BP]; SHR EAX,8; write AX back as the descriptor rights word.
# The fixture grants CPL3 write access to that table page, as the guest did.
CASES['bitmap-selector-lar-roundtrip'] = dict(CASES['bitmap-selector-high-limit'],
    code='b843005089e5660f02460066c1e808a34500bb43008edbbe0d1a8b043d7856cd30',
    steps=12, data_base=0x8a00, saved_sp=0x1fa, stack_AD=True,
    registers={0:0x5678,3:0x99aa0043,5:0x123401fa,6:0xabcd1a0d},
    writes=((0x31fa,'4300'),(0x8a45,'f311')),
    page_entries={0xd014:0x35007,0xd020:0x8007}, final_entries={0xd014:0x35027,0xd020:0x8067})


# Prime each PTE with a real ring-0 read. The following ring-3 operand uses
# the same linear address through a freshly loaded, expand-down DS.
FLAT_DOWN_ACCESS=dict(flat_cs=True,prime_data_translation=True,flags=0x246,live=0x46,
    registers={0:0x43},extra_descriptor=(0,0xfff,0xf6,0x40),
    segment_updates=(('segments',3,0x43),('bases',3,0),('limits',3,0xfff),
                     ('access',3,0xf7),('attributes',3,0x41)),writes=((0x8a45,'f7'),))
FLAT_DOWN_LOAD='b8430000008ed8'
CASES['flat32-user-supervisor-read']=dict(FLAT_DOWN_ACCESS,
    code=FLAT_DOWN_LOAD+'8b1d00410000',steps=2,fault=14,error=5,cr2=0x4100,fault_ip=0x107,
    page_entries={0xd010:0x34003},final_entries={0xd010:0x34023})
CASES['flat32-user-readonly-write']=dict(FLAT_DOWN_ACCESS,
    code=FLAT_DOWN_LOAD+'891d00410000',steps=2,fault=14,error=7,cr2=0x4100,fault_ip=0x107,
    page_entries={0xd010:0x34005},final_entries={0xd010:0x34025})
CASES['flat32-user-clean-write']=dict(FLAT_DOWN_ACCESS,
    code=FLAT_DOWN_LOAD+'891d00410000cd30',steps=4,
    writes=((0x8a45,'f7'),(0x4100,'ccbbaa99')),final_entries={0xd010:0x34067})
CASES['flat32-user-resident-read']=dict(FLAT_DOWN_ACCESS,
    code=FLAT_DOWN_LOAD+'8b1d00410000cd30',steps=4,
    seeds=((0x4102,0x1234),),registers={0:0x43,3:0x12341357},final_entries={0xd010:0x34027})
CASES['flat32-user-cli-denied']=dict(CASES['cli-denied'],flat_cs=True)
CASES['flat32-user-cli-allowed']=dict(CASES['cli-allowed'],flat_cs=True)
for _name,_opcode in (('cli','fa'),('sti','fb'),('hlt','f4'),('in','e492'),('out','e692'),
                      ('ins','6c'),('outs','6e'),('read-cr','0f20c0'),('write-cr','0f22c0'),
                      ('read-dr','0f21c0'),('write-dr','0f23c0')):
    CASES['flat32-warm-'+_name]=dict(CASES['warm-cli-denied'],flat_cs=True,code='90'+_opcode)
# CPL3 string I/O. Even a device frontier or a bad segment must not
# precede the permission check. No element of a denied REP has executed.
CASES['flat32-ins-bitmap']=dict(flat_cs=True,code='ba92000000bf000100006ccd30',
    steps=4,flags=0x246,live=0x46,registers={2:0x92,7:0x101},allow_ports=(0x92,),
    writes=((0x4100,'02'),),data_AD=True)
CASES['flat32-outs-bitmap']=dict(flat_cs=True,code='ba61000000be000100006eeccd30',
    steps=5,flags=0x246,live=0x46,registers={0:0xaabbcc43,2:0x61,6:0x101},allow_ports=(0x61,),
    seeds=((0x4100,0x43),),final_entries={0xd010:0x34027})
for _op in ('ins','outs'):
    CASES['flat32-'+_op+'-iopl']=dict(CASES['flat32-'+_op+'-bitmap'],
        allow_ports=(),initial_flags=0x3246,flags=0x3246,live=0x3046)
    CASES['flat32-'+_op+'-wide-denied']=dict(flat_cs=True,code='ba3e020000'+('6d' if _op=='ins' else '6f'),
        steps=1,flags=0x246,live=0x46,registers={2:0x23e},allow_ports=(0x23e,0x23f,0x240),
        fault=13,fault_ip=0x105)
    CASES['flat32-'+_op+'-bad-port']=dict(flat_cs=True,code='ba44000000'+('6c' if _op=='ins' else '6e'),
        steps=1,flags=0x246,live=0x46,registers={2:0x44},fault=13,fault_ip=0x105)
CASES['flat32-rep-ins-fault']=dict(flat_cs=True,code='ba92000000bfff0f0000b902000000f36c',
    steps=3,flags=0x246,live=0x46,registers={1:1,2:0x92,7:0x1000},allow_ports=(0x92,),
    writes=((0x4fff,'02'),),data_limit=0x1fff,data_AD=True,page_entries={0xd014:0},
    fault=14,error=6,cr2=0x5000,fault_ip=0x10f)
CASES['flat32-rep-outs-fault']=dict(flat_cs=True,code='ba61000000beff0f0000b902000000f36e',
    steps=3,flags=0x246,live=0x46,registers={1:1,2:0x61,6:0x1000},allow_ports=(0x61,),
    seeds=((0x4ffe,0x4300),),data_limit=0x1fff,page_entries={0xd014:0},
    final_entries={0xd010:0x34027},fault=14,error=4,cr2=0x5000,fault_ip=0x10f)
CASES['flat32-user-pushfd']=dict(CASES['pushf'],**CODE32['pushf'],flat_cs=True)
CASES['flat32-user-popfd']=dict(code='68023000009d9c58cd30',steps=5,flat_cs=True,
    flags=0x202,live=2,registers={0:0x202},writes=((0x31f8,'02020000'),),stack_AD=True)
CASES['flat32-user-rep-page-fault']=dict(CASES['expand-down-memo-rep-page-fault'],
    flat_cs=True,code='b8430000008ed8bef8df0000bf00020000b903000000f3a5',fault_ip=0x116,
    registers={0:0x43,1:1,6:0xe000,7:0x208})

# Vector zero takes a five-dword outer frame with RF and the first prefix
# EIP. DIV and IDIV must leave their inputs and arithmetic flags untouched.
for _name, _code, _steps, _fault_ip, _regs in (
    ('zero-byte', 'b300f6f3', 1, 0x102, {3:0x99aabb00}),
    ('overflow-dword', '90f7f2', 1, 0x101, {}),
    ('signed-min', 'b800000080baffffffffbbfffffffff7fb', 3, 0x10f,
     {0:0x80000000,2:0xffffffff,3:0xffffffff}),
):
    CASES['flat32-divide-'+_name]=dict(code=_code,steps=_steps,flat_cs=True,
        fault=0,fault_ip=_fault_ip,registers=_regs,flags=0x246,live=0x46)
CASES['flat32-divide-zero-prefixed-memory']=dict(flat_cs=True,steps=1,
    code='268b1d0001000026f73504010000',fault=0,fault_ip=0x107,
    registers={3:0x1357},flags=0x246,live=0x46,final_entries={0xd010:0x34027})

# At CPL3 these transfers and selector loads must enter checked decoding
# before touching the guest stack, FLAGS or hidden segment cache.
for _name, _code in (('far-call','9a002100000000'),('far-jump','ea002100000000')):
    CASES['flat32-checked-'+_name]=dict(flat_cs=True,code='90'+_code,steps=1,
        fault=13,fault_ip=0x101,flags=0x246,live=0x46)
for _name, _modrm in (('far-call-memory','1d'),('far-jump-memory','2d')):
    CASES['flat32-checked-'+_name]=dict(flat_cs=True,
        code='8b1d00010000ff'+_modrm+'00010000',steps=1,
        fault=13,fault_ip=0x106,registers={3:0x1357},flags=0x246,live=0x46,
        final_entries={0xd010:0x34027})
for _name, _modrm in (('load-ds','d8'),('load-ss','d0')):
    CASES['flat32-checked-'+_name]=dict(flat_cs=True,code='b8100000008e'+_modrm,
        steps=1,fault=13,error=0x10,fault_ip=0x105,registers={0:0x10},flags=0x246,live=0x46)
CASES['flat32-checked-retf']=dict(flat_cs=True,code='6a006800210000cb',steps=2,
    flags=0x246,live=0x46,fault=13,fault_ip=0x107,saved_sp=0x1f4,stack_AD=True,
    writes=((0x31f4,'0021000000000000'),))
CASES['flat32-checked-iretd']=dict(flat_cs=True,code='68460200006a006800210000cf',steps=3,
    flags=0x246,live=0x46,fault=13,fault_ip=0x10c,saved_sp=0x1f0,stack_AD=True,
    writes=((0x31f0,'002100000000000046020000'),))
CASES['flat32-checked-cs-far-call']=dict(flat_cs=True,
    code='2e8b1d102100002eff1d102100009090571300000000',steps=1,
    flags=0x246,live=0x46,registers={3:0x1357},fault=13,fault_ip=0x107)
CASES['flat32-checked-fs-load-gs']=dict(flat_cs=True,
    code='b8330000008ee066648e2d00010000cd30',steps=4,
    flags=0x246,live=0x46,registers={0:0x33},seeds=((0x4100,0x33),),
    final_entries={0xd010:0x34027},
    segment_updates=tuple((field,index,value) for index in (4,5) for field,value in
        (('segments',0x33),('bases',0x4000),('limits',0xfff),('access',0xf3),('attributes',1))))
CASES['flat32-user-extended-arithmetic']=dict(flat_cs=True,steps=7,
    code='b8330000008ee0640fb61d00010000640fb73d000100008d4c5bff6bd1fdcd30',
    flags=0x246,live=0x46,registers={0:0x33,1:0x104,2:0xfffffcf4,3:0x57,7:0x1357},
    final_entries={0xd010:0x34027},segment_updates=(
        ('segments',4,0x33),('bases',4,0x4000),('limits',4,0xfff),('access',4,0xf3),('attributes',4,1)))
CASES['flat32-fs-code-alias']=dict(flat_cs=True,steps=6,data_base=0x2000,
    code='b8330000008ee064c605600100004464f71517010000bbddccbbaacd30',
    flags=0x246,live=0x46,registers={0:0x33,3:0x55443322},
    writes=((0x2160,'44'),(0x2117,'22334455')),final_entries={0xd008:0x2067},
    segment_updates=(('segments',4,0x33),('bases',4,0x2000),('limits',4,0xfff),
                     ('access',4,0xf3),('attributes',4,1)))
CASES['flat32-fs-movzx-cross-page']=dict(flat_cs=True,steps=3,data_limit=0x1fff,
    code='b8330000008ee0648b1d00010000640fb71dff0f0000',
    flags=0x246,live=0x46,registers={0:0x33,3:0x1357},fault=14,error=4,
    fault_ip=0x10e,cr2=0x5000,page_entries={0xd014:0},final_entries={0xd010:0x34027},
    segment_updates=(('segments',4,0x33),('bases',4,0x4000),('limits',4,0x1fff),
                     ('access',4,0xf3),('attributes',4,1)))

def main():
    p=argparse.ArgumentParser()
    for name in('exe','rom','out'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--paging',action='store_true');p.add_argument('--setup-only',action='store_true')
    p.add_argument('--firmware-debug-vector',action='store_true',help='Require the standalone BIOS INT 68h default')
    p.add_argument('--user-code32',action='store_true');p.add_argument('--user-stack32',action='store_true')
    p.add_argument('--observe-down-memo',action='store_true',help='Check the actual published expand-down offset intervals')
    p.add_argument('--count-user',action='store_true',help='Read-only normal-user retirement observer with a literal count')
    p.add_argument('--require-user-fast',action='store_true',help='Read-only witness of a normalCPL3 tight-lane interval;architectural/RAM literal remains mandatory')
    p.add_argument('--resident-refills',type=int,choices=(0,1),help='Exact protected-user in-lane resident refills')
    p.add_argument('--flat-refill',choices=('inactive','declined','published'),
                   help='Observe the flat32 refill decision for the primed CPL3 operand at 4100h')
    p.add_argument('--checked-user-eip',type=lambda x:int(x,0),
                   help='Require checked decode of the specified flat CPL3 instruction before its effect')
    p.add_argument('--segment-reentry',choices=('checked','fast'),help='Observe the first INC after the literal protected data-segment load;does not alter execution')
    p.add_argument('--segment-source-min',type=int,help='Minimum observed protected-user memo-source admissions;not a replacement for CPU/RAM or fault checks')
    p.add_argument('--descriptor-read-failure',choices=('error','short'),help='Constrained public LDT read failure;native transport stop,never a guest PF')
    p.add_argument('--descriptor-frames',type=int,choices=(3,4),help='Public provider fixture frame count;four retains the code/table/source working set before the failed LDT fill')
    p.add_argument('--far-frame-hits',type=int,help='Exact observed checked protected CALL warm-frame commits;not an architectural oracle')
    p.add_argument('--far-source-min',type=int,help='Minimum actual protected far source-decode admissions;full CPU and RAM literals still required')
    p.add_argument('--descriptor-hits',type=int,help='Exact cached-validation hits for the four literal alternating DS/ES loads only;read-only')
    p.add_argument('--case',choices=CASES,default='basic')
    a=p.parse_args();a.out.mkdir(exist_ok=False);pg=a.paging;case=dict(CASES[a.case])
    assert bool(a.descriptor_read_failure)==bool(case.get('descriptor_provider'))
    if a.descriptor_read_failure:assert pg and not(a.user_code32 or a.user_stack32 or a.setup_only or a.segment_reentry)
    if a.descriptor_frames is not None:assert a.descriptor_read_failure
    if a.user_code32:
        assert a.case in CODE32 or a.case in CODE32_SAME
        case.update(CODE32.get(a.case,{}))
    H=lambda data:hashlib.sha256(data).hexdigest()
    pins={str(q):H(q.read_bytes())for q in(a.exe,a.rom,Path(__file__),ROOT/'scripts/v2_harness.py',ROOT/'scripts/test_v2_core.py',ROOT/'scripts/test_v2_outer_iret.py',*sorted((ROOT/'src/v2').glob('*.inc')))}
    r=dict(PID=os.getpid(),complete=False,scope=__doc__,pins=pins,outer_seconds=120)
    def save():(a.out/'result.json').write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
    def build(src,dst):
        with dst.with_suffix('.stdout').open('xb')as out,dst.with_suffix('.stderr').open('xb')as err:
            child=subprocess.Popen([str(ROOT/'tools/nasm-2.16.03/nasm.exe'),'-f','bin',str(src),'-o',str(dst)],cwd=ROOT,stdout=out,stderr=err)
            r.setdefault('builds',[]).append(dict(PID=child.pid));save();wait=child.wait(timeout=10);r['builds'][-1].update(numeric_wait=wait,forced=False);save();assert wait==0
    def phys(address):
        return ({**{3:0x33000,4:0x34000,5:0x35000,6:0x36000,0x16:0x56000,0x1e:0x5e000,0x1f:0x6f000},**case.get('physical_pages',{})}.get(address>>12,address&~4095)|(address&4095))if pg else address
    try:
        # This is owned fixture code,not original DOS or a utility patch.
        user=bytes.fromhex(case['code']);initial_flags=case.get('initial_flags',0x246)
        regs=[0xaabbccdd,0x11223344,0x55667788,0x99aabbcc,0x16fc0,0x12345678,0xabcdef01,0x88776655]
        initial_sp=case.get('initial_sp',0x1fc);data_limit=case.get('data_limit',0xfff);data_base=case.get('data_base',0x4000)
        flat_cs=case.get('flat_cs',False)
        code_base=0 if flat_cs else 0x2000
        entry_ip=0x2100-code_base
        code_limit=case.get('code_limit',0xfffff if flat_cs else 0xfff)
        user_cs=descriptor(code_base,code_limit,0xfa,
                           0xc0 if flat_cs else 0x40 if a.user_code32 else 0)
        frame=struct.pack('<5I',entry_ip,0x1b,initial_flags,initial_sp,0x23)
        ldt=bytes(24)+descriptor(0x6000,0xfff,0xf2)
        if case.get('gate_ldt'):ldt+=descriptor(0x2000,0xfff,case.get('ldt_code_access',0xfa))
        gdt=bytes(8)+descriptor(0,65535,0x9a,0x40)+descriptor(0,0x1ffff,0x92,0x40)+user_cs+descriptor(0x3000,0xfff,0xf2,(0x40 if a.user_stack32 else 0)|case.get('initial_stack_flags',0))+descriptor(0x8b00,0xff,0x89)+descriptor(data_base,data_limit,0xf2,case.get('initial_data_flags',0))+descriptor(0x5000,0xfff,0x82)
        if 'extra_descriptor'in case:gdt+=descriptor(*case['extra_descriptor'])
        gdtr=0x8a00+len(gdt)
        tss=bytearray(256);struct.pack_into('<I',tss,4,case.get('kernel_sp',0x1f000));struct.pack_into('<H',tss,8,0x10);struct.pack_into('<H',tss,0x66,0x80);tss[0x80:]=bytes([255])*128
        for port in case.get('allow_ports',()):tss[0x80+(port>>3)]&=~(1<<(port&7))
        idt_limit=0x18f if case.get('same_gate')else 0x187
        idt=bytearray(idt_limit+1)
        for vector,offset,access in((0x30,0x8e00,case.get('int_gate',0xee)),(13,0x8e10,0x8e),(6,0x8e20,0x8e),(12,0x8e30,0x8e),(14,0x8e40,0x8e),(11,0x8e50,0x8e)):
            struct.pack_into('<HHBBH',idt,vector*8,offset,8,0,access,0)
        if case.get('fault')==0:
            struct.pack_into('<HHBBH',idt,0,0x8e70,8,0,0x8e,0)
        if case.get('fault')==7:
            struct.pack_into('<HHBBH',idt,7*8,0x8e60,8,0,0x8e,0)
        if case.get('same_gate'):
            vector,access=case['same_gate'];struct.pack_into('<HHBBH',idt,vector*8,0x300,case.get('same_selector',0x1b),0,access,0)
        loader=['cli','xor ax,ax','mov ds,ax','mov es,ax','mov ss,ax','mov sp,7c00h','mov ax,208h','mov bx,8000h','mov cx,2','xor dx,dx','int 13h','jc failed','jmp 0:8000h']
        boot_text='cpu 386\nbits16\norg 7c00h\n'+'\n'.join(loader)+'\nfailed: hlt\ntimes 510-($-$$)db 0\ndw 0aa55h\n'
        src=a.out/'boot.asm';dst=a.out/'boot.sector';src.write_text(boot_text.replace('bits16','bits 16'));build(src,dst);sector=dst.read_bytes()
        real=['xor ax,ax','mov ds,ax','mov es,ax','cld','mov di,7b00h','mov cx,80h','rep stosw','mov si,8900h','mov di,2100h',f'mov cx,{len(user)}','rep movsb']
        for source,target,count in((0x88c0,phys(0x16fc0),len(frame)),(0x8800,phys(0x5000),len(ldt))):
            real +=[f'mov ax,{target>>4}','mov es,ax','xor di,di',f'mov si,{source}',f'mov cx,{count}','rep movsb']
        seeds=((0x4100,0x1357),(0x6010,0x2468))+case.get('seeds',())
        for at,value in seeds:
            address=phys(at);real +=[f'mov ax,{address>>4}','mov es,ax',f'mov word [es:{address&15}],{value}']
        entries={0xc000:0xd007,0xd008:0x2007,0xd00c:0x33007,0xd010:0x34007,0xd014:0x35001,0xd018:0x36007,0xd01c:0x7003,0xd020:0x8003,0xd058:0x56003,0xd078:0x5e003}if pg else{}
        assert pg or not case.get('page_entries')and not case.get('cr2')
        if pg:entries.update(case.get('page_entries',{}))
        for at,value in entries.items():real +=[f'mov dword [{at}],{value}']
        if pg:real +=['mov eax,0c000h','mov cr3,eax']
        initial_cr0=(0x80000011 if pg else 0x11)|case.get('npx_cr0',0)
        real +=[f'lgdt [{gdtr}]',f'lidt [{gdtr+6}]',f'mov eax,{initial_cr0}','mov cr0,eax','jmp dword 8:protected_entry']
        protected=['mov ax,10h','mov ds,ax','mov ss,ax','mov ax,33h','mov es,ax','mov ds,ax','xor ax,ax','mov fs,ax','mov gs,ax','mov ax,28h','ltr ax','mov ax,38h','lldt ax']
        if case.get('prime_data_translation'):
            protected.append('mov eax,[100h]')
        protected +=[f'mov {name},{value}'for name,value in zip(('eax','ecx','edx','ebx','esp','ebp','esi','edi'),regs)]+['push dword 3002h','popfd','iretd']
        data=lambda value:'db '+','.join(str(x)for x in value)+'\n'
        pf_handler='jmp pf_retry'if case.get('retry')else'hlt'
        repair=f'mov dword [ss:{case.get("repair_at",0xd010)}],{case.get("repair_value",0x34007)}'
        setup_text='cpu 386\nbits 16\norg 8000h\n'+'\n'.join(real)+'\ntimes 200h-($-$$)db 0\nbits 32\nprotected_entry:\n'+'\n'.join(protected)+'\ntimes 800h-($-$$)db 0\n'+data(ldt)+'times 8c0h-($-$$)db 0\n'+data(frame)+'times 900h-($-$$)db 0\n'+data(user)+'times 0a00h-($-$$)db 0\n'+data(gdt)+f'dw {len(gdt)-1}\ndd 8a00h\ndw 187h\ndd 8c00h\ntimes 0b00h-($-$$)db 0\n'+data(tss)+data(idt)+'times 0e00h-($-$$)db 0\nhlt\ntimes 0e10h-($-$$)db 0\nhlt\ntimes 0e20h-($-$$)db 0\nhlt\ntimes 0e30h-($-$$)db 0\nhlt\ntimes 0e40h-($-$$)db 0\n'+pf_handler+'\ntimes 0e50h-($-$$)db 0\nhlt\ntimes 0e80h-($-$$)db 0\npf_retry: push eax\n'+repair+'\nmov eax,cr3\nmov cr3,eax\npop eax\nadd esp,4\niretd\ntimes 1000h-($-$$)db 0\n'
        setup_text=setup_text.replace('dw 187h\ndd 8c00h',f'dw {idt_limit}\ndd 8c00h')
        if case.get('fault')==7:
            setup_text=setup_text.replace('times 0e80h','times 0e60h-($-$$)db 0\nhlt\ntimes 0e80h')
        if case.get('fault')==0:
            setup_text=setup_text.replace('times 0e80h','times 0e70h-($-$$)db 0\nhlt\ntimes 0e80h')
        src=a.out/'setup.asm';dst=a.out/'setup.bin';src.write_text(setup_text,encoding='utf-8');build(src,dst);payload=dst.read_bytes();assert len(payload)==4096
        image=(sector+payload).ljust(737280,bytes(1));(a.out/'public.img').write_bytes(image)
        cold=owned_removable_firmware(initial(sector,a.rom.read_bytes(),9));expected=bytearray(cold)
        if a.firmware_debug_vector:expected[0x1a0:0x1a4]=bytes.fromhex('80ff00f0')
        expected[0x8000:0x9000]=payload;expected[0x7b00:0x7c00]=bytes(256);expected[0x2100:0x2100+len(user)]=user
        expected[phys(0x16fc0):phys(0x16fc0)+20]=frame;expected[phys(0x5000):phys(0x5000)+len(ldt)]=ldt;expected[phys(0x4100):phys(0x4100)+2]=bytes.fromhex('5713')
        expected[phys(0x6010):phys(0x6010)+2]=bytes.fromhex('6824')
        for at,value in case.get('seeds',()):expected[phys(at):phys(at)+2]=struct.pack('<H',value)
        expected[phys(0x16fbc):phys(0x16fbc)+4]=struct.pack('<I',0x3002)
        for at,value in((0x8a0d,0x9b),(0x8a15,0x93),(0x8a1d,0xfb),(0x8a25,0xf3),(0x8a2d,0x8b),(0x8a35,0xf3)):expected[at]=value
        for at,value in entries.items():expected[at:at+4]=struct.pack('<I',value)
        if pg:
            for at,value in((0xc000,0xd027),(0xd020,0x8063),(0xd058,0x56063)):expected[at:at+4]=struct.pack('<I',value)
        # Existing owned real disk stub is twelve guest instructions,as in
        # the independent BIOS13 literals. REP is one retired instruction.
        before=len(loader)+12+len(real)+len(protected)
        want=literal(regs,flags=initial_flags,ip=entry_ip,retired=before)
        want.update(CPL=3,cr0=initial_cr0,cr3=0xc000 if pg else 0,segments=[0x33,0x1b,0x23,0x33,0,0],bases=[data_base,0x2000,0x3000,data_base,0,0],limits=[0xfff]*4+[0,0],access=[0xf3,0xfb,0xf3,0xf3,0,0],attributes=[1,1,1,1,0,0],tables=[[len(gdt)-1,0x8a00],[idt_limit,0x8c00]])
        want['registers'][4]=initial_sp;want['limits'][0]=data_limit;want['limits'][3]=data_limit
        if a.user_code32:want['attributes'][1]=0x41
        want['limits'][1]=code_limit
        if flat_cs:
            want['bases'][1]=0
            want['limits'][1]=0xffffffff
            want['attributes'][1]=0xc1
        if a.user_stack32:want['attributes'][2]=0x41
        if not a.setup_only and case.get('descriptor_boundary'):
            want['retired']=before+case['steps'];want['EIP']=0x103
            for index,value in case.get('registers',{}).items():want['registers'][index]=value
            if pg:expected[0xd008:0xd00c]=struct.pack('<I',0x2027)
        elif not a.setup_only and case.get('source_boundary'):
            want['retired']=before+1;want['EIP']=0x106
            expected[0xc000:0xc004]=struct.pack('<I',0xd007)
            expected[0xd008:0xd00c]=struct.pack('<I',0x2027)
            expected[0xd018:0xd01c]=struct.pack('<I',0xc067)
        elif not a.setup_only and case.get('walk_boundary'):
            expected[0xd008:0xd00c]=struct.pack('<I',0x2027)
        elif not a.setup_only and case.get('descriptor_provider'):
            # Source read completes before the LDT page's native transport
            # fails. No selector,hidden cache,guest fault frame or retirement
            # may be published for MOV ES. Present-walk A updates survive.
            want.update(EIP=0x103,retired=before+case['steps'],EFLAGS=case['flags'])
            for index,value in case['registers'].items():want['registers'][index]=value
            for at,value in((0xd008,0x2027),(0xd010,0x34027),(0xd014,0x35021)):
                expected[at:at+4]=struct.pack('<I',value)
        elif not a.setup_only:
            fault=case.get('fault');kernel={0:0x8e70,6:0x8e20,7:0x8e60,11:0x8e50,12:0x8e30,13:0x8e10,14:0x8e40}.get(fault,0x8e00)
            has_error=fault in(11,12,13,14);frame_sp=case.get('kernel_sp',0x1f000)-(24 if has_error else 20)
            saved_flags=case['flags']|(0x10000 if fault is not None else 0)
            saved_ip=case.get('fault_ip',0x100)if fault is not None else case.get('next_ip',0x100+len(user))
            saved_ip+=entry_ip-0x100
            want.update(CPL=0,EIP=kernel+1,EFLAGS=case['live'],retired=before+case['steps']+1)
            want['cr2']=case.get('cr2',0)
            for index,value in case.get('registers',{}).items():want['registers'][index]=value
            want['registers'][4]=frame_sp
            for field,index,value in(('segments',1,8),('segments',2,0x10),('bases',1,0),('bases',2,0),('limits',1,65535),('limits',2,0x1ffff),('access',1,0x9b),('access',2,0x93),('attributes',1,0x41),('attributes',2,0x41)):want[field][index]=value
            if case.get('ds_ldt'):
                for key,value in(('segments',0x1f),('bases',0x6000),('limits',0xfff),('access',0xf3),('attributes',1)):want[key][3]=value
            if case.get('ds_null'):
                for key in('segments','bases','limits','access','attributes'):want[key][3]=0
            for field,index,value in case.get('segment_updates',()):want[field][index]=value
            values=(saved_ip,0x1b,saved_flags,case.get('saved_sp',initial_sp),case.get('saved_ss',0x23))
            if has_error:values=(case.get('error',0),)+values
            for i,value in enumerate(values):expected[phys(frame_sp+i*4):phys(frame_sp+i*4)+4]=struct.pack('<I',value)
            for at,value in case.get('writes',()):expected[phys(at):phys(at)+len(bytes.fromhex(value))]=bytes.fromhex(value)
            if pg:
                if not case.get('code_absent'):expected[0xd008:0xd00c]=struct.pack('<I',0x2027)
                expected[0xd078:0xd07c]=struct.pack('<I',0x5e063)
                if case.get('data_AD'):expected[0xd010:0xd014]=struct.pack('<I',0x34067)
                if case.get('stack_AD'):expected[0xd00c:0xd010]=struct.pack('<I',0x33067)
                if case.get('ds_ldt'):
                    expected[0xd014:0xd018]=struct.pack('<I',0x35061);expected[0xd018:0xd01c]=struct.pack('<I',0x36027)
                elif case.get('ldt_read'):expected[0xd014:0xd018]=struct.pack('<I',0x35021)
                for at,value in case.get('final_entries',{}).items():expected[at:at+4]=struct.pack('<I',value)
        r.update(expected=want,case=a.case,setup_only=a.setup_only,paging=pg,image_SHA256=H(image),expected_system=dict(TR=[0x28,0x8b00,0xff,0x8b,0,1],LDTR=[0x38,0x5000,0xfff,0x82,0,1]));save()
        assert time.monotonic()-START<100
        clock_calls=[0]
        def clock():clock_calls[0]+=1;return int(case.get('clock_tick',False)and clock_calls[0]>=3)
        options={};user_count=[0]
        binary_alu_stack = {}
        if a.case == 'checked-binary-alu' and not a.setup_only:
            from build_v2 import layout
            from unicorn import UC_HOOK_CODE
            from unicorn.x86_const import UC_X86_REG_SP
            from v2_code_map import code_symbols
            binary = a.exe.read_bytes()
            metadata = layout(binary[32:])
            symbols = code_symbols(a.exe.with_name('native.map').read_text(), metadata)
            binary_alu_stack = {0x100: [], 0x102: [], 0x106: []}

            def observe(machine, _pc, _size, _layout):
                arch = 0x10100 + metadata['data_file_offset'] + metadata['arch']
                site = 0x10100 + symbols['v2_checked_binary_modrm']['PC']

                def checked_alu(u, _address, _length, _unused):
                    if u.mem_read(arch + 141, 1)[0] != 3:
                        return
                    ip = int.from_bytes(u.mem_read(arch + 128, 4), 'little')
                    assert ip in binary_alu_stack, ip
                    binary_alu_stack[ip].append(u.reg_read(UC_X86_REG_SP))

                machine.hook_add(UC_HOOK_CODE, checked_alu, begin=site, end=site)

            options = dict(observer=observe, observer_points=('start',))
        fast_entries=[0]
        if a.require_user_fast:
            assert not a.count_user,'Separate interval witness from the old checked-only retirement observer'
            from v2_code_map import code_symbols
            from build_v2 import layout
            from unicorn import UC_HOOK_CODE
            names=code_symbols((a.exe.parent/'native.map').read_text(),layout(a.exe.read_bytes()[32:]));installed=[False]
            def observe(machine,pc,size,m):
                if installed[0]:return
                installed[0]=True;at=0x10100+m['data_file_offset']+m['arch']
                def fast(u,where,n,unused):
                    b=bytes(u.mem_read(at,142))
                    if int.from_bytes(b[116:120],'little')&1 and not int.from_bytes(b[132:136],'little')&0x20000 and b[141]==3:fast_entries[0]+=1
                pos=0x10100+names['v2_tight_begin_fast']['PC'];machine.hook_add(UC_HOOK_CODE,fast,begin=pos,end=pos)
            options=dict(observer=observe,observer_points=('step',))
        if a.count_user:
            from v2_code_map import code_symbols,tight_bias_offset,tight_cursor_ip
            from build_v2 import layout
            from unicorn import UC_HOOK_CODE
            binary=a.exe.read_bytes();native_layout=layout(binary[32:]);bias=tight_bias_offset(binary)
            map_text=(a.exe.parent/'native.map').read_text();names=code_symbols(map_text,native_layout);installed=[False];origin=[None]
            safe_offset=int(re.search(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+v2_direct_safe_end\s*$',map_text,re.M).group(1),16)
            fast={row['PC']for label,row in names.items()if re.fullmatch(r'v2_tight_decode(?:_\d+)?',label)}
            starts=fast|{names[q]['PC']for q in('v2_complex_step.start','v2_checked_step.start')}
            ends={row['PC']for label,row in names.items()if re.fullmatch(r'v2_tight_retire_\d+',label)}|{names[q]['PC']for q in('v2_complex_retire_publish','v2_checked_retire_publish')}
            def observe(machine,pc,size,m):
                if installed[0]:return
                installed[0]=True;at=0x10100+m['data_file_offset']+m['arch']
                def begin(u,where,n,unused):
                    pc=where-0x10100
                    from unicorn.x86_const import UC_X86_REG_SI
                    if pc in fast and u.reg_read(UC_X86_REG_SI)>=int.from_bytes(u.mem_read(0x10100+m['data_file_offset']+safe_offset,2),'little'):return
                    b=bytes(u.mem_read(at,142));ip=tight_cursor_ip(u,m,bias)if pc in fast else int.from_bytes(b[128:132],'little')
                    key=(b[34:36],ip,b[136:140])
                    if origin[0]and not origin[0]['done']and origin[0]['key']==key:return
                    origin[0]=dict(user=bool(int.from_bytes(b[116:120],'little')&1)and not bool(int.from_bytes(b[132:136],'little')&0x20000)and b[141]==3,key=key,done=False)
                def retire(u,where,n,unused):
                    if origin[0]and not origin[0]['done']:
                        origin[0]['done']=True;user_count[0]+=int(origin[0]['user'])
                for pc,callback in tuple((q,begin)for q in starts)+tuple((q,retire)for q in ends):
                    pos=0x10100+pc;machine.hook_add(UC_HOOK_CODE,callback,begin=pos,end=pos)
            options=dict(observer=observe,observer_points=('step','retire'))
        reentry=[]
        if a.checked_user_eip is not None:
            assert case.get('flat_cs') and not options
            from build_v2 import layout
            from unicorn import UC_HOOK_CODE
            from v2_code_map import code_symbols
            symbols=code_symbols(a.exe.with_name('native.map').read_text(),layout(a.exe.read_bytes()[32:]))
            checked_target=[]
            def observe(machine,pc,size,m):
                at=0x10100+m['data_file_offset']+m['arch']
                def entered(u,where,n,decoder):
                    arch=bytes(u.mem_read(at,142))
                    if arch[141]==3 and int.from_bytes(arch[128:132],'little')==a.checked_user_eip:
                        checked_target.append(decoder)
                for decoder in ('v2_complex_step.start','v2_checked_step.start'):
                    site=0x10100+symbols[decoder]['PC']
                    machine.hook_add(UC_HOOK_CODE,entered,user_data=decoder,begin=site,end=site)
            options=dict(observer=observe,observer_points=('start',))
        if a.flat_refill:
            assert pg and not options and case.get('prime_data_translation')
            from build_v2 import layout
            from unicorn import UC_HOOK_CODE
            from unicorn.x86_const import UC_X86_REG_AX, UC_X86_REG_DI
            from v2_code_map import code_symbols
            map_text = a.exe.with_name('native.map').read_text()
            symbols = code_symbols(map_text,layout(a.exe.read_bytes()[32:]))
            rights = int(re.search(r'^\s*\w+\s+(\w+)\s+v2_tlb_page_rights\s*$',map_text,re.M)[1],16)
            tags = int(re.search(r'^\s*\w+\s+(\w+)\s+v2_tlb_tags\s*$',map_text,re.M)[1],16)
            attempts = []
            def observe(machine,pc,size,m):
                data = 0x10100+m['data_file_offset']
                pending = None
                def entered(u,where,n,unused):
                    nonlocal pending
                    address = u.reg_read(UC_X86_REG_AX)<<16 | u.reg_read(UC_X86_REG_DI)
                    pending = None
                    if address==0x4100 and u.mem_read(data+m['arch']+141,1)[0]==3:
                        slot = ((address>>12)&0x7ff)*2
                        pending = dict(tag=int.from_bytes(u.mem_read(data+tags+slot,2),'little'),
                                       rights=int.from_bytes(u.mem_read(data+rights+slot,2),'little'))
                        attempts.append(pending)
                def decision(u,where,n,outcome):
                    nonlocal pending
                    if pending is not None:
                        pending['result'] = outcome
                        pending = None
                for suffix,callback,outcome in (('',entered,None),('.decline',decision,'declined'),
                                                ('.published',decision,'published')):
                    at = 0x10100+symbols['v2_flat32_fill_resident'+suffix]['PC']
                    machine.hook_add(UC_HOOK_CODE,callback,user_data=outcome,begin=at,end=at)
            options = dict(observer=observe,observer_points=('start',))
        if a.segment_reentry:
            assert a.case=='segment-register-reentry'and not(a.count_user or a.require_user_fast or a.user_code32)
            from v2_code_map import code_symbols,tight_bias_offset,tight_cursor_ip
            from build_v2 import layout
            from unicorn import UC_HOOK_CODE
            from unicorn.x86_const import UC_X86_REG_SI
            binary=a.exe.read_bytes();md=layout(binary[32:]);bias=tight_bias_offset(binary)
            text=a.exe.with_name('native.map').read_text();names=code_symbols(text,md)
            safe=int(re.search(r'^\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+v2_direct_safe_end\s*$',text,re.M).group(1),16)
            fast={row['PC']for label,row in names.items()if re.fullmatch(r'v2_tight_decode(?:_\d+)?',label)}
            checked={names[n]['PC']for n in('v2_complex_step.start','v2_checked_step.start')};installed=[False]
            def observe(machine,pc,size,m):
                if installed[0]:return
                installed[0]=True;data=0x10100+m['data_file_offset'];at=data+m['arch']
                def begin(u,where,n,unused):
                    site=where-0x10100;b=bytes(u.mem_read(at,142))
                    if b[141]!=3 or not int.from_bytes(b[116:120],'little')&1 or int.from_bytes(b[132:136],'little')&0x20000:return
                    if site in fast and u.reg_read(UC_X86_REG_SI)>=int.from_bytes(u.mem_read(data+safe,2),'little'):return
                    ip=tight_cursor_ip(u,m,bias)if site in fast else int.from_bytes(b[128:132],'little')
                    if ip==0x105:reentry.append('fast'if site in fast else'checked')
                for site in fast|checked:
                    pos=0x10100+site;machine.hook_add(UC_HOOK_CODE,begin,begin=pos,end=pos)
            options=dict(observer=observe,observer_points=('step',))
        segment_sources={}
        if a.segment_source_min is not None or a.descriptor_hits is not None or a.far_source_min is not None or a.far_frame_hits is not None:
            assert (a.segment_source_min is None or a.segment_source_min>=0)and not(a.count_user or a.require_user_fast or a.segment_reentry)
            if a.descriptor_hits is not None:assert a.case=='descriptor-data-alternation'and a.descriptor_hits>=0
            from v2_code_map import code_symbols
            from build_v2 import layout
            from unicorn import UC_HOOK_CODE
            md=layout(a.exe.read_bytes()[32:]);names=code_symbols(a.exe.with_name('native.map').read_text(),md);installed=[False]
            sites={names[n]['PC']:n for n in('v2_tight_segment_destination','v2_tight_pointer_ready','v2_descriptor_cache_hit','v2_tight_far_protected_target','v2_tight_far_protected_return','v2_complex_protected_far_call.memo_committed','v2_checked_protected_far_call.memo_committed')if n in names}
            def observe(machine,pc,size,m):
                if installed[0]:return
                installed[0]=True;at=0x10100+m['data_file_offset']+m['arch']
                def admitted(u,where,n,unused):
                    b=bytes(u.mem_read(at,142))
                    if b[141]==3 and int.from_bytes(b[116:120],'little')&1 and not int.from_bytes(b[132:136],'little')&0x20000:
                        name=sites[where-0x10100]
                        if name=='v2_descriptor_cache_hit'and int.from_bytes(b[128:132],'little')not in case.get('descriptor_probe_ips',()):return
                        segment_sources[name]=segment_sources.get(name,0)+1
                for site in sites:
                    pos=0x10100+site;machine.hook_add(UC_HOOK_CODE,admitted,begin=pos,end=pos)
            options=dict(observer=observe,observer_points=('step',))
        refills=[]
        if a.resident_refills is not None:
            assert pg and not options
            from build_v2 import layout
            from unicorn import UC_HOOK_CODE
            from v2_code_map import code_symbols
            exe=a.exe.read_bytes()
            names=code_symbols(a.exe.with_name('native.map').read_text(),layout(exe[32:]))
            site=names.get('v2_tight_user_fill_resident.published')
            assert site is not None or not a.resident_refills
            if site:
                at=0x10100+site['PC']
                def observe(machine,pc,size,m):
                    machine.hook_add(UC_HOOK_CODE,lambda *_:refills.append(at),begin=at,end=at)
                options=dict(observer=observe,observer_points=('start',))
        if a.descriptor_read_failure:
            options.update(outer_frame_paragraphs=((a.descriptor_frames or 3)+1)*256,fail=dict(operation='read',position=0x35000,partial=3,error=5 if a.descriptor_read_failure=='error'else None))
        if a.observe_down_memo:
            assert not options and 'memo_intervals' in case
            from build_v2 import layout
            from unicorn import UC_HOOK_CODE
            from unicorn.x86_const import UC_X86_REG_SI
            from v2_code_map import code_symbols
            map_text=a.exe.with_name('native.map').read_text()
            symbols=code_symbols(map_text,layout(a.exe.read_bytes()[32:]))
            ordinal=int(re.search(r'^\s*\w+\s+(\w+)\s+v2_data_segment\s*$',map_text,re.M)[1],16)
            intervals=set()
            def observe(machine,pc,size,m):
                data=0x10100+m['data_file_offset']
                def published(u,where,n,unused):
                    arch=bytes(u.mem_read(data+m['arch'],142))
                    segment=case['memo_segment']
                    if arch[141]!=3 or arch[92+segment]&0x0c!=4 or u.mem_read(data+ordinal,1)[0]!=segment:
                        return
                    entry=bytes(u.mem_read(data+u.reg_read(UC_X86_REG_SI),10))
                    frame,first,span,offset=struct.unpack('<HIHH',entry)
                    if frame:
                        intervals.add((first,span,offset))
                site=0x10100+symbols['v2_scalar_prepare.ready']['PC']
                machine.hook_add(UC_HOOK_CODE,published,begin=site,end=site)
            options=dict(observer=observe,observer_points=('start',))
        from build_v2 import layout
        if layout(a.exe.read_bytes()[32:]).get('external_rom'):
            options['extra_files']={r'C:\TOOLS\GLABIOS.ROM':a.rom.read_bytes()}
        g=run(a.exe.read_bytes(),image,initial_RAM=cold,host_clock=clock,seconds=10,native_guard=64000000,**options)
        r['actual']={k:g[k]for k in('state','system','stop','exit_code','native_error','pending','ISR','shadow','protected_diagnostic','native_completed','actual_native_FLAGS')};save()
        if a.checked_user_eip is not None:
            r['checked_target']={'EIP':a.checked_user_eip,'decoders':checked_target};save()
            assert checked_target,(a.case,a.checked_user_eip)
        if a.descriptor_read_failure:r.update(provider_failures=g['provider_failures'],returned_report=g['report']);save()
        for key in('effective_RAM','scratch','screen'):(a.out/(key+'.gz')).write_bytes(gzip.compress(g[key],mtime=0))
        (a.out/'expected.gz').write_bytes(gzip.compress(expected,mtime=0))
        if binary_alu_stack:
            r['native_checked_alu_stack'] = binary_alu_stack
            r['native_stack_bottom'] = metadata['stack_bottom']
            save()
            assert all(len(entries) == 1 for entries in binary_alu_stack.values()), binary_alu_stack
            stack_pointers = [entries[0] for entries in binary_alu_stack.values()]
            assert min(stack_pointers) >= metadata['stack_bottom'] and len(set(stack_pointers)) == 1, stack_pointers
        assert g['state']==want,(g['state'],want)
        assert g['effective_RAM']==expected,[(hex(i),x,y)for i,(x,y)in enumerate(zip(g['effective_RAM'],expected))if x!=y][:24]
        assert g['system']==r['expected_system']
        if a.observe_down_memo:
            r['expand_down_intervals']=sorted(intervals);save()
            assert intervals==case['memo_intervals'],intervals
        if a.resident_refills is not None:
            r['resident_refills']=len(refills);save();assert len(refills)==a.resident_refills,refills
        if a.flat_refill:
            r['flat_refill_attempts']=attempts;save()
            expected_rights={'flat32-user-supervisor-read':0x5000,'flat32-user-readonly-write':0x4800,
                             'flat32-user-clean-write':0x5800,'flat32-user-resident-read':0x5800}
            assert [t.get('result') for t in attempts]==([] if a.flat_refill=='inactive' else [a.flat_refill]),attempts
            assert all(t['tag']==0 and t['rights']&0x7fff==expected_rights[a.case]|0x34 for t in attempts),attempts
        if a.segment_reentry:
            r['post_segment_INC_lanes']=reentry;save();assert reentry==[a.segment_reentry],reentry
        if a.segment_source_min is not None:
            r['fast_segment_source_admissions']=segment_sources;save();assert sum(v for k,v in segment_sources.items()if k!='v2_descriptor_cache_hit')>=a.segment_source_min,segment_sources
        if a.far_frame_hits is not None:
            r['far_frame_commits']=segment_sources;save();assert sum(v for k,v in segment_sources.items()if k.endswith('.memo_committed'))==a.far_frame_hits,segment_sources
        if a.far_source_min is not None:
            r['fast_far_source_admissions']=segment_sources;save();assert sum(v for k,v in segment_sources.items()if k.startswith('v2_tight_far_protected_'))>=a.far_source_min,segment_sources
        if a.descriptor_hits is not None:
            r['alternating_descriptor_hits']=segment_sources.get('v2_descriptor_cache_hit',0);save();assert r['alternating_descriptor_hits']==a.descriptor_hits,segment_sources
        assert g['actual_native_FLAGS']&0x200,'Guest IF must not disable native host interrupts'
        if a.require_user_fast:
            r['normal_user_fast_entries']=fast_entries[0];save();assert fast_entries[0]>0
        if a.count_user:
            r['normal_user_retirements']=user_count[0];save()
            assert user_count[0]==case.get('user_retirements',case['steps'])
        closed=a.setup_only or case.get('source_boundary')or case.get('descriptor_boundary')or case.get('walk_boundary')
        assert g['native_completed']and g['stop']==(3 if a.descriptor_read_failure else 2 if closed else 1)and g['exit_code']==(2 if closed or a.descriptor_read_failure else 0)
        if a.descriptor_read_failure:
            error=5 if a.descriptor_read_failure=='error'else None
            assert g['native_error']==(error if error is not None else 0xff01)
            assert g['provider_failures']==[dict(operation='read',position=0x35000,requested=4096,actual_partial_bytes=3,error=error,partial_hex='000000')]
            assert g['protected_diagnostic']==dict(vector=65535,error=0,reason=0),'Native transport must not become a guest PF'
        if case.get('source_boundary'):assert g['paging']['reason']==3 and not g['state']['cr2']
        if case.get('walk_boundary'):
            assert g['paging']['reason']==case['walk_boundary'] and not g['state']['cr2']
            assert g['protected_diagnostic']==dict(vector=65535,error=0,reason=0)
        if case.get('descriptor_boundary'):assert g['protected_diagnostic']==dict(vector=65535,error=0,reason=case.get('descriptor_stop_reason',11))
        assert g['pending']==int(case.get('clock_tick',False))and not g['ISR']and not g['shadow']and not g['handles']and not g['allocations']and not g['scratch_exists']and g['INT24_restored']and g['INT09_restored']
        r['complete']=True;save();print('PASS protected-user fixture', 'SETUP_ONLY'if a.setup_only else'POSITIVE', 'PG'+str(int(pg)))
    except BaseException as e:r['error']=repr(e);raise
    finally:r.update(seconds=time.monotonic()-START,source_bookends=all(H(Path(q).read_bytes())==value for q,value in pins.items()));save()


if __name__=='__main__':main()
