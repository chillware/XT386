"""Build the single-configuration native8086 v2 MZ prototype. Never executes it."""
if not __debug__:
    raise RuntimeError('Refusing optimized Python for the XT386 build')

import time
START = time.monotonic()
import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path
from common import ROOT

SHA = lambda b: hashlib.sha256(b).hexdigest()
NASM = ROOT/'tools/nasm-2.16.03/nasm.exe'
NASM_SHA256 = 'a93276636266516421cc9b422f47476c21f7a2949f1ae251556b2f1d33a3be04'
ROM_SHA256 = '21ad46a0bcf85261c283f9b00d5871984c0c1aabcc8a76d59d1d59bf11ec840d'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_inputs(assembler, firmware):
    require(SHA(assembler) == NASM_SHA256, 'NASM does not match the pinned 2.16.03 executable')
    require(len(firmware) == 8192 and SHA(firmware) == ROM_SHA256, 'Unexpected GLaBIOS image')


MAX_MEASUREMENT_RETIREMENTS = 47000002
NAMES = ('start code_end data_paragraph data_bytes bss_start stack_bottom stack_top '
         'arch arch_end step retire stop error frame_count first_frame physical tags dirty valid '
         'countdown pending isr shadow').split()


def layout(body):
    if body.count(b'V2MZ0001') != 1: raise ValueError('One v2 MZ ABI required')
    fields = dict(zip(NAMES, struct.unpack_from('<23H', body, body.index(b'V2MZ0001')+8)))
    data_base = (fields['code_end']+15)&~15
    translator={}
    if body.count(b'V2CL0001')>1:raise ValueError('Duplicate cold-code marker')
    if body.count(b'V2CL0001')==1:
        c=struct.unpack_from('<2H',body,body.index(b'V2CL0001')+8)
        require(0<c[0]<65536, 'Build check failed: 0<c[0]<65536')
        translator.update(cold_file_offset=data_base,cold_paragraph=data_base//16,
                          cold_bytes=c[0],cold_declared_paragraph=c[1])
        data_base+=(c[0]+15)&~15
    tx_tag=next((tag for tag in (b'V2TX0001',b'V2TX0002')if body.count(tag)==1),None)
    if tx_tag:
        t=struct.unpack_from('<9H',body,body.index(tx_tag)+8)
        translator.update(translator_file_offset=data_base,translator_paragraph=data_base//16,
                        translator_bytes=t[0],tx_declared_paragraph=t[1],
                        tx_entry=t[2],tx_enter_far=t[3],tx_exit=t[4],
                        tx_retired=t[5],tx_blocks=t[6],tx_instructions=t[7],tx_evictions=t[8])
        require(0<t[0]<=65536, 'Build check failed: 0<t[0]<=65536')
        data_base+=(t[0]+15)&~15
        if tx_tag==b'V2TX0002':
            translator.update(zip(('tx_resume','tx_ok','tx_head','tx_patch_count','tx_coverage'),
                                  struct.unpack_from('<5H',body,body.index(tx_tag)+26)))
    if body.count(b'V2TH0001')==1:
        h=struct.unpack_from('<9H',body,body.index(b'V2TH0001')+8)
        translator.update(tx_hash_slots=h[0],tx_hash_entry_bytes=h[1],tx_hash_bytes=h[2],
                          tx_code_cache_offset=h[3]*16,tx_code_cache_bytes=h[4]*16,
                          tx_contexts=h[5],tx_context_bytes=h[6],tx_context_head=h[7],tx_context_chunks=h[8])
    if body.count(b'V2FD0001')==1:
        d=struct.unpack_from('<2H',body,body.index(b'V2FD0001')+8)
        translator.update(device_file_offset=data_base,device_paragraph=data_base//16,
                          device_bytes=d[0],device_declared_paragraph=d[1])
        require(0<d[0]<=65536, 'Build check failed: 0<d[0]<=65536')
        data_base+=(d[0]+15)&~15
    resident = 256+data_base+((fields['stack_top']+15)&~15)
    require(fields['start'] == 0 and 0 < fields['code_end'] <= 65536, "Build check failed: fields['start'] == 0 and 0 < fields['code_end'] <= 65536")
    require(fields['data_bytes'] <= fields['bss_start'] <= fields['data_bytes']+1, "Build check failed: fields['data_bytes'] <= fields['bss_start'] <= fields['data_bytes']+1")
    require(fields['bss_start'] < fields['stack_bottom'] < fields['stack_top'] <= 65520, "Build check failed: fields['bss_start'] < fields['stack_bottom'] < fields['stack_top'] <= 65520")
    require(fields['stack_top']-fields['stack_bottom'] == 2048, "Build check failed: fields['stack_top']-fields['stack_bottom'] == 2048")
    require(fields['arch_end']-fields['arch'] == 142, "Build check failed: fields['arch_end']-fields['arch'] == 142")
    loaded_bytes = data_base+fields['data_bytes']
    if b'V2ST0001' in body:
        require(body.count(b'V2ST0001') == 1, "Build check failed: body.count(b'V2ST0001') == 1")
        startup_size, = struct.unpack_from('<H', body, body.index(b'V2ST0001')+8)
        require(0 < startup_size <= 4096 and loaded_bytes % 16 == 0, 'Build check failed: 0 < startup_size <= 4096 and loaded_bytes % 16 == 0')
        require(fields['physical'] == fields['bss_start'] == fields['data_bytes'], "Build check failed: fields['physical'] == fields['bss_start'] == fields['data_bytes']")
        translator.update(startup_file_offset=loaded_bytes, startup_overlap_bytes=startup_size)
        loaded_bytes += startup_size
    rom_offset = None
    if b'V2RO0001' in body:
        require(body.count(b'V2RO0001') == 1, "Build check failed: body.count(b'V2RO0001') == 1")
        rom_offset, = struct.unpack_from('<I', body, body.index(b'V2RO0001')+8)
        require(rom_offset in (0, 32+loaded_bytes), 'Build check failed: rom_offset in (0, 32+loaded_bytes)')
    require(len(body) == loaded_bytes or (
        rom_offset == 32+loaded_bytes and len(body) == loaded_bytes+8192), 'Build check failed: len(body) == loaded_bytes or ( rom_offset == 32+loaded_bytes and len(body) == loaded_bytes+8192)')
    result = dict(fields, code_bytes=fields['code_end'], code_padding=data_base-fields['code_end'],
                data_file_offset=data_base, BSS_bytes=fields['stack_top']-fields['bss_start'],
                PSP_bytes=256, stack_bytes=2048, DOS_allocation=resident,
                DOS_paragraphs=resident//16, data_segment_spare=65520-((fields['stack_top']+15)&~15))
    result.update(translator)
    if b'V2RF0001' in body:
        require(body.count(b'V2RF0001') == 1 and rom_offset is None, "Build check failed: body.count(b'V2RF0001') == 1 and rom_offset is None")
        result['external_rom'] = True
    if rom_offset is not None:
        result.update(rom_overlay_offset=rom_offset, loaded_body_bytes=loaded_bytes)
    if body.count(b'V2ME0001')==1:
        result.update(zip(('measure_next','measure_count','measure_ticks','stop_at_retired'),struct.unpack_from('<3HI',body,body.index(b'V2ME0001')+8)))
    if body.count(b'V2SM0002')>1:raise ValueError('Duplicate scalar-bank metadata')
    if body.count(b'V2SM0002')==1:
        result.update(zip(('scalar_pages','scalar_entry_bytes','scalar_bank_bytes','scalar_memos','scalar_bank_metadata'),struct.unpack_from('<5H',body,body.index(b'V2SM0002')+8)))
    if body.count(b'V2SM0003')>1:raise ValueError('Duplicate scalar-bank metadata')
    if body.count(b'V2SM0003')==1:
        result.update(zip(('scalar_pages','scalar_entry_bytes','scalar_bank_bytes','scalar_memos','scalar_bank_metadata','scalar_current','scalar_masks'),struct.unpack_from('<7H',body,body.index(b'V2SM0003')+8)))
    if body.count(b'V2SM0004')==1:
        result.update(zip(('scalar_pages','scalar_entry_bytes','scalar_bank_bytes','scalar_memos','scalar_bank_metadata','scalar_current','scalar_masks','scalar_saved_memos','scalar_saved_bank_bytes'),struct.unpack_from('<9H',body,body.index(b'V2SM0004')+8)))
    if body.count(b'V2SM0005')==1:
        result.update(zip(('scalar_pages','scalar_entry_bytes','scalar_bank_bytes','scalar_memos','scalar_bank_metadata','scalar_current','scalar_masks','scalar_saved_memos','scalar_saved_bank_bytes','scalar_saved_active'),struct.unpack_from('<10H',body,body.index(b'V2SM0005')+8)))
    if body.count(b'V2SM0006')==1:
        result.update(zip(('scalar_pages','scalar_entry_bytes','scalar_bank_bytes','scalar_memos','scalar_bank_metadata','scalar_current','scalar_masks','scalar_saved_memos','scalar_saved_bank_bytes','scalar_saved_active','scalar_recent_on_miss'),struct.unpack_from('<11H',body,body.index(b'V2SM0006')+8)))
    if body.count(b'V2SM0007')>1:raise ValueError('Duplicate full-address scalar-bank metadata')
    if body.count(b'V2SM0007')==1:
        result.update(zip(('scalar_pages','scalar_entry_bytes','scalar_bank_bytes','scalar_memos','scalar_bank_metadata','scalar_current','scalar_masks','scalar_saved_memos','scalar_saved_bank_bytes','scalar_saved_active','scalar_recent_on_miss','scalar_hash_fold'),struct.unpack_from('<12H',body,body.index(b'V2SM0007')+8)))
    result['cache_allocation_paragraphs']=struct.unpack_from('<H',body,body.index(b'V2AL0001')+8)[0]if body.count(b'V2AL0001')==1 else 6144
    if b'V2HR0001' in body:
        require(body.count(b'V2HR0001') == 1, "Build check failed: body.count(b'V2HR0001') == 1")
        result['dos_headroom_paragraphs'], = struct.unpack_from('<H', body, body.index(b'V2HR0001')+8)
        require(result['dos_headroom_paragraphs'] in (0, 256), "Build check failed: result['dos_headroom_paragraphs'] in (0, 256)")
    if b'V2BK0002' in body:
        require(body.count(b'V2BK0002')==1 and b'V2BK0001' not in body, "Build check failed: body.count(b'V2BK0002')==1 and b'V2BK0001' not in body")
        banks,=struct.unpack_from('<H',body,body.index(b'V2BK0002')+8)
        require(banks==64, 'Build check failed: banks==64')
        result['backing_banks']=banks
    if body.count(b'V2MC0001')==1:
        result.update(zip(('backing_fills','dirty_spills','zero_fills','touched_pages'),struct.unpack_from('<4H',body,body.index(b'V2MC0001')+8)))
    if body.count(b'V2MW0001')>1:raise ValueError('Duplicate RAM window metadata')
    if body.count(b'V2MW0001')==1:
        names='completed last_end last_length last_distinct total_distinct maximum partial_instructions partial_distinct bitmap references pages'.split()
        result.update(('memory_window_'+k,v)for k,v in zip(names,struct.unpack_from('<11H',body,body.index(b'V2MW0001')+8)))
    if body.count(b'V2PG0001')>1:raise ValueError('Duplicate paging metadata')
    if body.count(b'V2PG0001')==1:
        paging=struct.unpack_from('<14H',body,body.index(b'V2PG0001')+8)
        result['paging_walk_count']=paging[9]
        result.update(zip(('tlb_frames','tlb_tags','tlb_page_rights','tlb_pte_tables'),paging[10:]))
    for tag in (b'V2DC0001',b'V2DP0001',b'V2DL0001',b'V2DU0001',b'V2DA0001',b'V2DE0001',b'V2CM0001',b'V2DM0001',b'V2CB0001',b'V2DO0001'):
        if body.count(tag)>1: raise ValueError('Duplicate native metadata tag '+tag.decode())
    if body.count(b'V2DC0001') == 1:
        names = ('dc_hit dc_miss dc_invalidate dc_flush dc_pages dc_owner dc_current').split()
        result.update(zip(names, struct.unpack_from('<7H', body, body.index(b'V2DC0001')+8)))
    if body.count(b'V2DP0001') == 1:
        names='dc_hit dc_miss dc_invalidate dc_flush dc_owner dc_current dp_fault dp_publish'.split()
        result.update(zip(names,struct.unpack_from('<8H',body,body.index(b'V2DP0001')+8)))
    if body.count(b'V2DL0001') == 1:
        result['dp_link_hit']=struct.unpack_from('<H',body,body.index(b'V2DL0001')+8)[0]
    if body.count(b'V2DU0001') == 1:
        result['dp_uncached']=struct.unpack_from('<H',body,body.index(b'V2DU0001')+8)[0]
    if body.count(b'V2DA0001') == 1:
        result['dp_admit_skip']=struct.unpack_from('<H',body,body.index(b'V2DA0001')+8)[0]
    if body.count(b'V2DE0001') == 1:
        result.update(zip(('dc_clear','dc_epochs','dc_epoch'),struct.unpack_from('<3H',body,body.index(b'V2DE0001')+8)))
    if body.count(b'V2CM0001') == 1:
        names=('dc_memory','dc_memory_immediate','dc_memory_execute','dc_memory_fallback')
        result.update(zip(names,struct.unpack_from('<4H',body,body.index(b'V2CM0001')+8)))
    if body.count(b'V2CB0001') == 1:
        result['dc_branch_execute']=struct.unpack_from('<H',body,body.index(b'V2CB0001')+8)[0]
    if body.count(b'V2DO0001') == 1:
        result['dc_opcode_only']=struct.unpack_from('<H',body,body.index(b'V2DO0001')+8)[0]
    return result


def wrap(body):
    m = layout(body); require(m['data_paragraph']*16 == m['data_file_offset'], "Build check failed: m['data_paragraph']*16 == m['data_file_offset']")
    loaded = m.get('loaded_body_bytes', len(body))
    size = 32+loaded; load_paras = (loaded+15)//16
    if 'rom_overlay_offset' in m:
        require(size == m['rom_overlay_offset'] and len(body) == loaded+8192, "Build check failed: size == m['rom_overlay_offset'] and len(body) == loaded+8192")
    extra = m['DOS_paragraphs']-16-load_paras
    header = struct.pack('<14H',0x5a4d,size%512,(size+511)//512,0,2,extra,0xffff,
                         m['data_paragraph'],m['stack_top'],0,m['start'],0,0x1c,0)+bytes(4)
    return header+body


def build(out, rom, tx_checkpoints=False, diagnostic_main=None, template_translation=False, cga_presentation=False,stop_at_retired=None,banked_backing=True,demand_rom=False,startup_overlap=False,backing_banks=8,external_rom=False):
    if external_rom:
        demand_rom = startup_overlap = True
    require(not template_translation, 'This source distribution supports the interpreter only')
    require(not tx_checkpoints or template_translation, 'Checkpoint seam requires explicit template_translation opt-in')
    require(not (demand_rom and template_translation), 'On-demand ROM is an interpreter-only configuration')
    require(not startup_overlap or demand_rom, 'Startup overlap needs the lean MZ layout')
    require(backing_banks==8 or (backing_banks==64 and banked_backing), 'Extra banks require the banked transport')
    out.mkdir(parents=True, exist_ok=False)
    verify_inputs(NASM.read_bytes(), rom.read_bytes())
    require(rom.read_bytes()[0x987:0x98c] == bytes.fromhex('50e4608ae0'), "Build check failed: rom.read_bytes()[0x987:0x98c] == bytes.fromhex('50e4608ae0')")
    require(rom.read_bytes()[0x1841:0x184d] == bytes.fromhex('fb1eb840008ed8a113001fcf'), "Build check failed: rom.read_bytes()[0x1841:0x184d] == bytes.fromhex('fb1eb840008ed8a113001fcf')")
    require(rom.read_bytes()[0x184d:0x1859] == bytes.fromhex('fb1eb840008ed8a110001fcf'), "Build check failed: rom.read_bytes()[0x184d:0x1859] == bytes.fromhex('fb1eb840008ed8a110001fcf')")
    require(rom.read_bytes()[0x1859:0x1863] == bytes.fromhex('fbb48680fc01f5ca0200'), "Build check failed: rom.read_bytes()[0x1859:0x1863] == bytes.fromhex('fbb48680fc01f5ca0200')")
    main_source=diagnostic_main.resolve()if diagnostic_main else ROOT/'src/v2/main.asm'
    inputs = [*sorted((ROOT/'src/v2').glob('*')), main_source,ROOT/'src/boot3_critical.inc', ROOT/'src/bios_irq.bin',
              NASM, Path(__file__), rom,
              ROOT/'src/host/vga_mode12_latches.inc']
    pins = {str(p.resolve()): SHA(p.read_bytes()) for p in inputs if p.is_file()}
    builds = []
    def nasm(source, target, defines=()):
        require(time.monotonic()-START < 60, 'Build check failed: time.monotonic()-START < 60')
        verify_inputs(NASM.read_bytes(), rom.read_bytes())
        argv = [str(NASM), '-f', 'bin', *defines, '-o', str(target), str(source)]
        with target.with_suffix('.stdout').open('xb') as stdout, target.with_suffix('.stderr').open('xb') as stderr:
            p = subprocess.Popen(argv, cwd=ROOT, stdout=stdout, stderr=stderr)
            receipt = dict(PID=p.pid, argv=argv); builds.append(receipt)
            (out/'builds.json').write_text(json.dumps(builds,indent=2))
            receipt.update(numeric_wait=p.wait(timeout=30), forced=False, EOF=True)
            receipt.update(stdout_bytes=target.with_suffix('.stdout').stat().st_size,
                           stderr_bytes=target.with_suffix('.stderr').stat().st_size)
            (out/'builds.json').write_text(json.dumps(builds,indent=2))
        require(receipt['numeric_wait'] == 0, 'Inspect retained NASM stderr')
    firmware = out/'firmware.bin'; nasm(ROOT/'src/v2/firmware.asm',firmware)
    defines = ['-DV2_ROM_FILE="'+rom.resolve().as_posix()+'"',
               '-DV2_FIRMWARE_FILE="'+firmware.resolve().as_posix()+'"']
    if template_translation:defines+=['-DV2_TEMPLATE_TRANSLATION=1']
    if cga_presentation:defines+=['-DV2_CGA_PRESENTATION=1']
    if tx_checkpoints:defines+=['-DV2_TX_CHECKPOINTS=1']
    if not banked_backing:defines+=['-DV2_SINGLE_BACKING=1']
    if backing_banks==64:defines+=['-DV2_MANY_BACKING_FILES=1']
    if demand_rom:defines+=['-DV2_DEMAND_ROM=1']
    if external_rom:defines+=['-DV2_EXTERNAL_ROM=1']
    if startup_overlap:defines+=['-DV2_STARTUP_OVERLAP=1']
    if stop_at_retired is not None:
        require(1<=stop_at_retired<=MAX_MEASUREMENT_RETIREMENTS and not template_translation, 'Build check failed: 1<=stop_at_retired<=MAX_MEASUREMENT_RETIREMENTS and not template_translation')
        defines+=['-DV2_STOP_AT_RETIRED='+str(stop_at_retired)]
    first = out/'layout.bin'; nasm(main_source,first,defines)
    before = layout(first.read_bytes())
    def overlay_payload(raw, tag, limit):
        marker = raw.index(tag, before['startup_file_offset'])
        size, = struct.unpack_from('<H', raw, marker+8)
        require(0 < size <= limit and size % 2 == 0 and marker+10+size <= len(raw), 'Build check failed: 0 < size <= limit and size % 2 == 0 and marker+10+size <= len(raw)')
        return raw[marker+10:marker+10+size]
    overlays = {}
    if external_rom:
        for label, tag, limit in (('SETTINGS', b'V2MS0001', 512), ('REPORT', b'V2RP0001', 1536)):
            data = overlay_payload(first.read_bytes(), tag, limit)
            checksum = sum(struct.unpack(f'<{len(data)//2}H', data)) & 0xffff
            defines.append(f'-DV2_{label}_SUM={checksum}')
            overlays[tag, limit] = data
    # Existing NASM map mechanism, diagnostic output only. The wrapper adds
    # no instructions or runtime option; byte identity remains checkable.
    wrapper=out/'native-map.asm'
    wrapper.write_text('[map all '+(out/'native.map').resolve().as_posix()+']\n%include "'+main_source.as_posix()+'"\n')
    body = out/'XT386.body'; nasm(wrapper,body,defines+[
        '-DV2_DATA_PARAS='+str(before['data_file_offset']//16),
        '-DV2_TX_PARAS='+str(before.get('translator_paragraph',0)),
        '-DV2_COLD_PARAS='+str(before.get('cold_paragraph',0)),
        '-DV2_DEVICE_PARAS='+str(before.get('device_paragraph',0)),
        '-DV2_STARTUP_PARAS='+str(before.get('startup_file_offset',0)//16),
        '-DV2_RESIDENT_PARAS='+str(before['DOS_paragraphs']),
        '-DV2_ROM_OFFSET='+str(0 if external_rom else 32+first.stat().st_size)])
    raw = body.read_bytes(); actual = layout(raw)
    require(all(overlay_payload(raw, tag, limit) == data for (tag, limit), data in overlays.items()), 'Build check failed: all(overlay_payload(raw, tag, limit) == data for (tag, limit), data in overlays.items())')
    require(actual['code_bytes'] == before['code_bytes'] and actual['DOS_allocation'] == before['DOS_allocation'], "Build check failed: actual['code_bytes'] == before['code_bytes'] and actual['DOS_allocation'] == before['DOS_allocation']")
    if 'translator_paragraph'in actual:require(actual['tx_declared_paragraph']==actual['translator_paragraph'], "Build check failed: actual['tx_declared_paragraph']==actual['translator_paragraph']")
    if 'device_paragraph'in actual:require(actual['device_declared_paragraph']==actual['device_paragraph'], "Build check failed: actual['device_declared_paragraph']==actual['device_paragraph']")
    if 'cold_paragraph'in actual:require(actual['cold_declared_paragraph']==actual['cold_paragraph'], "Build check failed: actual['cold_declared_paragraph']==actual['cold_paragraph']")
    firmware_bytes = rom.read_bytes()
    verify_inputs(NASM.read_bytes(), firmware_bytes)
    exe = wrap(raw+firmware_bytes if demand_rom and not external_rom else raw)
    if external_rom:
        for offset, length in ((0xfc7,11),(0x10b4,16),(0x1ee3,62),(0x1841,34)):
            require(firmware_bytes[offset:offset+length] not in exe, 'Embedded GLaBIOS data')
    (out/'XT386.EXE').write_bytes(exe)
    result = dict(complete=True, SHA256=SHA(exe), bytes=len(exe), layout=actual,template_translation=template_translation,cga_presentation=cga_presentation,translation_checkpoint_test_build=tx_checkpoints,diagnostic_main=str(diagnostic_main)if diagnostic_main else None,banked_backing=banked_backing,
                    demand_rom=demand_rom, startup_overlap=startup_overlap, backing_banks=backing_banks if banked_backing else 1, source_pins=pins, source_bookends=all(SHA(Path(k).read_bytes()) == v for k,v in pins.items()),
                  seconds=time.monotonic()-START, executed=False,
                  qualification='Assembled single-configuration v2 MZ; assembly alone proves no guest execution,ISA completeness or speed. '+('The opt-in translation cache arena is allocated; 'if actual['cache_allocation_paragraphs']else'The inactive translation arena is not allocated; ')+'implemented forms,correctness and performance are recorded separately. executed=False describes this build operation only.')
    (out/'result.json').write_text(json.dumps(result,indent=2)+'\n'); require(result['source_bookends'], "Build check failed: result['source_bookends']")
    return result


if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--rom',type=Path,required=True)
    p.add_argument('--tx-checkpoints',action='store_true',help='Test only:exit before a translated block would skip an exact65536 checkpoint;off in measured build')
    p.add_argument('--template-translation',action='store_true',help=argparse.SUPPRESS)
    p.add_argument('--diagnostic-main',type=Path,help='Explicit owned source overlay for a diagnostic build;original sources remain unchanged')
    p.add_argument('--cga-presentation',action='store_true',help='Historical stored CRTC/CGA presentation instead of native VGA port forwarding')
    p.add_argument('--stop-at-retired',type=int,help='Explicit measurement binary:normal report/cleanup at this exact instruction boundary;per-million outer clock stamps,not guest completion')
    p.add_argument('--demand-rom',action='store_true',help='Keep the firmware image in the executable file and load virtual ROM pages on demand')
    p.add_argument('--external-rom',action='store_true',help='Build the lean release that reads GLABIOS.ROM beside XT386.EXE')
    p.add_argument('--startup-overlap',action='store_true',help='With --demand-rom, discard one-time command code into the physical page table')
    backing = p.add_mutually_exclusive_group()
    backing.add_argument('--banked-backing', dest='banked_backing', action='store_true', help='Default: eight independently owned 1 MiB backing files')
    backing.add_argument('--single-backing', dest='banked_backing', action='store_false', help='Use one 8 MiB file for transport comparisons')
    p.add_argument('--backing-banks',type=int,choices=(8,64),default=8,help='Select 64 smaller files for the owned DOS timing profile with a larger FILES table')
    p.set_defaults(banked_backing=True)
    a=p.parse_args();r=build(a.out,a.rom,a.tx_checkpoints,a.diagnostic_main,a.template_translation,a.cga_presentation,a.stop_at_retired,a.banked_backing,a.demand_rom,a.startup_overlap,a.backing_banks,a.external_rom);print(json.dumps({k:r[k]for k in ('SHA256','bytes','layout','executed')}))
