"""Cold literal protected word gate frames for IRQ0, software INT and faults."""
import argparse
import json
from pathlib import Path
import struct
import subprocess

from common import ROOT
from test_bios_post import initial
from test_v2_core import SHA, literal
from test_v2_floppy_media import owned_removable_firmware
from test_v2_outer_iret import descriptor
from v2_harness import run


CASES = {
    'same-interrupt': {},
    'same-trap': {'gate_access': 0x87},
    'same-split': {'user_sp': 0x1004},
    'same-iret': {'returns': True},
    'absent-gate': {'gate_access': 0x06, 'fault': (11, 0x103)},
    'absent-code': {'code_access': 0x7a, 'fault': (11, 0x29)},
    'inner-legacy': {'inward': True},
    'inner-split': {'inward': True, 'kernel_sp': 0x1004},
    'inner-iret': {'inward': True, 'returns': True},
    'int11-inner': {'software': True, 'inward': True},
    'int11-trap': {'software': True, 'inward': True, 'gate_access': 0xe7},
    'int11-cross-iret': {'software': True, 'inward': True, 'kernel_sp': 0x1004, 'returns': True},
    'int11-pending': {'software': True, 'inward': True, 'pending': True},
    'int11-same': {'software': True},
    'int11-gate-dpl': {'software': True, 'inward': True, 'gate_access': 0x86, 'fault': (13, 0x8a)},
    'int11-absent-gate': {'software': True, 'inward': True, 'gate_access': 0x66, 'fault': (11, 0x8a)},
    'ud-inner': {'invalid': True, 'inward': True},
    'ud-inner-prefix': {'invalid': True, 'prefix': True, 'inward': True, 'pending': True},
    'ud-inner-trap': {'invalid': True, 'inward': True, 'kernel_sp': 0x1004, 'gate_access': 0x87},
    'gp-retf-inner': {'error_frame': 'gp', 'inward': True, 'gate_access': 0xe6},
    'gp-retf-trap-prefix': {'error_frame': 'gp', 'prefix': True, 'inward': True, 'gate_access': 0x87},
    'gp-retf-cross-pending': {'error_frame': 'gp', 'inward': True, 'kernel_sp': 0x1004, 'pending': True},
    'ss-operand-inner': {'error_frame': 'ss', 'inward': True},
    'np-gate-inner': {'error_frame': 'np', 'inward': True},
}


def check(exe, rom, out, case):
    out.mkdir()
    inward = case.get('inward', False)
    returns = case.get('returns', False)
    software = case.get('software', False)
    invalid = case.get('invalid', False)
    error_frame = case.get('error_frame')
    synchronous = software or invalid or error_frame
    queued = case.get('pending', False)
    fault = case.get('fault')
    user_sp = case.get('user_sp', 0x200)
    kernel_sp = case.get('kernel_sp', 0x300)
    gate_access = case.get('gate_access', 0xe6 if software else 0x86)
    code_access = case.get('code_access', 0x9a if inward else 0xfa)
    gate_address = 0x9030 if invalid else 0x9088 if software else 0x9100
    flags = 0x3046 if queued else 0x3246
    error_code, fault_offset, retired_before_fault, user_stack_delta = None, 0, 0, 0
    extra_entry = {}
    if error_frame == 'gp':
        # Push RPL0 CS then a return IP, and attempt a CPL3 RETF. The two
        # pushes retire; the illegal return leaves its original user stack.
        gate_address, fault_vector, error_code = 0x9068, 13, 8
        prefix = b'\x26' if case.get('prefix') else b''
        guest = bytes.fromhex('6a08680c14') + prefix + b'\xcb\xf4'
        fault_offset, retired_before_fault, user_stack_delta = 5, 2, 4
    elif error_frame == 'ss':
        gate_address, fault_vector, error_code = 0x9060, 12, 0
        guest = bytes.fromhex('36a1ff1ff4')  # word read at SS:1FFF
    elif error_frame == 'np':
        gate_address, fault_vector, error_code = 0x9058, 11, 0x92
        guest = bytes.fromhex('cd12f4')
        extra_entry[0x9090] = struct.pack('<HHBBH', 0xf0, 0x28, 0, 0x66, 0)
    elif invalid:
        guest = (b'\x26' if case.get('prefix') else b'') + b'\x0f\xff\xf4'
    else:
        guest = b'\xcd\x11\xf4' if software else b'\xf4'
    idt_limit = max(gate_address, *extra_entry) - 0x9000 + 7 if extra_entry else gate_address - 0x9000 + 7
    gate = struct.pack('<HHBBH', 0xf0, 0x28, 0, gate_access, 0)
    handler = (bytes.fromhex('b8efbe') if synchronous else bytes.fromhex('b82000e620')) + (b'\xcf' if returns else b'\xf4')
    if inward and not returns and gate_access & 1:
        handler=handler[:-1]+b'\xfa\xf4'
    gdt = b''.join((bytes(8), descriptor(0, 65535, 0x9a), descriptor(0, 65535, 0x92),
                   descriptor(0x2000, 0xfff, 0xfa), descriptor(0x3000, 0x1fff, 0xf2),
                   descriptor(0x4000, 0xfff, code_access), descriptor(0x5000, 0x2b, 0x81),
                   descriptor(0x6000, 0x1fff, 0x92)))
    bootstrap = [
        'cli',
        # Keep external IRQ0 distinct from the #DF vector during fault entry.
        'mov al,13h', 'out 20h,al', 'mov al,20h', 'out 21h,al', 'mov al,1', 'out 21h,al',
        f'mov dword [{gate_address}],{int.from_bytes(gate[:4], "little")}',
        f'mov dword [{gate_address+4}],{int.from_bytes(gate[4:], "little")}',
        f'mov dword [40f0h],{int.from_bytes(handler[:4], "little")}',
        f'mov dword [40f4h],{int.from_bytes(handler[4:], "little")}',
        f'mov dword [2100h],{int.from_bytes(guest[:4], "little")}' if synchronous else 'mov byte [2100h],0f4h',
        *[f'mov byte [{0x2100+i}],{value}' for i, value in enumerate(guest) if i >= 4],
        *[f'mov dword [{address+offset}],{int.from_bytes(entry[offset:offset+4], "little")}'
          for address, entry in extra_entry.items() for offset in (0, 4)],
        'lgdt [7d00h]', 'lidt [7d06h]', 'mov eax,11h', 'mov cr0,eax', 'jmp 8:entry',
        'entry:', 'mov ax,10h', 'mov ds,ax', 'mov ss,ax', 'xor ax,ax', 'mov fs,ax', 'mov gs,ax',
    ]
    if inward:
        bootstrap += [f'mov word [5002h],{kernel_sp}', 'mov word [5004h],38h',
                      'mov ax,30h', 'ltr ax']
    bootstrap += [
        'mov ax,23h', 'mov es,ax', 'mov ds,ax', 'mov cx,300', 'again: loop again',
        'push word 3002h', 'popf', 'push word 23h', f'push word {user_sp}',
        f'push word {flags}', 'push word 1bh', 'push word 100h', 'iret',
    ]
    source = ('cpu 386\nbits 16\norg 7c00h\n' + '\n'.join(bootstrap)
              + f'\ntimes 100h-($-$$) db 0\ndw 63\ndd 7d0ch\ndw {idt_limit}\ndd 9000h\n'
              + 'db ' + ','.join(map(str, gdt)) + '\ntimes 510-($-$$) db 0\ndw 0aa55h\n')
    asm, binary = out/'irq.asm', out/'irq.sector'
    asm.write_text(source, encoding='ascii')
    subprocess.run([ROOT/'tools/nasm-2.16.03/nasm.exe', '-f', 'bin', asm, '-o', binary],
                   check=True, timeout=10)
    sector = binary.read_bytes()
    cold = owned_removable_firmware(initial(sector, rom, 9))
    before = len(bootstrap) - 1 + 299  # The entry label is not an instruction.
    want = literal([0x23, 0, 0, 0, user_sp, 0, 0, 0], flags=flags, ip=0x100, retired=before)
    want.update(cr0=0x11, CPL=3, segments=[0x23, 0x1b, 0x23, 0x23, 0, 0],
                bases=[0x3000, 0x2000, 0x3000, 0x3000, 0, 0],
                limits=[0x1fff, 0xfff, 0x1fff, 0x1fff, 0, 0],
                access=[0xf3, 0xfb, 0xf3, 0xf3, 0, 0], attributes=[1, 1, 1, 1, 0, 0],
                tables=[[63, 0x7d0c], [idt_limit, 0x9000]])
    expected_ram = bytearray(cold)
    writes = {gate_address: gate, 0x40f0: handler, 0x2100: guest,
              0x7bf6: struct.pack('<5H', 0x100, 0x1b, flags, user_sp, 0x23), **extra_entry}
    accessed = {0x7d19: 0x9b, 0x7d21: 0x93, 0x7d29: 0xfb, 0x7d31: 0xf3}
    if inward:
        writes[0x5002] = struct.pack('<HH', kernel_sp, 0x38)
        accessed[0x7d41] = 0x83
    if not fault:
        return_ip = 0x102 if software else 0x100 + fault_offset
        saved_sp = user_sp - user_stack_delta
        frame = (return_ip, 0x1b, flags, saved_sp, 0x23) if inward else (return_ip, 0x1b, flags)
        if error_code is not None:
            frame = (error_code, *frame)
        if user_stack_delta:
            writes[0x3000 + saved_sp] = struct.pack('<HH', 0x140c, 8)
        sp = (kernel_sp if inward else user_sp) - 2*len(frame)
        writes[(0x6000 if inward else 0x3000)+sp] = struct.pack('<'+'H'*len(frame), *frame)
        accessed[0x7d39] = code_access | 1
        if inward:
            accessed[0x7d49] = 0x93
        want['registers'][0] = 0xbeef if synchronous else 0x20
        want['retired'] += retired_before_fault + (1 if invalid or error_frame else 2)
        if returns:
            want['retired'] += 1
            want['EIP'] = return_ip
        else:
            want.update(EIP=(0xf3 if synchronous else 0xf5)+int(inward), CPL=0 if inward else 3,
                        EFLAGS=flags if gate_access & 1 else flags & ~0x200)
            want['registers'][4] = sp
            want['segments'][1] = 0x28 if inward else 0x2b
            want['bases'][1] = 0x4000
            want['access'][1] = code_access | 1
            if inward:
                if gate_access & 1:
                    want['EIP']+=1
                    want['EFLAGS'] &= ~0x200
                    want['retired']+=1
                want['retired'] += 1  # HLT is privileged, so only CPL0 retires it.
                want['segments'][2], want['bases'][2], want['access'][2] = 0x38, 0x6000, 0x93
    for at, value in accessed.items():
        writes[at] = bytes([value])
    for at, value in writes.items():
        expected_ram[at:at+len(value)] = value

    samples = 0

    def clock():
        nonlocal samples
        samples += 1
        return int((queued or not synchronous) and samples>=3)

    actual = run(exe, sector + bytes(737280-512), initial_RAM=cold, host_clock=clock,
                 seconds=10, native_guard=32000000)
    record = dict(EXE=SHA(exe), expected=want,
                  actual={key:actual[key] for key in ('state', 'system', 'stop', 'exit_code',
                          'protected_diagnostic', 'pending', 'ISR', 'shadow', 'GP_delivery')},
                  RAM_equal=actual['effective_RAM']==expected_ram,
                  backing_equal=actual['scratch']==bytes(8388608))
    receipt = out/'result.json'
    receipt.write_text(json.dumps(record, indent=2)+'\n', encoding='utf-8')
    assert actual['state']==want, (actual['state'], want)
    assert record['RAM_equal'] and record['backing_equal']
    assert actual['system']==dict(TR=[0x30, 0x5000, 0x2b, 0x83, 0, 1] if inward else [0]*6, LDTR=[0]*6)
    expected_stop = 1 if not fault and inward and not returns else 5
    assert actual['stop'] == expected_stop
    if fault:
        assert actual['protected_diagnostic']==dict(vector=fault[0], error=fault[1], reason=0)
    assert actual['pending']==int(queued or bool(fault and not software)) and actual['ISR']==actual['shadow']==0
    assert ('IRQCOUNT=00000000' if fault or synchronous else 'IRQCOUNT=00000001') in actual['report']
    if invalid:
        delivery = actual['GP_delivery']
        assert (delivery['count'], delivery['depth'], delivery['primary_vector'], delivery['first_length']) == (1, 0, 6, len(guest)-1)
    if error_frame:
        delivery = actual['GP_delivery']
        assert (delivery['count'], delivery['depth'], delivery['primary_vector'], delivery['primary_error']) == (1, 0, fault_vector, error_code)
    assert actual['native_completed'] and not any(actual[k] for k in ('handles','allocations','scratch_exists'))
    assert actual['INT24_restored'] and actual['INT09_restored'] and actual['input_unchanged']
    record['PASS'] = True
    receipt.write_text(json.dumps(record, indent=2)+'\n', encoding='utf-8')
    print('PASS', out.name, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('exe', 'rom', 'out'):
        parser.add_argument('--'+key, type=Path, required=True)
    parser.add_argument('--only', nargs='+', choices=CASES)
    args = parser.parse_args()
    args.out.mkdir()
    exe, rom = args.exe.read_bytes(), args.rom.read_bytes()
    for name, case in CASES.items():
        if args.only is None or name in args.only:
            check(exe, rom, args.out/name, case)


if __name__=='__main__':
    main()
