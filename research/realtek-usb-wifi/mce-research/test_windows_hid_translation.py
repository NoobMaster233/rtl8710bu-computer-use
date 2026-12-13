#!/usr/bin/env python3
"""Check native hidir report conversion, with kernel resource calls modeled.

Actual HidIrReadCompletion/ShouldSendInputBasedOnActiveInputDevice/FindDecoder/
GetUsageEntry/IsCheckSumValid code executes. This is not Windows kernel input.
"""
import ctypes
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import *

HERE = Path(__file__).resolve().parent
prov = json.loads((HERE / 'hidir/provenance.json').read_text())
pe = (HERE / 'hidir/hidir.sys').read_bytes()
assert hashlib.sha256(pe).hexdigest() == prov['sha256']
h = struct.unpack_from('<I', pe, 0x3c)[0]
o = h + 24
base = struct.unpack_from('<Q', pe, o + 24)[0]
size = struct.unpack_from('<I', pe, o + 56)[0]
headers = struct.unpack_from('<I', pe, o + 60)[0]
image = bytearray(size)
image[:headers] = pe[:headers]
for n in range(struct.unpack_from('<H', pe, h + 6)[0]):
    at = o + struct.unpack_from('<H', pe, h + 20)[0] + n * 40
    va, count, offset = struct.unpack_from('<III', pe, at + 12)
    image[va:va + count] = pe[offset:offset + count]

u = Uc(UC_ARCH_X86, UC_MODE_64)
MEM, STACK, END = 0x500000000, 0x600000000, 0x700000000
DEV, HIDPORT, CTX, DRIVEREXT = (MEM + n for n in (0x1000, 0x2000, 0x3000, 0x4000))
DEC, MDL, IRP, INPUT, OUTPUT, TABLE = (MEM + n for n in (0x5000, 0x6000, 0x7000, 0x8000, 0x9000, 0xa000))
for address, length in ((base, (size + 4095) & ~4095), (MEM, 0x20000), (STACK, 0x10000), (END, 0x2000)):
    u.mem_map(address, length)
u.mem_write(base, bytes(image))

def put32(address, value): u.mem_write(address, struct.pack('<I', value & 0xffffffff))
def put64(address, value): u.mem_write(address, struct.pack('<Q', value))
def get32(address): return struct.unpack('<I', u.mem_read(address, 4))[0]
def get64(address): return struct.unpack('<Q', u.mem_read(address, 8))[0]

put64(0x1c0009000, 0x1c0009000)  # WPP disabled.
assert bytes(u.mem_read(0x1c0005ed0, 2)) == b'\xff\xe0'
put64(0x1c000b190, 0x1c0005ed0)  # Actual CFG dispatch tail jump to RAX.
stubs = {}
for i, (name, address) in enumerate((('IoGetDriverObjectExtension', 0x1c000b080),
    ('KeAcquireSpinLockRaiseToDpc', 0x1c000b100), ('KeReleaseSpinLock', 0x1c000b108),
    ('PoSetSystemState', 0x1c000b138), ('IoFreeMdl', 0x1c000b140), ('ExFreePool', 0x1c000b020))):
    target = END + 0x100 + i * 0x10
    put64(address, target)
    stubs[target] = name
# Resource lifetime and starting another kernel IRP are outside this harness.
stubs[0x1c0002e30] = 'HidIrDecrementPendingRequestCount'
stubs[0x1c0003870] = 'HidIrReadReport_resubmit'
returned = [False]
calls = []

def instruction(uc, pc, size, unused):
    if pc == END:
        returned[0] = True
        uc.emu_stop()
    elif pc in stubs:
        name = stubs[pc]
        calls.append(name)
        if name == 'HidIrReadReport_resubmit':
            uc.mem_write(uc.reg_read(UC_X86_REG_R8), b'\x01')
        uc.reg_write(UC_X86_REG_RAX, DRIVEREXT if name == 'IoGetDriverObjectExtension' else 0)
        sp = uc.reg_read(UC_X86_REG_RSP)
        uc.reg_write(UC_X86_REG_RIP, get64(sp))
        uc.reg_write(UC_X86_REG_RSP, sp + 8)
u.hook_add(UC_HOOK_CODE, instruction)

profiles = {}
for group in json.loads((HERE / 'hidir/keyboard-mouse-registry.json').read_text()):
    if 'CurrentControlSet' not in group['key']:
        continue
    values = {v['name']: v['value'] for v in group['values']}
    if 'Japanese' not in values['RemoteName']:
        profiles['mouse' if 'Mouse' in values['RemoteName'] else 'keyboard'] = values

def configure(kind, body):
    values = profiles[kind]
    u.mem_write(MEM, bytes(0x20000))
    put64(DEV + 0x40, HIDPORT)
    put64(HIDPORT + 0x10, CTX)
    u.mem_write(CTX + 0x4e, b'\x01\x00')
    put64(CTX + 0x50, TABLE)
    put64(TABLE, DEC)
    report_id = int(values['EnablePassThrough'], 0)
    report_length = int(values['ReportLength'], 0)
    # Report payload widths, also visible in the pinned HID report descriptor.
    u.mem_write(CTX + 0x58 + report_id * 2, struct.pack('<H', report_length - 1))
    for name, offset in (('DecoderID', 0), ('CodeSetID', 4), ('CodeBitLen', 8),
                         ('DataShiftBits', 0x28), ('CodeSetNumShiftBits', 0x48),
                         ('CheckSumOperation', 0x7c)):
        put32(DEC + offset, int(values[name], 0))
    for name, offset in (('CodeMatchMask', 0x10), ('CodeMatchValue', 0x18),
                         ('DataMask', 0x20), ('CodeSetNumMask', 0x40)):
        put64(DEC + offset, int(values[name], 0))
    for n in range(4):
        put32(DEC + 0x30 + n * 4, int(values[f'CodeSetNum{n}'], 0))
    put64(DEC + 0x50, TABLE + 0x100)
    mapping = bytes.fromhex(values['ReportMappingTable'])
    u.mem_write(TABLE + 0x100, mapping)
    u.mem_write(DEC + 0x60, struct.pack('<HH', 1, report_length))
    u.mem_write(DEC + 0x72, bytes((1, report_id)))
    put32(DEC + 0x78, report_id)
    for name, offset, address in (('CheckSumWordsMasks', 0x80, TABLE + 0x200),
                                 ('CheckSumWordsShiftBits', 0x88, TABLE + 0x240),
                                 ('CheckSumResultsMasks', 0x98, TABLE + 0x280),
                                 ('CheckSumResultsShiftBits', 0xa0, TABLE + 0x2c0)):
        data = bytes.fromhex(values[name])
        put64(DEC + offset, address)
        u.mem_write(address, data)
    put32(DEC + 0x90, len(bytes.fromhex(values['CheckSumWordsMasks'])) // 8)
    put32(DEC + 0xa8, len(bytes.fromhex(values['CheckSumResultsMasks'])) // 8)
    put64(IRP + 8, MDL)
    u.mem_write(MDL + 10, b'\x01\x00')
    put64(MDL + 0x18, INPUT)
    put64(IRP + 0x38, 24)
    put64(IRP + 0x70, OUTPUT)
    u.mem_write(INPUT, struct.pack('<QQQ', int(values['DecoderID'], 0), body, int(values['CodeBitLen'], 0)))
    return values, report_id, report_length

def actual(kind, body):
    values, report_id, length = configure(kind, body)
    sp = STACK + 0xf008
    put64(sp, END)
    u.reg_write(UC_X86_REG_RSP, sp)
    u.reg_write(UC_X86_REG_RCX, DEV)
    u.reg_write(UC_X86_REG_RDX, IRP)
    u.reg_write(UC_X86_REG_R8, CTX)
    returned[0] = False
    calls.clear()
    u.emu_start(0x1c0003100, 0, count=50000)
    assert returned[0], 'Native hidir report conversion exceeded instruction deadline'
    assert get32(IRP + 0x30) == 0
    count = get64(IRP + 0x38)
    assert count <= 64
    return bytes(u.mem_read(OUTPUT, count)), list(calls)

libpath = HERE.parents[2] / 'firmware/rtl8710bu-usb-hid/mce/build-offline/libmce_codec.so'
lib = ctypes.CDLL(str(libpath))
lib.mce_keyboard_body2.argtypes = (ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8)
lib.mce_keyboard_body2.restype = ctypes.c_uint32
lib.mce_mouse_body.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint8)
lib.mce_mouse_body.restype = ctypes.c_uint32
cases, rejected = [], []
for kind in ('keyboard', 'mouse'):
    for n in range(256):
        if kind == 'keyboard':
            modifiers, first, second = n, (n * 37) % 146, (n * 53) % 146
            body = lib.mce_keyboard_body2(modifiers, first, second)
            expected = bytes((5, modifiers, first, second))
        else:
            dx, dy, buttons = (n % 127) - 63, ((n * 37) % 127) - 63, n % 4
            body = lib.mce_mouse_body(dx, dy, buttons)
            payload = buttons | ((dx & 127) << 2) | ((dy & 127) << 9)
            expected = bytes((7,)) + payload.to_bytes(2, 'little')
        report, used = actual(kind, body)
        assert report == expected, (kind, n, hex(body), report.hex(), expected.hex(), used)
        assert 'HidIrReadReport_resubmit' not in used
        cases.append(dict(kind=kind, n=n, body=hex(body), hid_report=report.hex()))
        broken = body ^ (1 if kind == 'mouse' else 1 << 24)
        report, used = actual(kind, broken)
        assert not report and 'HidIrReadReport_resubmit' in used
        rejected.append(dict(kind=kind, n=n, body=hex(broken)))

result = dict(result='pass', driver_sha256=prov['sha256'],
              codec_sha256=hashlib.sha256(libpath.read_bytes()).hexdigest(),
              report_conversion_cases=len(cases), corrupted_checksum_rejections=len(rejected),
              actual_functions=['HidIrReadCompletion', 'ShouldSendInputBasedOnActiveInputDevice',
                                'HidIrFindDecoder', 'HidIrGetUsageEntry', 'IsCheckSumValid', 'GetHammingCheckSum'],
              modeled_functions=list(stubs.values()), windows_kernel_tested=False,
              usb_transport_tested=False, actual_input_dispatch_tested=False,
              scope='Native Windows hidir converts supplied CIR reports into exact HID report bytes, using stock registry profile. Kernel lifetime/spinlock/power and resubmission operations modeled.',
              keyboard_usage_maximum=145, mouse_axis_range=[-63, 63], cases=cases, rejections=rejected)
(HERE / 'windows-hid-translation-emulation.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({k: v for k, v in result.items() if k not in ('cases', 'rejections')}, indent=2))
