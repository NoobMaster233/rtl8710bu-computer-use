#!/usr/bin/env python3
"""Run stock circlass MCIR timing decoder instructions on our C codec output.

No Windows kernel, USB device, host controller, input dispatch, or live input is
involved. Decoder configuration comes from a pinned stock registry manifest;
actual decoder and report-ring functions execute without replacement stubs.
"""
from pathlib import Path
import ctypes
import hashlib
import json
import struct
import xml.etree.ElementTree as ET

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8

HERE = Path(__file__).resolve().parent
PROV = json.loads((HERE / 'circlass/provenance.json').read_text())
raw = (HERE / 'circlass/circlass.sys').read_bytes()
assert hashlib.sha256(raw).hexdigest() == PROV['sha256']
profile_file=HERE/'circlass/keyboard-mouse-registry.json'
profiles=json.loads(profile_file.read_text())
assert set(profiles)=={'keyboard','mouse'}

h = struct.unpack_from('<I', raw, 0x3c)[0]
o = h + 24
base = struct.unpack_from('<Q', raw, o + 24)[0]
size = struct.unpack_from('<I', raw, o + 56)[0]
headers = struct.unpack_from('<I', raw, o + 60)[0]
image = bytearray(size)
image[:headers] = raw[:headers]
for n in range(struct.unpack_from('<H', raw, h + 6)[0]):
    at = o + struct.unpack_from('<H', raw, h + 20)[0] + n * 40
    va, count, offset = struct.unpack_from('<III', raw, at + 12)
    image[va:va + count] = raw[offset:offset + count]

u = Uc(UC_ARCH_X86, UC_MODE_64)
CTX, RING, STACK, END = 0x500000000, 0x500004000, 0x600000000, 0x700000000
for address, count in ((base, (size + 4095) & ~4095), (CTX, 0x10000), (STACK, 0x10000), (END, 4096)):
    u.mem_map(address, count)
u.mem_write(base, bytes(image))
u.mem_write(END, b'\x90\xeb\xfe')

def put32(address, value):
    u.mem_write(address, struct.pack('<I', value & 0xffffffff))

def put64(address, value):
    u.mem_write(address, struct.pack('<Q', value))

def get32(address):
    return struct.unpack('<I', u.mem_read(address, 4))[0]

put64(0x1c000e118, 0x1c000e118)  # Disable WPP logging, as in an untraced driver.
returned = [False]
def instruction(uc, pc, size, unused):
    if pc == END:
        returned[0] = True
        uc.emu_stop()
u.hook_add(UC_HOOK_CODE, instruction)

def actual(function, sample=0):
    sp = STACK + 0xf008
    put64(sp, END)
    u.reg_write(UC_X86_REG_RSP, sp)
    u.reg_write(UC_X86_REG_RCX, CTX)
    u.reg_write(UC_X86_REG_RDX, sample & 0xffffffff)
    u.reg_write(UC_X86_REG_R8, 0)
    returned[0] = False
    u.emu_start(function, 0, count=20000)
    assert returned[0], 'Native circlass decoder exceeded its instruction deadline'

def configure(kind):
    profile = profiles[kind]
    u.mem_write(CTX, bytes(0x10000))
    put64(CTX, RING)
    assert profile['DecoderType'] == 'BiPhase' and profile['BitOrder'] == 'MSBFirst'
    put32(CTX + 8, 2)
    for name, offset in (('DecoderID', 0xc), ('CodeMinBits', 0x10), ('CodeMaxBits', 0x14),
                         ('MaxRepeatPauseInterval', 0x10c), ('MaxRepeatTimeout', 0x110)):
        put32(CTX + offset, int(profile[name], 0))
    for name, offset in (('HasInitialData', 0x94), ('HasRepeatData', 0xc4), ('HasFinalData', 0xf4),
                         ('SuppressRepeatPacketFilter', 0x114), ('AllowSimultaneousKeys', 0x115)):
        u.mem_write(CTX + offset, bytes([int(profile.get(name, '0'), 0) != 0]))
    pointer = CTX + 0x400
    for prefix, offset, count_offset in (('OnePattern', 0x20, None), ('ZeroPattern', 0x30, None),
                                        ('InitPrefixPattern', 0x80, 0x90), ('InitSuffixPattern', 0x98, 0xa8),
                                        ('RepeatPrefixPattern', 0xb0, 0xc0), ('RepeatSuffixPattern', 0xc8, 0xd8),
                                        ('FinalPrefixPattern', 0xe0, 0xf0), ('FinalSuffixPattern', 0xf8, 0x108)):
        count = None
        for suffix, delta in (('Min', 0), ('Max', 8)):
            if prefix + suffix not in profile:
                continue
            values = [int(v) for v in profile[prefix + suffix].split()]
            assert count is None or count == len(values)
            count = len(values)
            put64(CTX + offset + delta, pointer)
            u.mem_write(pointer, struct.pack('<' + 'i' * count, *values))
            pointer += 0x80
        if count_offset is not None:
            put32(CTX + count_offset, count or 0)
    actual(0x1c00040f8)  # Actual DecoderReset -> NextState, not a modeled state machine.

libpath = HERE.parents[2] / 'firmware/rtl8710bu-usb-hid/mce/build-offline/libmce_codec.so'
lib = ctypes.CDLL(str(libpath))
lib.mce_keyboard_body2.argtypes = (ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8)
lib.mce_keyboard_body2.restype = ctypes.c_uint32
lib.mce_mouse_body.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint8)
lib.mce_mouse_body.restype = ctypes.c_uint32
lib.mce_mcir2_raw.argtypes = (ctypes.c_int, ctypes.c_uint32, ctypes.c_uint, ctypes.c_void_p, ctypes.c_size_t)
lib.mce_mcir2_raw.restype = ctypes.c_int

def encode(kind, body, unit):
    output = (ctypes.c_uint8 * 256)()
    length = lib.mce_mcir2_raw(kind == 'mouse', body, unit, output, len(output))
    assert 0 < length <= len(output)
    data = bytes(output[:length])
    # MCE packet framing is parsed here. Every resulting signed RLC piece is
    # decoded by Microsoft's actual instructions; no MCIR bit parser is reused.
    samples = []
    offset = 0
    while offset < len(data):
        header = data[offset]
        offset += 1
        assert 0x80 <= header <= 0x9e
        count = header & 31
        assert offset + count <= len(data)
        samples.extend((v & 127) * (50 if v & 128 else -50) for v in data[offset:offset + count])
        offset += count
    return data, samples

def decode(kind, samples):
    configure(kind)
    for sample in samples:
        actual(0x1c000485c, sample)  # ProcessRLCPiece and all its real callees.
    size = get32(RING + 0x2018)
    assert size % 24 == 0 and size <= 0x2000
    return [struct.unpack('<QQII', u.mem_read(RING + 0x18 + offset, 24)) for offset in range(0, size, 24)]

cases = []
negative = []
for kind in ('keyboard', 'mouse'):
    for n in range(256):
        body = (lib.mce_keyboard_body2(n, (n * 37) & 255, (n * 53) & 255) if kind == 'keyboard'
                else lib.mce_mouse_body((n % 127) - 63, ((n * 37) % 127) - 63, n % 4))
        for unit in (300, 333):
            data, samples = encode(kind, body, unit)
            reports = decode(kind, samples)
            expected = (6 if kind == 'keyboard' else 8, body, 32 if kind == 'keyboard' else 29)
            assert len(reports) == 1 and reports[0][:3] == expected, (kind, n, unit, hex(body), reports)
            cases.append(dict(kind=kind, n=n, unit_us=unit, body=hex(body), samples=len(samples),
                              packet_sha256=hashlib.sha256(data).hexdigest(), report=list(reports[0][:3])))
            if n < 16:
                bad = samples.copy()
                bad[0] = 100  # Invalid MCIR leader, rather than invalidating only the checksum.
                assert not decode(kind, bad), (kind, n, unit, 'bad leader accepted')
                assert not decode('keyboard' if kind == 'mouse' else 'mouse', samples), 'wrong decoder accepted'
                negative.extend([dict(kind=kind, n=n, unit_us=unit, rejection='invalid_leader'),
                                 dict(kind=kind, n=n, unit_us=unit, rejection='other_device_prefix')])

result = dict(result='pass', driver_sha256=PROV['sha256'], driver_version=PROV['fileInfo']['version'],
              profile_sha256=hashlib.sha256(profile_file.read_bytes()).hexdigest(),
              manifest_url='https://github.com/colorsci/nickel-x64/blob/b3f8c9549e49f2a92b401b3809b210d5f78190ba/WinSxS/Manifests/amd64_dual_circlass.inf_31bf3856ad364e35_10.0.22621.1_none_33056297d3c5a787.manifest',
              codec_sha256=hashlib.sha256(libpath.read_bytes()).hexdigest(), valid_streams=len(cases),
              rejected_invalid_streams=len(negative), native_decoder_callees_replaced=False,
              native_functions=['DecoderReset', 'NextState', 'ProcessRLCPiece', 'MatchFixedPattern',
                                'MatchData', 'RecordBit', 'NextSubState', 'Keypress', 'Clear', 'SendIrCode'],
              windows_kernel_tested=False, actual_usb_tested=False, input_dispatch_tested=False,
              scope='Actual stock Windows circlass instructions decode signed RLC samples into its native report ring; MCE packet framing and registry initialization supplied by harness.',
              cases=cases, rejections=negative)
(HERE / 'windows-mcir-timing-emulation.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({k: v for k, v in result.items() if k not in ('cases', 'rejections')}, indent=2))
