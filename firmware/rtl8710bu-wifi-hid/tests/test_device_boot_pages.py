#!/usr/bin/env python3
"""Offline FF-page, torn-PP and nonce oracle checks. No USB/private config."""
import ctypes as C
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import unittest
import zlib

ROOT=Path(__file__).resolve().parents[1];OUT=ROOT/'build-device-boot-pages';OUT.mkdir(exist_ok=True)
CRYPTO=Path('/opt/realtek/mbedtls-2.28.10')
spec=importlib.util.spec_from_file_location('provision_v2',ROOT/'tools/make_provision_v2.py')
provision=importlib.util.module_from_spec(spec);spec.loader.exec_module(provision)
flags=['-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-Wno-misleading-indentation','-Wno-unused-parameter',
       '-I'+str(ROOT/'include'),'-I'+str(CRYPTO/'include'),'-DMBEDTLS_CONFIG_FILE="crypto_config.h"']
sources=[ROOT/'src'/n for n in ('device_boot_pages.c','provision_v2.c','nonce_counter.c','control.c')]
sources += [CRYPTO/'library'/n for n in ('aes.c','sha256.c','platform_util.c')]
subprocess.run(['cc',*flags,'-shared','-fPIC','-fsanitize=undefined','-DRWK_NONCE_TEST_HOOKS',
                *map(str,sources),'-o',str(OUT/'libboot-pages.so')],check=True)
lib=C.CDLL(str(OUT/'libboot-pages.so'))
KEY=bytes(range(1,33));TAG=bytes(range(16,32));CONFIG=0x1dd000;START=0x1e0000;END=0x1ff000;CAP=496
BLOB=provision.encode('offline-test','example-password',KEY,TAG,49152)
class Network(C.Structure):
    _fields_=[('key',C.c_uint8*32),('ssid',C.c_char*33),('password',C.c_char*65),
              ('ssid_length',C.c_uint8),('password_length',C.c_uint8),('port',C.c_uint16)]
class Config(C.Structure):_fields_=[('network',Network),('tag',C.c_uint8*16)]
class Receipt(C.Structure):
    _fields_=[('format',C.c_uint32),('evidence',C.c_uint32),('capacity',C.c_uint32),('slot',C.c_uint32),
              ('boot',C.c_uint64),('tag',C.c_uint8*16)]
class State(C.Structure):_fields_=[('attempted',C.c_uint)]
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint32,C.c_void_p,C.c_size_t)
Program=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint32,C.c_void_p)
class IO(C.Structure):_fields_=[('read',Read),('program',Program),('user',C.c_void_p)]
lib.rwk_boot_config_encode.argtypes=[C.c_void_p,C.c_void_p]
lib.rwk_boot_pages_begin.argtypes=[C.POINTER(State),C.POINTER(IO),C.POINTER(Config),C.POINTER(Receipt)]
lib.rwk_nonce_page_counter_init.argtypes=[C.c_void_p,C.c_void_p,C.POINTER(Receipt)]
lib.rwk_nonce_counter_next.argtypes=[C.c_void_p]

def config_image():
    out=C.create_string_buffer(4096);assert lib.rwk_boot_config_encode(BLOB,out)==0;return out.raw

class Flash:
    def __init__(self):
        self.memory=bytearray(b'\xff'*0x200000);self.memory[CONFIG:CONFIG+4096]=config_image()
        self.programs=[];self.reads=[];self.ignore=False;self.fail=False;self.torn=None
        def read(_,offset,out,length):
            if not (CONFIG<=offset and offset+length<=CONFIG+4096 or START<=offset and offset+length<=END):return -1
            self.reads.append((offset,length));C.memmove(out,bytes(self.memory[offset:offset+length]),length);return 0
        def program(_,offset,p):
            if not START<=offset<END or offset%256 or self.memory[offset:offset+256]!=b'\xff'*256:return -1
            self.programs.append((offset,C.string_at(p,12)))
            if self.fail:return -1
            if not self.ignore:
                n=12 if self.torn is None else self.torn
                self.memory[offset:offset+n]=C.string_at(p,n)
            return 0
        self.callbacks=(Read(read),Program(program));self.io=IO(*self.callbacks,None)
    def begin(self,state=None):
        state=state or State();config=Config();receipt=Receipt()
        status=lib.rwk_boot_pages_begin(C.byref(state),C.byref(self.io),C.byref(config),C.byref(receipt))
        return status,state,config,receipt

class Tests(unittest.TestCase):
    def setUp(self):lib.rwk_nonce_test_boot_reset()
    def test_exact_config_layout_commit_and_crc(self):
        image=config_image()
        self.assertEqual(b''.join(image[n*256:n*256+12] for n in range(14))[:164],BLOB)
        self.assertEqual(image[15*256:15*256+12],b'RPC3'+struct.pack('<II',164,zlib.crc32(BLOB)))
        for n in range(16):
            used=12 if n<13 or n==15 else 8 if n==13 else 0
            self.assertEqual(image[n*256+used:(n+1)*256],b'\xff'*(256-used))
    def test_entire_496_boot_lifecycle_single_pp_per_page(self):
        f=Flash();nonces=set()
        for boot in range(1,CAP+1):
            status,state,config,r=f.begin();self.assertEqual(status,0);self.assertEqual((r.slot,r.boot,r.capacity),(boot-1,boot,CAP))
            self.assertEqual((r.format,r.evidence),(0x31504a42,31));self.assertEqual(bytes(config.network.key),KEY)
            expected=b'BPJ1'+struct.pack('<I',boot)
            expected+=struct.pack('<I',zlib.crc32(expected+TAG+struct.pack('<I',CAP)))
            self.assertEqual(f.programs[-1],(START+(boot-1)*256,expected))
            lib.rwk_nonce_test_boot_reset();self.assertEqual(lib.rwk_nonce_page_counter_init(KEY,TAG,C.byref(r)),0)
            for session in (1,2):
                out=C.create_string_buffer(16);self.assertEqual(lib.rwk_nonce_counter_next(out),0)
                self.assertEqual(out.raw,hmac.new(KEY,b'RWK1/HELLO/nonce-counter/v1'+TAG+struct.pack('>QQ',boot,session),hashlib.sha256).digest()[:16])
                self.assertNotIn(out.raw,nonces);nonces.add(out.raw)
        self.assertEqual(f.begin()[0],-3);self.assertEqual(len(f.programs),CAP)
        self.assertEqual(len({o//256 for o,_ in f.programs}),CAP)
    def test_torn_pp_every_byte_and_bit_consumes_whole_page(self):
        for n in range(12):
            for bit in range(8):
                f=Flash();f.memory[START+n]&=255^(1<<bit)
                status,_,_,r=f.begin();self.assertEqual(status,0);self.assertEqual(r.boot,2)
                self.assertEqual(f.programs[0][0],START+256)
    def test_holes_and_out_of_record_bytes_fail_before_program(self):
        for at in (START+12,START+255,START+256,START+17*256+8,END-1):
            f=Flash();f.memory[at]=0;status,_,config,r=f.begin()
            self.assertEqual(status,-1);self.assertFalse(f.programs);self.assertEqual(bytes(config),bytes(C.sizeof(Config)));self.assertFalse(any(bytes(r)))
    def test_invalid_or_uncommitted_config_never_consumes_page(self):
        for offset in list(range(12))+[13*256+8,14*256,15*256+8,15*256+12]:
            f=Flash();f.memory[CONFIG+offset]^=1;self.assertNotEqual(f.begin()[0],0);self.assertFalse(f.programs)
        f=Flash();f.memory[CONFIG+15*256:CONFIG+16*256]=b'\xff'*256;self.assertNotEqual(f.begin()[0],0)
    def test_one_attempt_ignored_failed_and_partial_pp(self):
        for fault in ('ignore','fail','torn'):
            f=Flash();setattr(f,fault,True if fault!='torn' else 5)
            status,state,config,r=f.begin();self.assertEqual(status,-2);self.assertFalse(any(bytes(r)))
            self.assertEqual(f.begin(state)[0],-4);self.assertEqual(len(f.programs),1)
            if fault=='torn':
                f.torn=None;self.assertEqual(f.begin()[3].boot,2)
    def test_page_proof_rejections_and_no_legacy_receipt_inference(self):
        _,_,_,good=Flash().begin()
        for field,value in (('format',1),('evidence',30),('evidence',63),('capacity',16384),('slot',496),('boot',0),('boot',2)):
            lib.rwk_nonce_test_boot_reset();r=Receipt.from_buffer_copy(good);setattr(r,field,value)
            self.assertEqual(lib.rwk_nonce_page_counter_init(KEY,TAG,C.byref(r)),-2)
        lib.rwk_nonce_test_boot_reset();self.assertEqual(lib.rwk_nonce_page_counter_init(KEY,TAG,C.byref(good)),0)
        self.assertEqual(lib.rwk_nonce_page_counter_init(KEY,TAG,C.byref(good)),-3)
        out=C.create_string_buffer(16);self.assertEqual(lib.rwk_nonce_counter_next(out),-1)

if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    (OUT/'verification.json').write_text(json.dumps({'passed':result.wasSuccessful(),'test_groups':result.testsRun,
        'allocation_proposal_only':True,'physical_flash_program_tested':False,'capacity':CAP,
        'PP_per_page_per_provisioning_generation':1,'runtime_erase_supported':False,
        'scope':'Compiled portable C with UBSan; modeled Flash callbacks; Python CRC/HMAC oracle; full496boot/torn96bit cases',
        'sources':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources if p.is_relative_to(ROOT)}},indent=2)+'\n')
    raise SystemExit(not result.wasSuccessful())
