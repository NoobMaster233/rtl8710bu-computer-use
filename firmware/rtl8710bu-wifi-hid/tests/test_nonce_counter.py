#!/usr/bin/env python3
"""Independent Python HMAC oracle and fail-closed counter properties."""
import ctypes as C
import hashlib
import hmac
import json
import os
from pathlib import Path
import struct
import threading
import unittest

HERE=Path(__file__).resolve().parents[1]
LIB=Path(os.environ.get('RWK_NONCE_TEST_LIBRARY',HERE/'build-nonce-offline/libnonce-test.so'))
lib=C.CDLL(str(LIB))


class Receipt(C.Structure):
    _fields_=[('format',C.c_uint32),('evidence',C.c_uint32),('previous',C.c_uint64),
              ('starts',C.c_uint64),('successes',C.c_uint64),('tag',C.c_ubyte*16),
              ('policy',C.c_uint32),('capacity',C.c_uint32)]


lib.rwk_nonce_counter_init.argtypes=[C.c_void_p,C.c_void_p,C.POINTER(Receipt)]
lib.rwk_nonce_counter_next.argtypes=[C.c_void_p]
lib.rwk_nonce_counter_random.argtypes=[C.c_void_p,C.c_void_p,C.c_size_t]
lib.rwk_nonce_unary_count.argtypes=[C.c_void_p,C.c_size_t,C.POINTER(C.c_uint64)]
lib.rwk_nonce_test_set_session.argtypes=[C.c_uint64]
KEY=bytes(range(1,33));TAG=bytes(range(0x20,0x30));DOMAIN=b'RWK1/HELLO/nonce-counter/v1'


def receipt(boot=1):return Receipt(1,63,boot-1,boot,boot,(C.c_ubyte*16).from_buffer_copy(TAG),2,16384)
def initialize(boot=1,key=KEY,tag=TAG,r=None):return lib.rwk_nonce_counter_init(key,tag,C.byref(r or receipt(boot)))
def next_nonce():
    out=C.create_string_buffer(b'\xaa'*16,16);result=lib.rwk_nonce_counter_next(out);return result,out.raw
def oracle(boot,session,key=KEY,tag=TAG):return hmac.new(key,DOMAIN+tag+struct.pack('>QQ',boot,session),hashlib.sha256).digest()[:16]
def unary(count):
    full,rem=divmod(count,32);values=[0]*full
    if full<512:values.append((0xffffffff<<rem)&0xffffffff)
    values.extend([0xffffffff]*(512-len(values)));return(C.c_uint32*512)(*values)


class NonceTests(unittest.TestCase):
    def setUp(self):lib.rwk_nonce_test_boot_reset();lib.rwk_nonce_test_hmac_fault(0)

    def test_matches_independent_hmac_and_reconnect_never_resets(self):
        self.assertEqual(initialize(19),0)
        for session in range(1,130):
            result,nonce=next_nonce();self.assertEqual(result,0);self.assertEqual(nonce,oracle(19,session))
        # New control/client connection contexts use the same global source.
        out=C.create_string_buffer(16)
        self.assertEqual(lib.rwk_nonce_counter_random(C.c_void_p(0x1234),out,16),0)
        self.assertEqual(out.raw,oracle(19,130))

    def test_different_boot_key_and_tag_are_domain_separated(self):
        outputs=[]
        for boot,key,tag in ((1,KEY,TAG),(2,KEY,TAG),(1,KEY,bytes(range(16))),(1,bytes(range(32)),TAG)):
            lib.rwk_nonce_test_boot_reset();r=receipt(boot);r.tag[:]=tag
            self.assertEqual(initialize(boot,key,tag,r),0);result,nonce=next_nonce()
            self.assertEqual(result,0);self.assertEqual(nonce,oracle(boot,1,key,tag));outputs.append(nonce)
        self.assertEqual(len(set(outputs)),4)

    def test_no_proof_default_or_any_missing_evidence_fails_closed(self):
        self.assertEqual(next_nonce(),(-1,bytes(16)))
        for evidence in (0,1,31,62,127):
            lib.rwk_nonce_test_boot_reset();r=receipt();r.evidence=evidence
            self.assertEqual(initialize(r=r),-2);self.assertEqual(next_nonce(),(-1,bytes(16)))
            self.assertEqual(initialize(),-3)

    def test_bad_policy_zero_stale_or_saturated_boot_rejected(self):
        for field,value in (('format',0),('policy',0),('policy',1),('policy',3),('capacity',16383),
                            ('starts',0),('starts',16384),('starts',2),('previous',1),('successes',0),('successes',2)):
            lib.rwk_nonce_test_boot_reset();r=receipt();setattr(r,field,value)
            self.assertEqual(initialize(r=r),-2,(field,value));self.assertEqual(next_nonce()[0],-1)
        lib.rwk_nonce_test_boot_reset();r=receipt();r.tag[0]^=1
        self.assertEqual(initialize(r=r),-2)

    def test_duplicate_init_disables_without_rewinding(self):
        self.assertEqual(initialize(),0);self.assertEqual(next_nonce(),(0,oracle(1,1)))
        self.assertEqual(initialize(),-3);self.assertEqual(next_nonce(),(-1,bytes(16)))

    def test_invalid_provisioning_is_not_a_default_key(self):
        for key,tag in ((bytes(32),TAG),(KEY,bytes(16))):
            lib.rwk_nonce_test_boot_reset();r=receipt();r.tag[:]=tag
            self.assertEqual(initialize(key=key,tag=tag,r=r),-6);self.assertEqual(next_nonce()[0],-1)

    def test_session_saturation_never_wraps(self):
        self.assertEqual(initialize(9),0);lib.rwk_nonce_test_set_session(2**64-2)
        self.assertEqual(next_nonce(),(0,oracle(9,2**64-1)))
        self.assertEqual(next_nonce(),(-4,bytes(16)));self.assertEqual(next_nonce(),(-4,bytes(16)))

    def test_crypto_zero_and_repeated_digest_poison_source(self):
        self.assertEqual(initialize(),0);lib.rwk_nonce_test_hmac_fault(1)
        self.assertEqual(next_nonce(),(-7,bytes(16)));lib.rwk_nonce_test_hmac_fault(0)
        self.assertEqual(next_nonce(),(-1,bytes(16)))
        lib.rwk_nonce_test_boot_reset();self.assertEqual(initialize(),0);lib.rwk_nonce_test_hmac_fault(2)
        self.assertEqual(next_nonce(),(0,b'\x55'*16));self.assertEqual(next_nonce(),(-7,bytes(16)))

    def test_lock_is_nonspinning_and_wrong_lengths_have_no_nonce(self):
        self.assertEqual(initialize(),0);lib.rwk_nonce_test_hold_lock(1)
        self.assertEqual(next_nonce(),(-5,bytes(16)));lib.rwk_nonce_test_hold_lock(0)
        out=C.create_string_buffer(b'\xaa'*8,8)
        self.assertEqual(lib.rwk_nonce_counter_random(None,out,8),-6);self.assertEqual(out.raw,bytes(8))
        self.assertEqual(next_nonce(),(0,oracle(1,1)))

    def test_concurrent_sessions_have_distinct_inputs(self):
        self.assertEqual(initialize(8),0);outputs=[];errors=[];mutex=threading.Lock()
        def worker():
            local=[]
            for i in range(100):
                while True:
                    result,nonce=next_nonce()
                    if result==0:local.append(nonce);break
                    if result!=-5:errors.append(result);return
            with mutex:outputs.extend(local)
        threads=[threading.Thread(target=worker)for i in range(8)]
        for t in threads:t.start()
        for t in threads:t.join()
        self.assertFalse(errors);self.assertEqual(len(set(outputs)),800)
        self.assertEqual(set(outputs),{oracle(8,i)for i in range(1,801)})

    def test_full_unary_parser_all_counts_and_corruption(self):
        out=C.c_uint64()
        for count in range(16385):
            self.assertEqual(lib.rwk_nonce_unary_count(unary(count),512,C.byref(out)),0)
            self.assertEqual(out.value,count)
        for count,index,value in ((1,3,0xfffffffe),(32,0,1),(70,2,0xffffffaa),(0,511,0)):
            words=unary(count);words[index]=value
            self.assertEqual(lib.rwk_nonce_unary_count(words,512,C.byref(out)),-2)
        self.assertEqual(lib.rwk_nonce_unary_count(unary(0),511,C.byref(out)),-6)


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(NonceTests)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    report={'passed':result.wasSuccessful(),'test_cases':result.testsRun,'independent_oracle':'Python hmac/SHA256',
            'full_unary_valid_states':16385,'sdk_or_hardware_access':False,'secure_random_overridden':False,
            'nonce_scope':'RWK1 HELLO only; trusted boot/provision integration intentionally absent'}
    (LIB.parent/'test-result.json').write_text(json.dumps(report,indent=2)+'\n')
    raise SystemExit(0 if result.wasSuccessful() else 1)
