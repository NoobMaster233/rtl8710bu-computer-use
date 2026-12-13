#!/usr/bin/env python3
"""Independent standard vectors for source replacements, not RF validation."""
import ctypes as C
import hashlib
import hmac
from pathlib import Path
import struct
import unittest
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

ROOT=Path(__file__).resolve().parents[1]
lib=C.CDLL(str(ROOT/'build-host/libwpa_port.so'))
class Octet(C.Structure):_fields_=[('data',C.c_void_p),('length',C.c_uint16)]
class Large(C.Structure):_fields_=[('high',C.c_uint32),('low',C.c_uint32)]
P=C.c_void_p;I=C.c_int
lib.rom_psk_PasswordHash.argtypes=[P,I,P,I,P];lib.rom_psk_PasswordHash.restype=I
lib.rom_psk_CalcPTK.argtypes=[P,P,P,P,P,I,P,I]
lib.rom_psk_CalcGTK.argtypes=[P,P,P,I,P,I]
lib.AES_WRAP.argtypes=[P,I,P,I,P,I,P,P]
lib.Message_ReplayCounter_OC2LI.argtypes=[Octet,P]
lib.Message_EqualReplayCounter.argtypes=[Large,Octet];lib.Message_EqualReplayCounter.restype=I
lib.Message_SmallerEqualReplayCounter.argtypes=[Large,Octet];lib.Message_SmallerEqualReplayCounter.restype=I
lib.Message_setReplayCounter.argtypes=[Octet,C.c_uint32,C.c_uint32]
lib.INCLargeInteger.argtypes=[P];lib.INCOctet32_INTEGER.argtypes=[Octet]

def prf(key,label,data,length):
    return b''.join(hmac.new(key,label+b'\0'+data+bytes([i]),'sha1').digest()
                    for i in range((length+19)//20))[:length]

class PortTests(unittest.TestCase):
    def test_wpa_pbkdf2_full_40_bytes_and_canary(self):
        for password,ssid in ((b'password',b'IEEE'),(b'p'*63,b's'*32)):
            out=C.create_string_buffer(b'\xa5'*56)
            self.assertEqual(lib.rom_psk_PasswordHash(password,len(password),ssid,len(ssid),out),1)
            self.assertEqual(out.raw[:40],hashlib.pbkdf2_hmac('sha1',password,ssid,4096,40))
            self.assertEqual(out.raw[40:56],b'\xa5'*16)
        self.assertEqual(lib.rom_psk_PasswordHash(b'p'*64,64,b's',1,out),0)

    def test_ptk_sorting_both_addresses_and_nonces(self):
        mac1=b'\x02\x11\x22\x33\x44\x55';mac2=b'\x02\x99\x88\x77\x66\x55'
        nonce1=bytes(range(32));nonce2=bytes(reversed(range(32)));key=bytes(range(32,64))
        expected=prf(key,b'Pairwise key expansion',min(mac1,mac2)+max(mac1,mac2)+min(nonce1,nonce2)+max(nonce1,nonce2),64)
        for a,b,c,d in ((mac1,mac2,nonce1,nonce2),(mac2,mac1,nonce2,nonce1)):
            out=C.create_string_buffer(64);lib.rom_psk_CalcPTK(a,b,c,d,key,32,out,64)
            self.assertEqual(out.raw,expected)

    def test_gtk_standard_prf(self):
        mac=b'\x02\x11\x22\x33\x44\x55';nonce=bytes(range(32));key=bytes(range(32,64))
        out=C.create_string_buffer(32);lib.rom_psk_CalcGTK(mac,nonce,key,32,out,32)
        self.assertEqual(out.raw,prf(key,b'Group key expansion',mac+nonce,32))

    def test_rfc3394_wrap_matches_independent_library(self):
        for key_size,plain_size in ((16,16),(24,24),(32,32)):
            key=bytes(range(key_size));plain=bytes(range(plain_size));out=C.create_string_buffer(plain_size+8);length=C.c_uint16(0)
            lib.AES_WRAP(plain,plain_size,b'\xa6'*8,8,key,key_size,out,C.byref(length))
            self.assertEqual(length.value,plain_size+8)
            self.assertEqual(out.raw,aes_key_wrap(key,plain))

    def test_replay_counter_read_compare_write(self):
        for counter in (0,1,0x1122334455667788,0xffffffffffffffff):
            data=C.create_string_buffer(b'hello'+counter.to_bytes(8,'big')+b'unchanged')
            octet=Octet(C.addressof(data),len(data.raw));number=Large()
            lib.Message_ReplayCounter_OC2LI(octet,C.byref(number))
            self.assertEqual((number.high,number.low),(counter>>32,counter&0xffffffff))
            self.assertEqual(lib.Message_EqualReplayCounter(number,octet),1)
            self.assertEqual(lib.Message_EqualReplayCounter(Large(number.high,number.low^1),octet),0)
            self.assertEqual(lib.Message_SmallerEqualReplayCounter(number,octet),1)
            lib.Message_setReplayCounter(octet,0xaabbccdd,0x01020304)
            self.assertEqual(data.raw[:13],b'hello'+bytes.fromhex('aabbccdd01020304'))
            self.assertEqual(data.raw[13:22],b'unchanged')

    def test_large_integer_and_256bit_carries(self):
        for counter in (0,0xffffffff,0xffffffffffffffff):
            n=Large(counter>>32,counter&0xffffffff);lib.INCLargeInteger(C.byref(n))
            self.assertEqual((n.high<<32)|n.low,(counter+1)&0xffffffffffffffff)
        for words in ([0]*8,[0]*7+[0xffffffff],[0xffffffff]*8):
            data=C.create_string_buffer(struct.pack('<8I',*words));octet=Octet(C.addressof(data),32)
            number=int.from_bytes(struct.pack('>8I',*words),'big');number=(number+1)%(1<<256)
            expected=struct.pack('<8I',*struct.unpack('>8I',number.to_bytes(32,'big')))
            lib.INCOctet32_INTEGER(octet);self.assertEqual(data.raw[:32],expected)

if __name__=='__main__':unittest.main(verbosity=2)
