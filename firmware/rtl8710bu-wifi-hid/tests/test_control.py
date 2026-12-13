#!/usr/bin/env python3
import ctypes as C
import hmac
import importlib.util
from pathlib import Path
import secrets
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock
from types import SimpleNamespace
import zlib

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from rwkctl import Client,frame,mac,crypt_body,HELLO,MOUSE,KEYBOARD,RELEASE,STATUS
import rwkctl
from make_provision import encode

lib=C.CDLL(str(ROOT/'build-host/libcontrol.so'))
lib.test_init.argtypes=[C.c_void_p];lib.test_init.restype=C.c_int
lib.test_receive.argtypes=[C.c_void_p,C.c_size_t,C.c_uint32,C.c_void_p];lib.test_receive.restype=C.c_int
lib.test_tick.argtypes=[C.c_uint32]
lib.test_count.argtypes=[C.c_uint];lib.test_count.restype=C.c_uint
lib.test_backend_status.argtypes=[C.c_int]
lib.test_rng_fail.argtypes=[C.c_uint]
lib.rwk_config_decode.argtypes=[C.c_void_p,C.c_void_p];lib.rwk_config_decode.restype=C.c_int
lib.rwk_hmac.argtypes=[C.c_void_p,C.c_void_p,C.c_size_t,C.c_void_p]
KEY=bytes(range(1,33))


def receive(packet,now=1000):
    inp=C.create_string_buffer(bytes(packet));out=C.create_string_buffer(88)
    result=lib.test_receive(inp,len(packet),now,out)
    return result,bytearray(out.raw)


class Session:
    def __init__(self,now=1000):
        self.client_nonce=secrets.token_bytes(16)
        self.hello=frame(HELLO,self.client_nonce,723)
        self.hello[56:]=mac(KEY,self.hello[:56])
        result,reply=receive(self.hello,now)
        if result:raise ValueError(result)
        assert reply[5]==0x81 and reply[40:56]==self.client_nonce
        assert hmac.compare_digest(reply[56:],mac(KEY,reply[:56]))
        self.nonce=bytes(reply[16:32]);material=self.client_nonce+self.nonce
        self.enc=mac(KEY,b'RWK1 enc'+material);self.auth=mac(KEY,b'RWK1 mac'+material)

    def packet(self,op,body=b'',seq=1,deadline=1500):
        f=frame(op,self.nonce,seq,deadline,body)
        crypt_body(f,self.enc,self.nonce);f[56:]=mac(self.auth,f[:56]);return f

    def decode(self,reply):
        assert hmac.compare_digest(reply[56:],mac(self.auth,reply[:56]))
        crypt_body(reply,self.enc,self.nonce)
        return struct.unpack_from('<h',reply,36)[0],bytes(reply[40:56])


class ProtocolTests(unittest.TestCase):
    def setUp(self):self.assertEqual(lib.test_init(KEY),0)

    def test_hmac_rfc4231(self):
        key=b'\x0b'*20+b'\0'*12;data=b'Hi There';out=C.create_string_buffer(32)
        lib.rwk_hmac(key,data,len(data),out)
        self.assertEqual(out.raw.hex(),'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7')

    def test_hello_and_encrypted_mouse(self):
        s=Session();packet=s.packet(MOUSE,b'\0\x01\xff')
        self.assertNotEqual(packet[40:43],b'\0\x01\xff')
        result,reply=receive(packet);self.assertEqual(result,0)
        self.assertEqual(s.decode(reply)[0],0);self.assertEqual(lib.test_count(0),1)

    def test_keyboard_release(self):
        s=Session();result,reply=receive(s.packet(KEYBOARD,b'\0\0\x45\0\0\0\0\0'))
        self.assertEqual((result,s.decode(reply)[0]),(0,0));self.assertEqual(lib.test_count(1),1)
        result,reply=receive(s.packet(RELEASE,seq=2));self.assertEqual(result,0)
        self.assertEqual(lib.test_count(2),1);self.assertEqual(s.decode(reply)[1][1],0)

    def test_wrong_key_hello(self):
        f=frame(HELLO,bytes(range(16)),1);f[56:]=mac(b'x'*32,f[:56])
        self.assertEqual(receive(f)[0],-2);self.assertEqual(lib.test_count(0),0)

    def test_every_byte_tamper(self):
        s=Session();f=s.packet(KEYBOARD,b'\0\0\x45\0\0\0\0\0')
        for i in range(88):
            bad=bytearray(f);bad[i]^=1
            self.assertNotEqual(receive(bad)[0],0,msg=f'byte {i}')
        self.assertEqual(lib.test_count(1),0)

    def test_duplicate_is_acknowledged_without_reexecution(self):
        s=Session();f=s.packet(MOUSE,b'\0\x01\0')
        r,a=receive(f);r2,b=receive(f,1100)
        self.assertEqual((r,r2),(0,0));self.assertEqual(a,b);self.assertEqual(lib.test_count(0),1)

    def test_same_sequence_different_payload_rejected(self):
        s=Session();self.assertEqual(receive(s.packet(MOUSE,b'\0\x01\0'))[0],0)
        self.assertEqual(receive(s.packet(MOUSE,b'\0\x02\0'))[0],-3)
        self.assertEqual(lib.test_count(0),1)

    def test_old_sequence_rejected(self):
        s=Session();self.assertEqual(receive(s.packet(STATUS,seq=3))[0],0)
        self.assertEqual(receive(s.packet(STATUS,seq=2))[0],-3)

    def test_expired_and_overlong_deadlines(self):
        s=Session()
        self.assertEqual(receive(s.packet(MOUSE,b'\0\x01\0',deadline=999))[0],-4)
        self.assertEqual(receive(s.packet(MOUSE,b'\0\x01\0',deadline=1751))[0],-4)
        self.assertEqual(lib.test_count(0),0)

    def test_invalid_hid_report_shapes(self):
        s=Session()
        for op,body in [(MOUSE,b'\x08\0\0'),(MOUSE,b'\0\x80\0'),
                        (KEYBOARD,b'\0\x01'+b'\0'*6),
                        (KEYBOARD,b'\0\0\x04\x04\0\0\0\0'),
                        (KEYBOARD,b'\0\0\x01\0\0\0\0\0'),(RELEASE,b'x')]:
            self.assertEqual(receive(s.packet(op,body))[0],-1)
        self.assertEqual(lib.test_count(0)+lib.test_count(1),0)

    def test_missing_hid_backend_is_not_success(self):
        s=Session();lib.test_backend_status(-95)
        result,reply=receive(s.packet(MOUSE,b'\0\x01\0'))
        self.assertEqual(result,0);self.assertEqual(s.decode(reply)[0],-95)

    def test_key_lease_releases(self):
        s=Session();self.assertEqual(receive(s.packet(KEYBOARD,b'\0\0\x45\0\0\0\0\0'))[0],0)
        lib.test_tick(1500);self.assertEqual(lib.test_count(2),0)
        lib.test_tick(1501);self.assertEqual(lib.test_count(2),1)
        lib.test_tick(2000);self.assertEqual(lib.test_count(2),1)

    def test_neutral_reports_clear_only_their_held_state(self):
        s=Session()
        result,reply=receive(s.packet(KEYBOARD,b'\0\0\x45\0\0\0\0\0'))
        self.assertEqual((result,s.decode(reply)[1][1]),(0,1))
        result,reply=receive(s.packet(MOUSE,b'\0\x01\0',seq=2))
        self.assertEqual((result,s.decode(reply)[1][1]),(0,1))
        result,reply=receive(s.packet(KEYBOARD,b'\0'*8,seq=3))
        self.assertEqual((result,s.decode(reply)[1][1]),(0,0))
        lib.test_tick(2000);self.assertEqual(lib.test_count(2),0)

    def test_mouse_traffic_cannot_extend_keyboard_lease(self):
        s=Session()
        self.assertEqual(receive(s.packet(KEYBOARD,b'\0\0\x45\0\0\0\0\0',deadline=1100))[0],0)
        self.assertEqual(receive(s.packet(MOUSE,b'\0\x01\0',seq=2,deadline=1700),1050)[0],0)
        lib.test_tick(1101);self.assertEqual(lib.test_count(2),1)

    def test_duplicate_hello_preserves_sequence(self):
        s=Session();self.assertEqual(receive(s.packet(STATUS,seq=3))[0],0)
        self.assertEqual(receive(s.hello,1200)[0],0)
        self.assertEqual(receive(s.packet(STATUS,seq=2))[0],-3)

    def test_replacement_hello_does_not_drop_held_input(self):
        s=Session();self.assertEqual(receive(s.packet(KEYBOARD,b'\0\0\x45\0\0\0\0\0'))[0],0)
        f=frame(HELLO,b'new hello nonce!',77);f[56:]=mac(KEY,f[:56])
        self.assertEqual(receive(f)[0],-5);self.assertEqual(lib.test_count(2),0)

    def test_new_session_cannot_replay_old_command(self):
        s=Session();old=s.packet(MOUSE,b'\0\x01\0')
        other=Session();self.assertNotEqual(other.nonce,s.nonce)
        self.assertEqual(receive(old)[0],-4)

    def test_session_expiry(self):
        s=Session();lib.test_tick(31001)
        self.assertEqual(receive(s.packet(STATUS,deadline=31500),31001)[0],-4)

    def test_clock_wrap(self):
        now=0xfffffff0;s=Session(now)
        result,reply=receive(s.packet(KEYBOARD,b'\0\0\x45\0\0\0\0\0',deadline=(now+500)&0xffffffff),now)
        self.assertEqual(result,0);lib.test_tick(485);self.assertEqual(lib.test_count(2),1)

    def test_rng_failure_fails_closed(self):
        lib.test_rng_fail(1);f=frame(HELLO,b'new hello nonce!',99);f[56:]=mac(KEY,f[:56])
        self.assertEqual(receive(f)[0],-6)

    def test_provision_checksum_and_lengths(self):
        b=encode('Example-Wifi','unit-test-password',KEY);out=C.create_string_buffer(256)
        self.assertEqual(lib.rwk_config_decode(b,out),0)
        for i in range(148):
            bad=bytearray(b);bad[i]^=1
            self.assertNotEqual(lib.rwk_config_decode(bytes(bad),out),0)
        bad=bytearray(b);bad[12]=33;bad[144:]=struct.pack('<I',zlib.crc32(bad[:144]))
        self.assertNotEqual(lib.rwk_config_decode(bytes(bad),out),0)

    def test_actual_udp_client_to_c_core(self):
        server=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);server.bind(('127.0.0.1',0));server.settimeout(.05)
        port=server.getsockname()[1];stop=threading.Event()
        def loop():
            while not stop.is_set():
                try:packet,peer=server.recvfrom(256)
                except socket.timeout:continue
                now=int(time.monotonic()*1000)&0xffffffff;result,reply=receive(packet,now)
                if result==0:server.sendto(reply,peer)
        thread=threading.Thread(target=loop);thread.start();client=Client('127.0.0.1',port,KEY)
        try:
            self.assertEqual(client.command(STATUS)['status'],0)
            self.assertEqual(client.command(MOUSE,b'\0\x01\xff')['status'],0)
            self.assertEqual(client.command(KEYBOARD,b'\0\0\x45\0\0\0\0\0')['status'],0)
            self.assertEqual(client.command(RELEASE)['status'],0)
            self.assertEqual((lib.test_count(0),lib.test_count(1),lib.test_count(2)),(1,1,1))
        finally:client.close();stop.set();thread.join();server.close()

    def test_client_tracks_device_clock_drift_without_relaxing_C_deadlines(self):
        # Exercise the real Python wire client and C protocol with two clocks.
        # The old HELLO-only offset expires at +2.4% or becomes overlong at
        # -2.4%; updating from each authenticated reply keeps the500ms lease.
        for rate in(1.024,.976):
            self.assertEqual(lib.test_init(KEY),0)
            local=[1000000]
            def monotonic():return local[0]/1000
            def device_tick():return 1000+int((local[0]-1000000)*rate)
            class Socket:
                def connect(self,peer):pass
                def settimeout(self,timeout):pass
                def close(self):pass
                def send(self,packet):
                    self.result,self.reply=receive(packet,device_tick());return len(packet)
                def recv(self,length):
                    if self.result:raise socket.timeout()
                    return bytes(self.reply)
            transport=Socket()
            with mock.patch.object(rwkctl,'time',SimpleNamespace(monotonic=monotonic)),mock.patch.object(rwkctl.socket,'socket',return_value=transport):
                client=Client('127.0.0.1',1,KEY)
                try:
                    client.hello()
                    for _ in range(27):
                        local[0]+=1000
                        reply=client.command(STATUS)
                        self.assertEqual(reply['status'],0)
                        self.assertEqual(transport.result,0)
                        self.assertEqual(int(monotonic()*1000)+client.offset,device_tick())
                finally:client.close()


if __name__=='__main__':unittest.main(verbosity=2)
