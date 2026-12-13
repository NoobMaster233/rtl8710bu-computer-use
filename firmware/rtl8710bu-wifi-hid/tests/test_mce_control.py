#!/usr/bin/env python3
"""Full authenticated frames -> C control/queue -> original Linux decoder."""
import ctypes as C
from pathlib import Path
import struct
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from rwkctl import frame,mac,crypt_body,HELLO,MOUSE,KEYBOARD,RELEASE,STATUS

lib=C.CDLL(str(ROOT/'build-mce-control/libintegration.so'))
lib.integration_init.argtypes=[C.c_void_p]
lib.integration_receive.argtypes=[C.c_void_p,C.c_size_t,C.c_uint32,C.c_void_p]
lib.integration_poll.argtypes=[C.c_uint32,C.c_uint]
lib.integration_metric.argtypes=[C.c_uint]
lib.integration_bad_reinit.argtypes=[C.c_uint]
lib.integration_host.argtypes=[C.c_void_p,C.c_size_t]
lib.integration_host.restype=C.c_size_t
KEY=bytes(range(1,33))

def receive(packet,now=1000):
    out=C.create_string_buffer(88)
    result=lib.integration_receive(bytes(packet),len(packet),now,out)
    return result,bytearray(out.raw)

def host(packet):
    if lib.integration_host(packet,len(packet))!=len(packet):
        raise AssertionError('Host command unexpectedly busy')

class Session:
    serial=0
    def __init__(self,now=1000):
        Session.serial+=1
        client_nonce=Session.serial.to_bytes(16,'little')
        self.hello=frame(HELLO,client_nonce,Session.serial)
        self.hello[56:]=mac(KEY,self.hello[:56])
        result,reply=receive(self.hello,now)
        assert result==0,(result,reply)
        assert reply[56:]==mac(KEY,reply[:56]) and reply[40:56]==client_nonce
        self.nonce=bytes(reply[16:32])
        self.enc=mac(KEY,b'RWK1 enc'+client_nonce+self.nonce)
        self.auth=mac(KEY,b'RWK1 mac'+client_nonce+self.nonce)
        self.seq=0
    def packet(self,op,body=b'',deadline=1500):
        self.seq+=1
        packet=frame(op,self.nonce,self.seq,deadline,body)
        crypt_body(packet,self.enc,self.nonce)
        packet[56:]=mac(self.auth,packet[:56])
        return packet
    def send(self,op,body=b'',deadline=1500,now=1000):
        result,reply=receive(self.packet(op,body,deadline),now)
        assert result==0,result
        assert reply[56:]==mac(self.auth,reply[:56])
        return struct.unpack_from('<h',reply,36)[0]

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(lib.integration_init(KEY),0)
    def drain(self,now=1000):
        lib.integration_poll(now,200)
        self.assertEqual(lib.integration_metric(0),0)
        self.assertEqual(lib.integration_metric(9),0)
    def test_authentication_to_real_decoder_and_release(self):
        s=Session()
        self.assertEqual(s.send(KEYBOARD,bytes([0,0,4,0,0,0,0,0])),0)
        self.assertEqual(s.send(MOUSE,struct.pack('Bbb',1,127,-127)),0)
        self.drain()
        self.assertEqual([lib.integration_metric(i)for i in(2,3,4,5)],[127,-127,1,1])
        self.assertEqual(s.send(RELEASE),0)
        self.drain()
        self.assertEqual([lib.integration_metric(i)for i in(2,3,4,5)],[127,-127,0,0])
    def test_invalid_authentication_never_enables_or_queues_input(self):
        packet=frame(HELLO,b'unit-test-nonce!',1)
        packet[56:]=mac(b'x'*32,packet[:56])
        self.assertEqual(receive(packet)[0],-2)
        self.assertEqual([lib.integration_metric(i)for i in(0,1,7,10)],[0,0,0,0])
    def test_exact_command_retry_never_repeats_motion(self):
        s=Session();packet=s.packet(MOUSE,struct.pack('Bbb',0,65,-65))
        a=receive(packet);self.drain()
        b=receive(packet,1001);self.drain(1001)
        self.assertEqual(a,b)
        self.assertEqual([lib.integration_metric(i)for i in(2,3)],[65,-65])
    def test_full_output_queue_returns_failure_without_partial_motion(self):
        s=Session();lib.integration_block(1)
        accepted=0
        for _ in range(100):
            result=s.send(MOUSE,struct.pack('Bbb',0,127,127))
            if result:
                self.assertEqual(result,-16);break
            accepted+=1
        else:self.fail('Expected bounded queue to fill')
        self.assertGreater(accepted,0)
        self.assertEqual(lib.integration_metric(2),0)
        lib.integration_block(0);self.drain()
        self.assertEqual(lib.integration_metric(2),accepted*127)
    def test_lease_release_cancels_queued_held_refresh(self):
        s=Session();self.assertEqual(s.send(KEYBOARD,bytes([0,0,4,0,0,0,0,0]),1100),0)
        self.drain()
        self.assertEqual(lib.integration_metric(4),1)
        lib.integration_block(1)
        for now in (1080,1100,1101):lib.integration_poll(now,1)
        lib.integration_block(0);self.drain(1102)
        self.assertEqual(lib.integration_metric(4),0)
    def test_receiver_disable_reenable_same_packet_closes_session(self):
        s=Session();self.assertEqual(s.send(KEYBOARD,bytes([0,0,4,0,0,0,0,0])),0)
        self.drain()
        host(bytes.fromhex('9f14009f1401'))
        lib.integration_poll(1001,1)
        self.assertEqual([lib.integration_metric(i)for i in(1,7)],[0,0])
        self.assertEqual(receive(s.packet(STATUS),1001)[0],-4)
        self.drain(1001)
        self.assertEqual(lib.integration_metric(4),0)
        fresh=Session(1002)
        self.assertNotEqual(fresh.nonce,s.nonce)
        self.assertEqual(lib.integration_metric(1),1)
    def test_usb_disconnect_requires_new_authenticated_session(self):
        s=Session();self.assertEqual(s.send(MOUSE,bytes([1,0,0])),0);self.drain()
        lib.integration_transport(0);lib.integration_transport(1)
        lib.integration_poll(1001,1)
        self.assertEqual([lib.integration_metric(i)for i in(1,7)],[0,0])
        self.assertEqual(receive(s.packet(MOUSE,bytes([1,0,0])),1001)[0],-4)
        self.drain(1001);self.assertEqual(lib.integration_metric(5),0)
        fresh=Session(1002);self.assertNotEqual(s.nonce,fresh.nonce)
        self.assertEqual(lib.integration_metric(1),1)
    def test_hello_while_rx_disabled_does_not_arm_from_cached_retry(self):
        host(bytes.fromhex('9f1400'));s=Session()
        self.assertEqual(lib.integration_metric(1),0)
        host(bytes.fromhex('9f1401'))
        self.assertEqual(receive(s.hello,1001)[0],0)
        self.assertEqual(lib.integration_metric(1),0)
        self.assertEqual(s.send(MOUSE,bytes([0,1,0]),now=1001),-95)
        fresh=Session(1002);self.assertNotEqual(s.nonce,fresh.nonce)
        self.assertEqual(lib.integration_metric(1),1)
    def test_stop_and_session_expiry_disable_input(self):
        s=Session();self.assertEqual(s.send(KEYBOARD,bytes([0,0,4,0,0,0,0,0])),0)
        self.drain();lib.integration_stop();self.drain()
        self.assertEqual([lib.integration_metric(i)for i in(1,4,7)],[0,0,0])
        Session(2000);self.assertEqual(lib.integration_metric(1),1)
        self.drain(32001)
        self.assertEqual([lib.integration_metric(i)for i in(1,7)],[0,0])
    def test_unsupported_mce_functions_fail_in_authenticated_response(self):
        s=Session()
        self.assertEqual(s.send(MOUSE,bytes([4,0,0])),-95)
        self.assertEqual(s.send(KEYBOARD,bytes([0,0,4,5,6,0,0,0])),-95)
        self.assertEqual(lib.integration_metric(10),0)
    def test_clock_wrap_preserves_lease(self):
        now=0xfffffff0;s=Session(now)
        self.assertEqual(s.send(KEYBOARD,bytes([0,0,4,0,0,0,0,0]),0x80,now),0)
        self.drain(now);lib.integration_poll(0x81,1);self.drain(0x82)
        self.assertEqual(lib.integration_metric(4),0)
    def test_failed_init_cannot_be_used_with_zero_key(self):
        self.assertEqual(lib.integration_init(bytes(32)),-1)
        self.assertEqual(receive(bytes(88))[0],-1)
    def test_failed_reconfiguration_revokes_old_key_and_drains_release(self):
        for failure in range(4):
            with self.subTest(missing_or_invalid_argument=failure):
                self.assertEqual(lib.integration_init(KEY),0)
                s=Session()
                self.assertEqual(s.send(KEYBOARD,bytes([0,0,4,0,0,0,0,0])),0)
                self.drain();self.assertEqual(lib.integration_metric(4),1)
                self.assertEqual(lib.integration_bad_reinit(failure),-1)
                self.assertEqual([lib.integration_metric(i)for i in(1,7)],[0,0])
                self.assertEqual(receive(s.hello,1001)[0],-1)
                self.assertEqual(receive(s.packet(STATUS),1001)[0],-1)
                self.drain(1001)
                self.assertEqual(lib.integration_metric(4),0)

if __name__=='__main__':unittest.main(verbosity=2)
