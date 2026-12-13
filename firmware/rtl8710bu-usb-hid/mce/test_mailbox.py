#!/usr/bin/env python3
"""Network-model producer -> OEM-shaped mailbox -> sole owner -> RWK1 control.

The native RTOS queue and input sink are models. Original Linux decoding and
actual crypto/control/service C run, including byte-at-a-time USB parsing.
"""
import ctypes as C
from pathlib import Path
import struct,sys,unittest
HERE=Path(__file__).resolve().parent
BUSINESS=HERE.parent.parent/'rtl8710bu-wifi-hid'
sys.path.insert(0,str(BUSINESS/'tools'))
from rwkctl import frame,mac,crypt_body,HELLO,MOUSE,KEYBOARD
lib=C.CDLL(str(HERE/'mailbox-offline/libmailbox.so'))
lib.mailbox_test_init.argtypes=[C.c_void_p,C.c_uint,C.c_uint]
lib.mailbox_test_rpc.argtypes=[C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32)]
lib.mailbox_test_internal.argtypes=[C.c_uint,C.c_void_p,C.c_void_p,C.c_size_t,C.c_uint32,C.POINTER(C.c_uint32)]
lib.mailbox_test_take.argtypes=[C.c_void_p,C.c_void_p]
lib.mailbox_test_poll.argtypes=[C.c_uint32,C.c_uint]
lib.mailbox_test_release.argtypes=[C.c_uint,C.POINTER(C.c_uint32)]
lib.mailbox_test_release_status.argtypes=[C.c_uint32,C.POINTER(C.c_int32)]
lib.mailbox_test_host.argtypes=[C.c_void_p,C.c_size_t]
lib.mailbox_test_host.restype=C.c_size_t
KEY=bytes(range(1,33));MASK=0xffffffff
def queue(packet,deadline=1100):
    token=C.c_uint32()
    result=lib.mailbox_test_rpc(bytes(packet),deadline,C.byref(token))
    return result,token.value
def internal(op,body,nonce=bytes(range(1,17)),deadline=1100):
    token=C.c_uint32()
    result=lib.mailbox_test_internal(op,nonce,body,len(body),deadline,C.byref(token))
    return result,token.value
def take():
    out=C.create_string_buffer(88);meta=(C.c_uint32*5)()
    result=lib.mailbox_test_take(out,meta)
    return result,{'id':meta[0],'generation':meta[1],'operation':meta[2],
                   'status':C.c_int32(meta[3]).value,'length':meta[4]},bytearray(out.raw)
def release(disable=1):
    token=C.c_uint32();assert lib.mailbox_test_release(disable,C.byref(token))==1
    return token.value
def release_status(token):
    status=C.c_int32();result=lib.mailbox_test_release_status(token,C.byref(status))
    return result,status.value
def perform(packet,now=1000):
    result,token=queue(packet,(now+100)&MASK);assert result==1,result
    lib.mailbox_test_poll(now,1)
    result,meta,reply=take();assert result==0 and meta['id']==token,(result,meta)
    return meta,reply
class Session:
    serial=0
    def __init__(self,now=1000):
        Session.serial+=1;client=Session.serial.to_bytes(16,'little')
        self.hello=frame(HELLO,client,Session.serial);self.hello[56:]=mac(KEY,self.hello[:56])
        meta,reply=perform(self.hello,now);assert meta['status']==0 and meta['length']==88
        assert reply[56:]==mac(KEY,reply[:56]) and reply[40:56]==client
        self.nonce=bytes(reply[16:32]);self.seq=0
        self.enc=mac(KEY,b'RWK1 enc'+client+self.nonce);self.auth=mac(KEY,b'RWK1 mac'+client+self.nonce)
    def packet(self,op,body=b'',deadline=1500):
        self.seq+=1;p=frame(op,self.nonce,self.seq,deadline,body)
        crypt_body(p,self.enc,self.nonce);p[56:]=mac(self.auth,p[:56]);return p
class MailboxTests(unittest.TestCase):
    def setUp(self):self.assertEqual(lib.mailbox_test_init(KEY,0,0),0)
    def tearDown(self):
        self.assertEqual(lib.mailbox_test_metric(14),0)
        self.assertEqual(lib.mailbox_test_metric(17),0)
    def drain(self,now=1000):lib.mailbox_test_poll(now,200);self.assertEqual(lib.mailbox_test_metric(9),0)
    def test_enqueue_is_pending_until_owner_authenticates_hello(self):
        p=frame(HELLO,bytes(range(16)),55);p[56:]=mac(KEY,p[:56])
        result,token=queue(p);self.assertEqual(result,1)
        self.assertEqual([lib.mailbox_test_metric(i)for i in(1,7,13)],[0,0,0])
        self.assertEqual(take()[0],-16)
        lib.mailbox_test_poll(1000,1);result,meta,reply=take()
        self.assertEqual((result,meta['id'],meta['status'],meta['length']),(0,token,0,88))
        self.assertEqual(reply[56:],mac(KEY,reply[:56]));self.assertEqual(lib.mailbox_test_metric(13),1)
    def test_real_rpc_reaches_keyboard_mouse_decoder(self):
        s=Session();meta,_=perform(s.packet(KEYBOARD,bytes([0,0,4,0,0,0,0,0])))
        self.assertEqual(meta['status'],0)
        meta,reply=perform(s.packet(MOUSE,struct.pack('Bbb',1,65,-65)))
        self.assertEqual(reply[56:],mac(s.auth,reply[:56]));self.drain()
        self.assertEqual([lib.mailbox_test_metric(i)for i in(2,3,4,5)],[65,-65,1,1])
        token=release();self.drain();self.assertEqual(release_status(token),(0,0))
        self.assertEqual([lib.mailbox_test_metric(i)for i in(1,4,5,7)],[0,0,0,0])
    def test_full_requests_cannot_block_priority_release(self):
        s=Session();ids=[]
        for dx in (5,7):
            result,token=queue(s.packet(MOUSE,struct.pack('Bbb',0,dx,0)));self.assertEqual(result,1);ids.append(token)
        self.assertEqual(queue(s.packet(MOUSE,b'\0\x09\0'))[0],-16)
        token=release();self.drain();self.assertEqual(release_status(token),(0,0))
        self.assertEqual(lib.mailbox_test_metric(2),0)
        for expected in ids:
            result,meta,_=take();self.assertEqual((result,meta['id'],meta['status'],meta['length']),(0,expected,-125,0))
    def test_full_results_cannot_block_release_or_usb_progress(self):
        s=Session()
        for dx in (5,7):
            self.assertEqual(queue(s.packet(MOUSE,struct.pack('Bbb',0,dx,0)))[0],1)
            lib.mailbox_test_poll(1000,1)
        self.assertEqual(lib.mailbox_test_metric(11),2);self.drain();self.assertEqual(lib.mailbox_test_metric(2),12)
        self.assertEqual(queue(s.packet(MOUSE,b'\0\x09\0'))[0],-16)
        token=release();self.drain();self.assertEqual(release_status(token),(0,0))
        self.assertEqual(lib.mailbox_test_metric(7),0)
        self.assertEqual([take()[1]['status']for _ in range(2)],[0,0])
    def test_result_backpressure_never_reexecutes_rpc(self):
        s=Session();lib.mailbox_test_fail_result(1)
        self.assertEqual(queue(s.packet(MOUSE,b'\0\x07\0'))[0],1)
        lib.mailbox_test_poll(1000,1);accepted=lib.mailbox_test_metric(10)
        self.assertEqual(take()[0],-16)
        self.drain();self.assertEqual(take()[1]['status'],0)
        self.assertEqual(lib.mailbox_test_metric(10),accepted);self.assertEqual(lib.mailbox_test_metric(2),7)
    def test_absolute_deadline_prevents_late_input(self):
        s=Session();p=s.packet(MOUSE,b'\0\x07\0')
        self.assertEqual(queue(p,1001)[0],1);lib.mailbox_test_poll(1002,1)
        _,meta,_=take();self.assertEqual((meta['status'],meta['length']),(-110,0));self.assertEqual(lib.mailbox_test_metric(10),0)
        token=release();self.drain(1002);self.assertEqual(release_status(token),(0,0))
        meta,_=perform(p,1003);self.assertEqual(meta['status'],-4);self.assertEqual(lib.mailbox_test_metric(2),0)
    def test_rx_off_on_invalidates_old_rpc_session(self):
        s=Session();self.assertEqual(queue(s.packet(MOUSE,b'\1\x07\0'))[0],1)
        command=bytes.fromhex('9f14009f1401');self.assertEqual(lib.mailbox_test_host(command,len(command)),len(command))
        lib.mailbox_test_poll(1001,1);_,meta,_=take();self.assertEqual(meta['status'],-4)
        self.assertEqual([lib.mailbox_test_metric(i)for i in(1,7,2)],[0,0,0]);Session(1002)
    def test_disconnect_generation_cancels_old_rpc(self):
        s=Session();self.assertEqual(queue(s.packet(MOUSE,b'\1\x07\0'))[0],1)
        lib.mailbox_test_transport(0);lib.mailbox_test_transport(1);self.drain(1001)
        _,meta,_=take();self.assertEqual(meta['status'],-125)
        self.assertEqual([lib.mailbox_test_metric(i)for i in(1,7,2)],[0,0,0]);Session(1002)
    def test_bad_auth_returns_actual_error_without_response(self):
        p=frame(HELLO,bytes(range(16)),1);p[56:]=mac(b'x'*32,p[:56])
        meta,_=perform(p);self.assertEqual((meta['status'],meta['length']),(-2,0))
        self.assertEqual([lib.mailbox_test_metric(i)for i in(1,7,13)],[0,0,0])
    def test_control_binding_rejects_8byte_bypass_even_with_nonce(self):
        s=Session();self.assertEqual(internal(1,bytes([0,0,4,0,0,0,0,0]),s.nonce)[0],1)
        lib.mailbox_test_poll(1000,1);_,meta,_=take();self.assertEqual(meta['status'],-125)
        self.assertEqual(lib.mailbox_test_metric(10),0)
    def test_foreign_owner_and_isr_never_execute(self):
        self.assertEqual(lib.mailbox_test_wrong_owner_poll(1000),-1)
        lib.mailbox_test_interrupt(56)
        self.assertEqual(queue(bytes(88))[0],-22)
        lib.mailbox_test_interrupt(0);self.assertEqual(lib.mailbox_test_metric(11),0)
    def test_allocation_failure_rolls_back_and_close_uses_same_allocator(self):
        self.assertEqual(lib.mailbox_test_init(KEY,0,2),-12);self.assertEqual(lib.mailbox_test_metric(15),0)
        self.assertEqual(lib.mailbox_test_init(KEY,0,0),0)
        token=release();self.drain();self.assertEqual(release_status(token),(0,0))
        self.assertEqual(lib.mailbox_test_close(),0);self.assertEqual(lib.mailbox_test_metric(15),0)
        self.assertEqual(queue(bytes(88))[0],-108)
    def test_open_reinit_cannot_leak_queues_or_drop_results(self):
        s=Session();self.assertEqual(queue(s.packet(MOUSE,b'\0\x07\0'))[0],1)
        self.assertEqual(lib.mailbox_test_reinit(),-16)
        self.assertEqual(lib.mailbox_test_metric(15),2)
        self.drain();self.assertEqual(take()[1]['status'],0)
        self.assertEqual(lib.mailbox_test_metric(2),7)
    def test_wrapping_absolute_deadline_and_cancel(self):
        now=0xfffffff0;s=Session(now)
        self.assertEqual(queue(s.packet(MOUSE,b'\0\x07\0',0x80),0x10)[0],1)
        lib.mailbox_test_poll(0x10,1);_,meta,_=take();self.assertEqual(meta['status'],-110)
        self.assertEqual(lib.mailbox_test_metric(10),0)
    def test_optional_report_mode_has_owner_nonce_and_busy_deadline(self):
        self.assertEqual(lib.mailbox_test_init(KEY,1,0),0)
        self.assertEqual(internal(3,b'\1')[0],1);lib.mailbox_test_poll(1000,1);self.assertEqual(take()[1]['status'],0)
        self.assertEqual(internal(1,bytes([0,0,4,0,0,0,0,0]),b'x'*16)[0],1)
        lib.mailbox_test_poll(1000,1);self.assertEqual(take()[1]['status'],-125)
        lib.mailbox_test_block(1)
        for _ in range(30):
            self.assertEqual(internal(1,bytes([0,0,4,0,0,0,0,0]),deadline=1005)[0],1)
            lib.mailbox_test_poll(1000,1)
            result,_,_=take()
            if result==-16:break
        else:self.fail('Expected waveform queue BUSY')
        self.assertEqual(lib.mailbox_test_metric(16),1)
        lib.mailbox_test_poll(1005,1);self.assertEqual(take()[1]['status'],-110)
        token=release();lib.mailbox_test_block(0);self.drain(1006);self.assertEqual(release_status(token),(0,0))
        self.assertEqual(lib.mailbox_test_metric(4),0)
if __name__=='__main__':unittest.main(verbosity=2)
