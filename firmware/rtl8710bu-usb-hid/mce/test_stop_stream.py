#!/usr/bin/env python3
"""Offline USB stream model: late input, quiet gaps and a tagged DONE reply."""
import unittest
from unittest.mock import patch
import usb.core
import usb.util
import owner_lan_trial as wire
import rtl8710bu_usb_context as contexts

IDENT={'vid':'1784','pid':'0008','busnum':1,'devnum':61}
CONFIG=bytes.fromhex('09022000010100a0fa0904000002ffffff020705820200020007050302000200')


class Clock:
    def __init__(self):self.now=0
    def __call__(self):return self.now


class Device:
    def __init__(self,clock,ack=True):
        self.clock=clock;self.pending=[b'\x9e'+b'\x87'*30,b'\x80',b'ERNG'];self.sent=[];self.ack=ack
    def ctrl_transfer(self,kind,request,*args,**kwargs):
        assert(kind,request)==(0x80,6);return CONFIG
    def is_kernel_driver_active(self,interface):return False
    def write(self,endpoint,payload,**kwargs):
        assert endpoint==3 and payload==b'DONE';self.sent.append(payload)
        self.pending=([b'\x80',None,b'DONE']if self.ack else [])
        return len(payload)
    def read(self,endpoint,length,timeout):
        assert endpoint==0x82 and length==512
        item=self.pending.pop(0)if self.pending else None
        self.clock.now+=.001 if item is not None else timeout/1000
        if item is None:raise usb.core.USBTimeoutError('modeled quiet gap')
        return item


def run_model(ack=True,foreign=False):
    clock=Clock();device=Device(clock,ack)
    class Context:
        backend=object()
        def __init__(self,port):assert port=='1-5'
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def identity(self):return{**IDENT,'devnum':62}if foreign else IDENT
        def own_device(self,dev):assert dev is device;return dev
    with patch.object(contexts,'FreshUsbContext',Context),patch.object(usb.core,'find',return_value=device),\
         patch.object(usb.util,'claim_interface'),patch.object(usb.util,'release_interface'),\
         patch.object(wire.time,'monotonic',clock):
        result=wire.request_stop(IDENT)
    return result,device,clock


class Tests(unittest.TestCase):
    def test_pending_input_and_error_reply_do_not_hide_ack_after_quiet_gap(self):
        result,device,clock=run_model()
        self.assertTrue(result['requested']);self.assertTrue(result['acknowledged'])
        self.assertEqual(result['pending_packets_drained'],3)
        self.assertEqual(device.sent,[b'DONE']);self.assertLess(clock.now,2)
    def test_missing_ack_has_finite_receive_budget(self):
        result,device,clock=run_model(ack=False)
        self.assertTrue(result['requested']);self.assertNotIn('acknowledged',result)
        self.assertEqual(device.sent,[b'DONE']);self.assertLess(clock.now,6.5)
    def test_changed_device_receives_no_command(self):
        result,device,_=run_model(foreign=True)
        self.assertFalse(result['requested']);self.assertEqual(device.sent,[])


if __name__=='__main__':unittest.main()
