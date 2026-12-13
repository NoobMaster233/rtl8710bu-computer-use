#!/usr/bin/env python3
"""Offline host transfer-boundary regression, no USB/context calls."""
import unittest
from check_bulk_trial import write_short_packet_framed

class Device:
    def __init__(self,short=False):self.writes=[];self.short=short
    def write(self,endpoint,payload,timeout):
        self.writes.append((endpoint,bytes(payload),timeout))
        return len(payload)-1 if self.short and payload else len(payload)

class Tests(unittest.TestCase):
    def test_only_full_packet_boundaries_get_explicit_terminator(self):
        for maximum in (64,512):
            for length in (4,63,64,65,127,128,511,512):
                with self.subTest(maximum=maximum,length=length):
                    dev=Device();payload=b'x'*length
                    terminator=write_short_packet_framed(dev,3,payload,maximum)
                    self.assertEqual(terminator,length%maximum==0)
                    self.assertEqual(dev.writes[0],(3,payload,500))
                    self.assertEqual(len(dev.writes),2 if terminator else 1)
                    if terminator:self.assertEqual(dev.writes[1],(3,b'',500))
    def test_short_write_does_not_get_terminator_or_success(self):
        dev=Device(short=True)
        with self.assertRaises(RuntimeError):write_short_packet_framed(dev,3,b'x'*512,512)
        self.assertEqual(len(dev.writes),1)
    def test_invalid_geometry_or_empty_request_never_writes(self):
        for payload,maximum in ((b'x',0),(b'x',1024),(b'',512)):
            dev=Device()
            with self.assertRaises(ValueError):write_short_packet_framed(dev,3,payload,maximum)
            self.assertEqual(dev.writes,[])

if __name__=='__main__':unittest.main(verbosity=2)
