#!/usr/bin/env python3
"""Offline combined-trial proof gates and whole-CPU-reset RAM ownership checks."""
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
import run_ram_trial as t
import check_bulk_trial as bulk


class Ram(t.TrialReceiver):
    def __init__(self):
        self.scan_work=True;self.work=bytes(t.SCAN_WORK_BYTES);self.writes=[]
        self.words={0x1000b508:0x10017000,0x40002800:1,t.CALLBACK:t.OEM,
                    0x10005eb0:0xbf004770,0x1000106c:0x100064c5}
    def read_mem32(self,address):return self.words[address]
    def read(self,address,length):
        assert (address,length)==(t.SCAN_WORK,t.SCAN_WORK_BYTES)
        return self.work
    def write_ram(self,address,data):
        assert (address,len(data))==(t.SCAN_WORK,t.SCAN_WORK_BYTES)
        self.writes.append((address,len(data)));self.work=data


class Tests(unittest.TestCase):
    def test_missing_actual_proofs_cannot_open_USB(self):
        argv=['tool','--run','--reset-known-zero-mps','--build',str(t.HERE/'runtime-v5-scan-offline')]
        with patch.object(sys,'argv',argv),patch.object(t,'open_receiver') as opened:
            with self.assertRaisesRegex(RuntimeError,'actual foundation/storage/stage2'):t.main()
            opened.assert_not_called()

    def test_scan_work_write_capability_is_opt_in_and_cannot_cross_reservation(self):
        d=t.TrialReceiver()
        with self.assertRaises(ValueError):d.write_ram32(t.SCAN_WORK,0)
        d.scan_work=True
        with patch.object(d,'setup') as setup,patch.object(d,'wait',return_value=0):
            d.write_ram32(t.SCAN_WORK,0)
            self.assertEqual(setup.call_args_list[0].args,(0x80f8,t.SCAN_WORK))
        for address,length in ((t.SCAN_WORK-4,8),(t.SCAN_WORK+t.SCAN_WORK_BYTES-4,8),
                               (t.BASE+t.SIZE-4,8),(0x08005004,4),(t.CALLBACK,4)):
            with patch.object(d,'write_ram32') as words:
                with self.assertRaises(ValueError):d.write_ram(address,bytes(length))
                words.assert_not_called()

    def residue(self,before,cookie,plugin=True):
        b=bytearray(before);at=t.SCAN_COOKIE-t.SCAN_WORK;b[at:at+16]=cookie
        if plugin:struct.pack_into('<2I',b,0x18,0x31535752,1)
        return bytes(b)

    def test_no_RAM_restore_while_task_watchdog_hook_or_new_heap_can_own_it(self):
        before=bytes(t.SCAN_WORK_BYTES);cookie=b'MCSCAN01abcdefgh'
        for address,value in ((0x40002800,0x56a500a0),(t.CALLBACK,t.ENTRY),
                              (0x10005eb0,0x12345678),(0x1000106c,t.BASE|1),
                              (0x1000b508,t.SCAN_WORK)):
            d=Ram();d.work=self.residue(before,cookie);d.words[address]=value
            with self.assertRaises(RuntimeError):t.restore_scan_work(d,before,cookie,True)
            self.assertFalse(d.writes)

    def test_exact_cookie_and_known_post_reset_plugin_work_restore_all_60KiB(self):
        before=bytes(t.SCAN_WORK_BYTES);cookie=b'MCSCAN01abcdefgh';d=Ram();d.work=self.residue(before,cookie)
        t.restore_scan_work(d,before,cookie,True)
        self.assertEqual(d.work,before);self.assertEqual(d.writes,[(t.SCAN_WORK,t.SCAN_WORK_BYTES)])
        d=Ram();d.work=self.residue(before,cookie,False);t.restore_scan_work(d,before,cookie,False)
        self.assertEqual(d.work,before)

    def test_unknown_or_wrong_cookie_RAM_is_preserved(self):
        before=bytes(t.SCAN_WORK_BYTES);cookie=b'MCSCAN01abcdefgh'
        for wrong_cookie,after_reset in ((True,True),(False,False)):
            d=Ram();d.work=self.residue(before,cookie if not wrong_cookie else b'MCSCAN01ijklmnop')
            saved=d.work
            with self.assertRaises(RuntimeError):t.restore_scan_work(d,before,cookie,after_reset)
            self.assertEqual(d.work,saved);self.assertFalse(d.writes)

    def test_WIFI_status_does_not_hide_constructor_or_radio_errors(self):
        words=[0x31535752,1,6,0,12,0,1,0,1,0,0x21,4,0,10,8192]
        def encode(w):return b'WIFS'+struct.pack('<15I',*w)
        d=bulk.decode_wifi(encode(words));self.assertEqual(d['count'],0)
        for index,value in ((0,0),(1,2),(2,0xe004),(3,1),(5,17),(7,1),(9,1),(12,0xfffffffd)):
            bad=words.copy();bad[index]=value
            with self.assertRaises(RuntimeError):bulk.decode_wifi(encode(bad))


if __name__=='__main__':unittest.main()
