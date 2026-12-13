#!/usr/bin/env python3
"""Same-image service admission and bounded Flash reread, without USB."""
import json
from pathlib import Path
import tempfile
import unittest
import start_autonomous_owner as s

class Tests(unittest.TestCase):
    def test_completed_same_image_acceptance_required(self):
        with tempfile.TemporaryDirectory()as directory:
            file=Path(directory)/'result.json'
            value={'result':s.boot.PASS,'parent_sha256':'parent','candidate_sha256':'wrapper','cleanup_errors':[],
                'full_array_verified':True,'scan_work_restored_verified':True,'high_and_reset_scratch_restored_verified':True}
            file.write_text(json.dumps(value));self.assertEqual(s.require_success(file,'parent','wrapper'),value)
            for key,bad in [('result','in_progress'),('parent_sha256','different'),('cleanup_errors',['failure']),('full_array_verified',False)]:
                altered={**value,key:bad};file.write_text(json.dumps(altered))
                with self.assertRaises(RuntimeError):s.require_success(file,'parent','wrapper')
    def test_bounded_boot_parent_config_and_entire_journal_reread(self):
        expected=b'\xff'*0x200000
        class Native:
            def __init__(self,bad=False):self.calls=[];self.bad=bad
            def read(self,address,length):
                self.calls.append((address,length));out=expected[address-0x08000000:address-0x08000000+length]
                return b'X'+out[1:]if self.bad and address==0x081dd000 else out
        dev=Native();s.checked_prefix(dev,expected)
        self.assertEqual(dev.calls,[(0x08000000,0x10000),(0x081c0000,0x8000),(0x081dd000,0x1000),(0x081e0000,0x1f000)])
        with self.assertRaises(RuntimeError):s.checked_prefix(Native(True),expected)
if __name__=='__main__':unittest.main()
