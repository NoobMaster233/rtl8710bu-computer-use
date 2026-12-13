#!/usr/bin/env python3
"""Next-boot nonce admission; no USB/network or private fixture values."""
import hashlib
import hmac
import json
from pathlib import Path
import struct
import tempfile
import unittest
import watch_autonomous_replug as s
class Tests(unittest.TestCase):
    def test_exact_next_boot_session_oracle(self):
        key=bytes(range(32));tag=bytes(range(16));nonce=hmac.new(key,b'RWK1/HELLO/nonce-counter/v1'+tag+struct.pack('>QQ',6,2),hashlib.sha256).digest()[:16]
        self.assertEqual(s.matched_session(key,tag,6,nonce),2)
        with self.assertRaises(RuntimeError):s.matched_session(key,tag,5,nonce)
        with self.assertRaises(RuntimeError):s.matched_session(key,tag,7,nonce)
        with self.assertRaises(RuntimeError):s.matched_session(key,tag,6,nonce,3,64)
    def test_wrong_key_or_tag_never_passes(self):
        key=bytes(range(32));tag=bytes(range(16));nonce=hmac.new(key,b'RWK1/HELLO/nonce-counter/v1'+tag+struct.pack('>QQ',6,1),hashlib.sha256).digest()[:16]
        with self.assertRaises(RuntimeError):s.matched_session(key[::-1],tag,6,nonce)
        with self.assertRaises(RuntimeError):s.matched_session(key,tag[::-1],6,nonce)
    def test_running_receipt_advances_after_verified_baseline_and_rejects_mutations(self):
        image=b'\xff'*0x200000;blob=bytes(range(164));proof={'durable_boot_number':9,'parent_sha256':'parent','candidate_sha256':'wrapper','selector_after':'0xffffff80'}
        expected=s.admission.committed_array(image,blob,10,0xffffff80,base_boot=9)
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);baseline=root/'baseline.json';running=root/'running.json'
            value={'result':'installed_owner_running_authenticated_LAN_stable','baseline_proof':str(baseline),
                'parent_sha256':'parent','candidate_sha256':'wrapper','last_full_array_verified_boot':9,
                'last_full_array_sha256':hashlib.sha256(image).hexdigest(),'stable_seconds':600,'device_left_running':True,
                'host_Flash_programmed':False,'host_Flash_erased':False,'business_firmware_uploaded':False,'USB_reset_sent':False,'input_sent':False,
                'current_authenticated_durable_boot':10,'expected_current_array_sha256':hashlib.sha256(expected).hexdigest(),'cleanup_errors':[]}
            running.write_text(json.dumps(value));self.assertEqual(s.running_next_boot(baseline,proof,image,blob,running),11)
            for key,bad in(('stable_seconds',20),('current_authenticated_durable_boot',9),('host_Flash_programmed',True),('expected_current_array_sha256','different'),('parent_sha256','different')):
                running.write_text(json.dumps({**value,key:bad}))
                with self.assertRaises(RuntimeError):s.running_next_boot(baseline,proof,image,blob,running)
if __name__=='__main__':unittest.main()
