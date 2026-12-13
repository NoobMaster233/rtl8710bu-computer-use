#!/usr/bin/env python3
"""Offline protected-array and read-only restart admission checks."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import check_rtl8710bu_owner_active_baseline as baseline
import install_rtl8710bu_owner_retry_storage as release

sys.path.insert(0,str(baseline.ROOT/'firmware/rtl8710bu-usb-hid/mce'))
import run_autostart_trial as trial

ROOT=baseline.ROOT
PRIVATE=ROOT/'firmware/rtl8710bu-wifi-hid/local/network-test.private.rwc2'
BLOB=baseline.old.load_provision(PRIVATE)
BASE=baseline.source()
STORAGE=baseline.SOURCE/'result.json'


def fixture(count=41):
    image=bytearray(BASE);struct.pack_into('<I',image,0x5004,0xffffe000)
    for number in range(40,count+1):
        at=0x1e0000+(number-1)*256;image[at:at+12]=trial.owner.record(number,BLOB[48:64])
    return bytes(image)


class Tests(unittest.TestCase):
    def test_exact_activation_and_new_journal_only(self):
        self.assertEqual(baseline.validate_array(fixture(),BASE,BLOB),41)
        for at in (0,0x2000,0x5004,0x8040,0x100000,0x140000,0x180000,0x1c0000,0x1dd000,0x1ff000):
            changed=bytearray(fixture());changed[at]^=1
            with self.subTest(at=hex(at)),self.assertRaises(RuntimeError):baseline.validate_array(bytes(changed),BASE,BLOB)
    def test_prior_boot_and_noncanonical_new_page_rejected(self):
        with self.assertRaises(RuntimeError):baseline.validate_array(fixture(40),BASE,BLOB)
        for at in (0x1e2800+20,0x1e2900,0x1fef00):
            changed=bytearray(fixture());changed[at]^=1
            with self.subTest(at=hex(at)),self.assertRaises(RuntimeError):baseline.validate_array(bytes(changed),BASE,BLOB)
    def test_readonly_baseline_admits_same_image_without_inventing_RAM_restore(self):
        image=fixture()
        with tempfile.TemporaryDirectory(prefix='offline-active-baseline-')as directory:
            out=Path(directory);path=out/'result.json';(out/'full-array-after.private.bin').write_bytes(image)
            proof={'schema':baseline.SCHEMA,'result':baseline.PASS,'parent_sha256':release.PARENT_SHA,
                'candidate_sha256':release.CANDIDATE_SHA,'source_full_array_sha256':baseline.SOURCE_SHA,
                'full_array_verified':True,'durable_boot_number':41,'authenticated_boot':41,
                'authenticated_STATUS_passed':True,'authenticated_stability_seconds':12.,
                'active_selector':release.ACTIVE_SELECTOR,'no_old_RAM_restoration_after_replug':True,
                'original_boot_verified':True,'final_array_sha256':trial.old.digest(image),'cleanup_errors':[],
                'retained_state':{'failures':0,'maintenance':0},
                **{k:False for k in('RAM_written','borrowed_RAM','Flash_written','eFuse_written','firmware_uploaded','USB_reset_sent','input_sent')}}
            path.write_text(json.dumps(proof));admitted=trial.inputs(STORAGE,PRIVATE,release,path)[0]
            self.assertEqual(trial.old.digest(admitted),trial.old.digest(image))
            self.assertNotIn('scan_work_restored_verified',proof)
            for key,value in [('RAM_written',True),('input_sent',True),('authenticated_boot',42),
                ('authenticated_stability_seconds',1),('original_boot_verified',False)]:
                path.write_text(json.dumps({**proof,key:value}))
                with self.subTest(key=key),self.assertRaises(RuntimeError):trial.inputs(STORAGE,PRIVATE,release,path)


if __name__=='__main__':unittest.main()
