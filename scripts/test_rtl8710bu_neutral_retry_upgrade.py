#!/usr/bin/env python3
"""Offline-only bounds checks using a synthetic journal over a proven backup."""
import json
from pathlib import Path
import struct
import tempfile
import unittest
import check_rtl8710bu_owner_retry_baseline as baseline
import install_rtl8710bu_owner_retry_storage as storage
from rtl8710bu_selector import PAIRS

ROOT=baseline.ROOT
BLOB=baseline.old.load_provision(ROOT/'firmware/rtl8710bu-wifi-hid/local/network-test.private.rwc2')
BASE=baseline.source()


def fixture(count=37):
    image=bytearray(BASE)
    for number in range(33,count+1):
        start=0x1e0000+(number-1)*256
        image[start:start+12]=baseline.old.boot.owner.record(number,BLOB[48:64])
    return bytes(image)


class UpgradeTests(unittest.TestCase):
    def test_actual_prior_array_and_synthetic_new_journal(self):
        self.assertEqual(baseline.validate_array(BASE,BASE,BLOB),32)
        self.assertEqual(baseline.validate_array(fixture(),BASE,BLOB),37)

    def test_protected_regions_rejected(self):
        for offset in (0,0x1000,0x2000,0x5000,0x5004,0x8040,0x100000,0x140000,0x180000,0x1dd000,0x1ff000):
            damaged=bytearray(fixture());damaged[offset]^=1
            with self.subTest(offset=hex(offset)),self.assertRaises(RuntimeError):
                baseline.validate_array(bytes(damaged),BASE,BLOB)

    def test_journal_invalid_tail_and_capacity_rejected(self):
        for offset in (0x1e2000,0x1e2500,0x1e2400+20,0x1fef00):
            damaged=bytearray(fixture());damaged[offset]^=1
            with self.subTest(offset=hex(offset)),self.assertRaises(RuntimeError):
                baseline.validate_array(bytes(damaged),BASE,BLOB)

    def test_exact_source_and_model_receipts_make_fixed_plan(self):
        image=fixture()
        with tempfile.TemporaryDirectory(prefix='offline-neutral-fixture-')as directory:
            folder=Path(directory);path=folder/'result.json'
            (folder/'full-array-after.private.bin').write_bytes(image)
            proof={'result':baseline.PASS,'full_array_verified':True,'cleanup_errors':[],
                'durable_boot_number':37,'authenticated_boot':37,'authenticated_STATUS_passed':True,
                'immutable_outside_boot_journal_verified':True,'final_array_sha256':storage.sha(image),
                **{k:False for k in('Flash_written','eFuse_written','firmware_uploaded','USB_reset_sent','input_sent')}}
            path.write_text(json.dumps(proof))
            inactive,target,plan=storage.inputs(path)
            self.assertEqual(storage.STORAGE_BOOT,37)
            self.assertEqual(struct.unpack_from('<II',inactive,0x5000),(0x08002000,0xfffff000))
            self.assertFalse(plan['activation_supported']);self.assertFalse(plan['metadata_erase_supported'])
            self.assertFalse(plan['config_or_counter_write_supported'])
            self.assertEqual([int(row['offset'],16)for row in plan['pages']],list(storage.PAGES))
            for offset in range(0,0x200000,4096):
                if offset not in storage.PAGES:self.assertEqual(inactive[offset:offset+4096],target[offset:offset+4096])
            self.assertEqual(inactive[:0x5004],image[:0x5004]);self.assertEqual(inactive[0x5008:],image[0x5008:])
            storage.prior.classify(inactive,inactive,target,set())
            counterfeit=bytearray(inactive);counterfeit[0x1dd060]^=1
            with self.assertRaises(RuntimeError):storage.prior.classify(bytes(counterfeit),inactive,target,set())
            proof['authenticated_boot']=38;path.write_text(json.dumps(proof))
            with self.assertRaises(RuntimeError):storage.inputs(path)
            proof['authenticated_boot']=37;proof['input_sent']=True;path.write_text(json.dumps(proof))
            with self.assertRaises(RuntimeError):storage.inputs(path)

    def test_only_reviewed_single_bit_transitions(self):
        self.assertIn((0xfffff800,0xfffff000),PAIRS)
        self.assertIn((0xfffff000,0xffffe000),PAIRS)
        self.assertNotIn((0xfffff800,0xffffe000),PAIRS)
        for before,after in PAIRS:
            self.assertEqual(before&after,after)
            self.assertEqual((before^after).bit_count(),1)


if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(UpgradeTests))
    out=ROOT/'research/realtek-usb-wifi/boot-storage/owner-autostart/neutral-retry-upgrade-host-tests.json'
    out.write_text(json.dumps({'passed':result.wasSuccessful(),'test_groups':result.testsRun,
        'hardware_access':False,'source_new_journal_is_synthetic':True,'private_receipt_or_sealed_plan_written':False},indent=2)+'\n')
    raise SystemExit(not result.wasSuccessful())
