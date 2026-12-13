#!/usr/bin/env python3
"""One-bit activation, preserved lineage, reset-trigger bounds and context guards."""
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock
import zlib
import run_autostart_trial as s
from check_bulk_trial import decode_stat,STAT_FIELDS
class Native:
    def __init__(self,selector=0xfffffffc,pointer=0x08002000,wdg=1):
        self.selector=selector;self.pointer=pointer;self.wdg=wdg;self.controls=0;self.dev=self;self.setup={};self.calls=[];self.events=[]
    def read_flash32(self,at):return self.pointer if at==0x5000 else self.selector
    def read_mem32(self,at):return s.old.OEM if at==s.old.CALLBACK else self.wdg
    def _read_control32(self,at):return 0
    def ctrl_transfer(self,kind,request,register,index,data,timeout):
        value=int.from_bytes(data,'little');self.calls.append((register,value));self.setup[register]=value
        if register==0x806c:
            assert self.setup[0x80f8]==0x5004 and self.setup[0x809c]==0xfffffff8 and value==0x81000000
            assert self.events[-1]['action']=='activation_single_bit_intent';self.selector=0xfffffff8
        return 4
    def journal(self,action,**fields):self.events.append({'action':action,**fields})
class Tests(unittest.TestCase):
    def test_exact_single_bit_activation_without_erase_or_pointer_change(self):
        dev=Native();s.activate_once(dev,dev.journal)
        self.assertEqual(dev.calls,[(0x80f8,0x5004),(0x809c,0xfffffff8),(0x806c,0x81000000)])
        self.assertEqual(dev.selector,0xfffffff8);self.assertEqual(dev.pointer,0x08002000)
        self.assertEqual(dev.events[-1]['action'],'activation_single_bit_verified')
    def test_wrong_pointer_nonFC_or_existing_watchdog_prevents_any_write(self):
        for kwargs in({'pointer':0x8008000},{'selector':0xfffffff8},{'selector':0xfffffffe},{'wdg':0x56a500a0}):
            dev=Native(**kwargs)
            with self.assertRaises(RuntimeError):s.activate_once(dev,dev.journal)
            self.assertFalse(dev.calls)
    def test_committed_array_only_changes_selector_and_fresh_boot_pages(self):
        before=bytearray(b'\xff'*0x200000);struct.pack_into('<II',before,0x5000,0x08002000,0xfffffffc)
        blob=bytes(range(164))
        for boot in range(4,8):
            after=s.committed_array(before,blob,boot)
            self.assertEqual(after[:0x5004],before[:0x5004]);self.assertEqual(after[0x5008:0x1e0400],before[0x5008:0x1e0400])
            for count in range(5,boot+1):
                at=0x1e0000+(count-1)*256
                self.assertEqual(after[at:at+256],s.owner.record(count,blob[48:64])+b'\xff'*244)
            self.assertEqual(after[0x1e0700:],before[0x1e0700:])
        with self.assertRaises(ValueError):s.committed_array(before,blob,8)
    def test_valid_and_corrupt_retained_state(self):
        body=struct.pack('<5I',1,0,0,0,5);crc=zlib.crc32(body)
        data=struct.pack('<I',0x31425441)+body+struct.pack('<II',crc,crc^0xffffffff)
        self.assertEqual(s.decode_boot_state(data)['serial'],5)
        for at in(0,4,8,12,24,28):
            bad=bytearray(data);bad[at]^=1
            with self.assertRaises(RuntimeError):s.decode_boot_state(bad)
    def test_startup_context_is_explicit_not_globally_relaxed(self):
        values=dict.fromkeys(STAT_FIELDS,0);values.update(phase=4,loops=1,task_handle=0x10002e60,libc_break=0x10017000)
        packet=b'MCES'+struct.pack('<15I',*(values[k]for k in STAT_FIELDS))
        self.assertEqual(decode_stat(packet,expected_irq_ipsr=0)['irq_ipsr'],0)
        with self.assertRaises(ValueError):decode_stat(packet)
        with self.assertRaises(ValueError):decode_stat(packet,expected_irq_ipsr=7)
    def test_lazy_heap_zero_only_allowed_in_explicit_autonomous_context(self):
        values=dict.fromkeys(STAT_FIELDS,0);values.update(phase=4,loops=1,task_handle=0x10002e60)
        def packet():return b'MCES'+struct.pack('<15I',*(values[k]for k in STAT_FIELDS))
        self.assertEqual(decode_stat(packet(),expected_irq_ipsr=0,allow_zero_libc=True)['libc_break'],0)
        with self.assertRaises(ValueError):decode_stat(packet(),expected_irq_ipsr=0)
        with self.assertRaises(ValueError):decode_stat(packet(),allow_zero_libc=True)
        for bad in(1,0x1001654f,0x10020000,0x1002ffff):
            values['libc_break']=bad
            with self.assertRaises(ValueError):decode_stat(packet(),expected_irq_ipsr=0,allow_zero_libc=True)
        values.update(libc_break=0x10017000,error=1)
        with self.assertRaises(ValueError):decode_stat(packet(),expected_irq_ipsr=0,allow_zero_libc=True)
    def test_same_image_retry_never_reprograms_activation(self):
        dev=Native(selector=0xffffff80)
        self.assertFalse(s.activate_or_verify(dev,dev.journal,0xffffff80,0xffffff80,retry=True))
        self.assertFalse(dev.calls)
        self.assertEqual(dev.events[-1]['action'],'existing_activation_verified_no_repeat_PP')
        for kwargs in({'selector':0xffffffc0},{'pointer':0x08008000}):
            bad=Native(**kwargs)
            with self.assertRaises(RuntimeError):s.activate_or_verify(bad,bad.journal,0xffffff80,0xffffff80,retry=True)
            self.assertFalse(bad.calls)
    def test_retry_boot5_to6_keeps_existing_records_and_rejects_holes(self):
        blob=bytes(range(164));before=bytearray(b'\xff'*0x200000)
        struct.pack_into('<II',before,0x5000,0x08002000,0xffffff80)
        for count in range(1,6):
            at=0x1e0000+(count-1)*256;before[at:at+12]=s.owner.record(count,blob[48:64])
        self.assertEqual(s.durable_count(before,blob),5)
        after=s.committed_array(before,blob,6,0xffffff80,base_boot=5)
        self.assertEqual(after[:0x1e0500],before[:0x1e0500]);self.assertEqual(after[0x1e050c:],before[0x1e050c:])
        self.assertEqual(s.durable_count(after,blob),6)
        for at in(0x1e0000,0x1e0400):
            bad=bytearray(after);bad[at:at+256]=b'\xff'*256
            with self.assertRaises(RuntimeError):s.durable_count(bad,blob)
        with self.assertRaises(ValueError):s.committed_array(before,blob,4,0xffffff80,base_boot=5)
    def test_longer_retry_history_reconstructs_exact_prefix_without_relaxing_trial_limit(self):
        blob=bytes(range(164));before=bytearray(b'\xff'*0x200000)
        struct.pack_into('<II',before,0x5000,0x08002000,0xffffffc0)
        for count in range(1,5):
            at=0x1e0000+(count-1)*256;before[at:at+12]=s.owner.record(count,blob[48:64])
        empty=s.reconstruct_admitted_array(before,blob,4,0xffffff80)
        self.assertEqual(s.durable_count(empty,blob),4)
        after=s.reconstruct_admitted_array(before,blob,8,0xffffff80)
        self.assertEqual(s.durable_count(after,blob),8)
        self.assertEqual(after[:0x5004],before[:0x5004]);self.assertEqual(after[0x5008:0x1e0400],before[0x5008:0x1e0400])
        self.assertEqual(after[0x1e0800:],before[0x1e0800:])
        with self.assertRaises(ValueError):s.committed_array(before,blob,8,0xffffff80)
    def test_resume_requires_preserved_complete_baseline_and_all_RAM_backups(self):
        expected=b'baseline';pin='parent';candidate='wrapper'
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);file=root/'result.json'
            j={'result':'recovery_required','schema':'RWK_OWNER_AUTONOMOUS_BOOT_1','parent_sha256':pin,
                'candidate_sha256':candidate,'before_array_sha256':s.old.digest(expected),
                'business_firmware_uploaded':False,'host_USB_reset_attempted':False,
                'cleanup_errors':['Original boot not verified; preserve all possibly active RAM']}
            (root/'full-array-before.private.bin').write_bytes(expected)
            names=[('work-before.private.bin',s.old.SCAN_WORK_BYTES),('high-before.private.bin',s.old.SIZE),
                ('reset-trigger-scratch-before.private.bin',s.watchdog.SCRATCH_BYTES)]
            for name,length in names:(root/name).write_bytes(b'\0'*length)
            file.write_text(json.dumps(j));source,buffers=s.resume_inputs(file,expected,pin,candidate)
            self.assertEqual([len(b)for b in buffers],[n for _,n in names])
            j['host_USB_reset_attempted']=True;file.write_text(json.dumps(j))
            with self.assertRaises(RuntimeError):s.resume_inputs(file,expected,pin,candidate)
            j['host_USB_reset_attempted']=False;file.write_text(json.dumps(j))
            (root/names[0][0]).write_bytes(b'')
            with self.assertRaises(RuntimeError):s.resume_inputs(file,expected,pin,candidate)
    def test_reboot_trigger_write_extension_is_bounded(self):
        dev=object.__new__(s.Receiver);dev.scan_work=True;commands=[]
        with mock.patch.object(dev,'setup',side_effect=lambda r,v:commands.append((r,v))),mock.patch.object(dev,'wait',return_value=0):
            dev.write_ram32(s.watchdog.SCRATCH,123);self.assertEqual(commands[0],(0x80f8,s.watchdog.SCRATCH))
            for bad in(0x10001000,0x10031f80,0x08005004,0x1003b000):
                with self.assertRaises(ValueError):dev.write_ram32(bad,0)
    def test_storage_proof_rejected_before_USB(self):
        _,expected,_=s.storage.inputs()
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);proof=root/'result.json';proof.write_text(json.dumps({'result':'in_progress'}));array=root/'full-array-after.private.bin';array.write_bytes(expected);array.chmod(0o600)
            with mock.patch.object(s,'open_native')as opened:
                with self.assertRaisesRegex(RuntimeError,'storage proof'):s.inputs(proof,s.ROOT/'firmware/rtl8710bu-wifi-hid/local/network-test.private.rwc2')
                opened.assert_not_called()
    def test_schema2_is_explicit_and_old_three_failure_state_is_separate(self):
        body=struct.pack('<5I',2,0,0,0,1);crc=zlib.crc32(body)
        data=struct.pack('<I',0x32425441)+body+struct.pack('<II',crc,crc^0xffffffff)
        self.assertEqual(s.decode_boot_state(data,2)['version'],2)
        with self.assertRaises(RuntimeError):s.decode_boot_state(data,1)
    def test_E0_activation_image_is_a_single_selector_word_and_boot5_page(self):
        before=bytearray(b'\xff'*0x200000);struct.pack_into('<II',before,0x5000,0x08002000,0xfffffff0)
        blob=bytes(range(164));after=s.committed_array(before,blob,5,0xffffffe0)
        self.assertEqual(struct.unpack_from('<II',after,0x5000),(0x08002000,0xffffffe0))
        self.assertEqual(after[0x1e0400:0x1e040c],s.owner.record(5,blob[48:64]))
        self.assertEqual(after[0x5008:0x1e0400],before[0x5008:0x1e0400])
if __name__=='__main__':unittest.main()
