#!/usr/bin/env python3
"""Owner-trial preflight lineage and capture-decoder guards, no USB."""
import ctypes as C
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock
import zlib
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE))
import run_owner_trial as s
import owner_lan_trial as wire
import owner_private_diagnostics as private_diag
from make_provision_v2 import encode
BLOB=encode('offline-test','example-password',bytes(range(1,33)),bytes(range(16,32)),49152)
lib=C.CDLL(str(HERE/'build-offline/libmce_codec.so'))
lib.mce_mcir2_keyboard.argtypes=[C.c_uint8,C.c_uint8,C.c_void_p,C.c_size_t]
lib.mce_mcir2_mouse.argtypes=[C.c_int,C.c_int,C.c_uint8,C.c_void_p,C.c_size_t]
def raw(mouse=False,mods=0,key=0,dx=0,dy=0):
    out=C.create_string_buffer(128)
    n=lib.mce_mcir2_mouse(dx,dy,0,out,128)if mouse else lib.mce_mcir2_keyboard(mods,key,out,128)
    assert n>0;data=out.raw[:n];packets=[];at=0
    while at<n:
        count=1+(data[at]&31);packets.append(data[at:at+count]);at+=count
    assert at==n;return packets
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.private=self.root/'private.bin';self.private.write_bytes(BLOB);self.private.chmod(0o600)
        fresh=s.prepare.inputs()[2];self.config=fresh[:0x1dd000]+s.config_image(BLOB)+fresh[0x1de000:]
        self.cfg=self.root/'result.json';self.proof={'result':s.CONFIG_PASS,'private_config_stored':True,'all_boot_pages_still_FF':True,
            'full_array_verified':True,'scratch_restored_verified':True,'cleanup_errors':[],'final_array_sha256':s.old.digest(self.config)}
        self.cfg.write_text(json.dumps(self.proof));(self.root/'full-array-after.private.bin').write_bytes(self.config)
    def test_exact_first_boot_and_single12B_counter_delta(self):
        meta,payload,blob,before,after,boot,text,sha=s.inputs(s.BUILD,self.cfg,self.private)
        self.assertEqual((boot,blob,before),(1,BLOB,self.config));self.assertEqual(s.old.digest(payload),s.PIN)
        self.assertEqual(after[:0x1e0000],before[:0x1e0000]);self.assertEqual(after[0x1e000c:],before[0x1e000c:])
        head=b'BPJ1'+struct.pack('<I',1);self.assertEqual(after[0x1e0000:0x1e000c],head+struct.pack('<I',zlib.crc32(head+BLOB[48:64]+struct.pack('<I',496))))
    def test_prior_success_advances_counter_never_rewinds_or_uses_torn_lineage(self):
        _,_,_,_,after,_,_,sha=s.inputs(s.BUILD,self.cfg,self.private)
        prior=self.root/'prior';prior.mkdir();proof=prior/'result.json'
        j={'result':s.PASS,'payload_sha256':s.PIN,'full_array_verified':True,'scratch_restored_verified':True,
           'scan_work_restored_verified':True,'cleanup_errors':[],'configuration_array_sha256':sha,'boot_number':1,'final_array_sha256':s.old.digest(after)}
        proof.write_text(json.dumps(j));(prior/'full-array-after.private.bin').write_bytes(after)
        self.assertEqual(s.inputs(s.BUILD,self.cfg,self.private,proof)[5],2)
        changed=bytearray(after);changed[0x1e0000]^=1;(prior/'full-array-after.private.bin').write_bytes(changed)
        with self.assertRaisesRegex(RuntimeError,'lineage'):s.inputs(s.BUILD,self.cfg,self.private,proof)
    def test_invalid_proof_or_private_permissions_fails_before_USB(self):
        self.proof['full_array_verified']=False;self.cfg.write_text(json.dumps(self.proof))
        with mock.patch.object(s.old,'open_receiver')as opened:
            with self.assertRaisesRegex(RuntimeError,'committed'):s.inputs(s.BUILD,self.cfg,self.private)
            opened.assert_not_called()
    def test_typed_boot_status_requires_real_nonce_queue_and_publication(self):
        values=[0x31534f42,1,3,0,0,496,1,1,1,0,0,0,0,0]
        packet=b'BOOT'+struct.pack('<14I',*values);self.assertEqual(wire.decode_boot(packet)['boot_slot'],0)
        for field in(0,1,2,5,6,7,8):
            bad=values.copy();bad[field]=0
            with self.assertRaises(RuntimeError):wire.decode_boot(b'BOOT'+struct.pack('<14I',*bad))
    def test_real_Linux_decoder_recognizes_exact_samples_and_release(self):
        packets=raw(True,dx=3,dy=-2)+raw(True,dx=-3,dy=2)+raw(key=0x45)+raw()+raw(mods=2)+raw()
        self.assertTrue(wire.check_captured_packets(packets)['verified'])
        self.assertFalse(wire.check_captured_packets(packets+raw(True,dx=3,dy=-2))['verified'])
        self.assertFalse(wire.check_captured_packets(packets+raw(mods=2))['verified'])
    def test_continuous_payload_requires_separate_watchdog_proof(self):
        build=HERE/'runtime-v14-owner-continuous'
        self.assertEqual(s.inputs(build,self.cfg,self.private)[5],1)
        fake=self.root/'build';fake.mkdir()
        for name in ('manifest.json','owner-emulation-result.json','runtime_probe.bin','runtime_probe.elf'):
            (fake/name).symlink_to(build/name)
        proof=json.loads((build/'lifetime-emulation-result.json').read_text());proof['passed']=False
        (fake/'lifetime-emulation-result.json').write_text(json.dumps(proof))
        with mock.patch.object(s.old,'open_receiver')as opened:
            with self.assertRaisesRegex(RuntimeError,'watchdog'):s.inputs(fake,self.cfg,self.private)
            opened.assert_not_called()
    def test_continuous_lifetime_rejects_stale_refresh_or_fault(self):
        values=[0x3146494c,1,120,60000,60100,60000,0,0]
        self.assertEqual(wire.decode_lifetime(b'LIFE'+struct.pack('<8I',*values))['feeds'],120)
        for at,value in ((0,0),(1,0),(2,0),(4,61000),(7,4)):
            bad=values.copy();bad[at]=value
            with self.assertRaises(RuntimeError):wire.decode_lifetime(b'LIFE'+struct.pack('<8I',*bad))
    def test_recovered_failed_trial_can_advance_durable_lineage_without_becoming_success(self):
        _,_,_,_,after,_,_,sha=s.inputs(s.BUILD,self.cfg,self.private)
        prior=self.root/'failed';prior.mkdir();proof=prior/'result.json'
        value={'result':s.RECOVERED_FAILURE,'payload_sha256':s.CONTINUOUS_PIN,'full_array_verified':True,
            'scratch_restored_verified':True,'scan_work_restored_verified':True,'cleanup_errors':[],
            'configuration_array_sha256':sha,'boot_number':1,'final_array_sha256':s.old.digest(after)}
        proof.write_text(json.dumps(value));(prior/'full-array-after.private.bin').write_bytes(after)
        self.assertEqual(s.inputs(s.BUILD,self.cfg,self.private,proof)[5],2)
        value['scratch_restored_verified']=False;proof.write_text(json.dumps(value))
        with self.assertRaisesRegex(RuntimeError,'recovered'):s.inputs(s.BUILD,self.cfg,self.private,proof)
    def test_post_reset_diagnostics_serialize_only_scalar_and_comparison_results(self):
        meta=json.loads((s.BUILD/'manifest.json').read_text());fields=private_diag.layout(meta);residue=bytearray(0x8000)
        for name,data in [('master_key',BLOB[16:48]),('generator_key',BLOB[16:48]),('generator_boot',struct.pack('<Q',1)),('generator_session',struct.pack('<Q',2))]:
            at,size=fields[name];self.assertEqual(len(data),size);residue[at:at+size]=data
        result=private_diag.decode(residue,meta,fields,BLOB)
        self.assertTrue(result['master_key_matches_committed_config']);self.assertEqual(result['generator_session'],2)
        self.assertNotIn('master_key',result);self.assertNotIn('generator_key',result)
        self.assertNotIn('generator_last_nonce',result);self.assertNotIn('control_nonce',result)
        self.assertTrue(all(isinstance(v,(int,bool,dict))for v in result.values()))
if __name__=='__main__':unittest.main()
