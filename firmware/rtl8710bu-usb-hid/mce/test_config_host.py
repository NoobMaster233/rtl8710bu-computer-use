#!/usr/bin/env python3
"""Config provisioner host ordering, private-log and recovery guards; no USB."""
import contextlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
from unittest import TestCase,main,mock
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE))
import run_config_provision as s
sys.path.insert(0,str(s.ROOT/'firmware/rtl8710bu-wifi-hid/tools'))
from make_provision_v2 import encode
BLOB=encode('offline-test','example-password',bytes(range(1,33)),bytes(range(16,32)),49152)
class Device:
    def __init__(self):
        self.flash=bytearray(s.prepare.inputs()[2]);self.ram=bytearray(b'\xa5'*s.trial.SIZE);self.before=bytes(self.ram)
        self.callback=s.trial.OEM;self.cleanup_errors=[];self.expected_disconnect_errors=[];self.writes=[];self.bad_array=False
    def read_mem32(self,at):
        return {s.trial.CALLBACK:self.callback,0x10005eb0:0xbf004770,0x1000106c:0x100064c5,0x40002800:1,0x1000b508:0x10017000}[at]
    def read(self,at,n,progress=None):
        if 0x08000000<=at<0x08200000:return bytes(self.flash[at-0x08000000:at-0x08000000+n])
        assert s.trial.BASE<=at<=at+n<=s.trial.BASE+s.trial.SIZE
        return bytes(self.ram[at-s.trial.BASE:at-s.trial.BASE+n])
    def write_ram(self,at,data):
        assert s.trial.BASE<=at<=at+len(data)<=s.trial.BASE+s.trial.SIZE
        self.writes.append((at,len(data)));self.ram[at-s.trial.BASE:at-s.trial.BASE+len(data)]=data
    def write_ram32(self,at,value):assert at==s.trial.CALLBACK;self.callback=value
    def fire_trial(self):
        meta=json.loads((s.BUILD/'manifest.json').read_text());at=int(meta['private_RAM_envelope'],0)-s.trial.BASE
        blob=bytes(self.ram[at:at+164]);self.flash[0x1dd000:0x1de000]=s.config_image(blob)
        self.ram[at:at+164]=b'\0'*164
        state=int(meta['config_status'],0)-s.trial.BASE;self.ram[state:state+32]=struct.pack('<8I',0x33474643,1,3,0,15,15,15,1)
        if self.bad_array:self.flash[0x140000]^=1
        self.callback=s.trial.OEM;return 0x3150434d
    def close(self):pass
class Tests(TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.config=self.root/'private.bin';self.config.write_bytes(BLOB);self.config.chmod(0o600)
        self.fresh=self.root/'fresh.json';self.proof={'schema':s.prepare.SCHEMA,'result':'device_config_and_boot_pages_fresh_verified',
          'full_array_verified':True,'final_array_sha256':s.trial.digest(s.prepare.inputs()[2]),'cleanup_errors':[],
          'private_config_written':False,'counter_programmed':False};self.fresh.write_text(json.dumps(self.proof))
    def test_dependencies_bind_payload_mode_and_private_file(self):
        meta,payload,fresh,blob,text=s.dependencies(s.BUILD,self.fresh,self.config)
        self.assertEqual(blob,BLOB);self.assertEqual(s.trial.digest(payload),s.PIN);self.assertTrue(text>0)
        self.config.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError,'private'):s.dependencies(s.BUILD,self.fresh,self.config)
    def test_missing_real_preparation_fails_before_device_open(self):
        self.proof['full_array_verified']=False;self.fresh.write_text(json.dumps(self.proof))
        with mock.patch.object(s.trial,'open_receiver')as open_device:
            with self.assertRaisesRegex(RuntimeError,'fresh'):s.dependencies(s.BUILD,self.fresh,self.config)
            open_device.assert_not_called()
    def run_host(self,device,recover=True):
        capture=io.StringIO();initial={'vid':'0bda','pid':'b711','busnum':1,'devnum':8};new=dict(initial,devnum=10)
        wait=mock.Mock(return_value=new)if recover else mock.Mock(side_effect=TimeoutError('modeled reset missing'))
        with mock.patch.object(s,'ROOT',self.root),mock.patch.object(s.trial,'open_receiver',return_value=device),\
             mock.patch.object(s.trial,'original_state',return_value=({'verified':True},b'fixture-marker')),\
             mock.patch.object(s.trial,'port_identity',return_value=initial),mock.patch.object(s.trial,'close_old'),\
             mock.patch.object(s.trial,'wait_recovered',wait),\
             mock.patch.object(sys,'argv',['run_config_provision.py','--run','--build',str(s.BUILD),'--fresh-proof',str(self.fresh),'--provision-file',str(self.config)]),\
             contextlib.redirect_stdout(capture):rc=s.main()
        result_path=next(self.root.glob('research/realtek-usb-wifi/live/*/result.json'))
        text=result_path.read_text()+capture.getvalue()
        self.assertNotIn('example-password',text);self.assertNotIn(BLOB.hex(),text)
        self.assertFalse(list(result_path.parent.glob('*RAM*')))
        return rc,json.loads(result_path.read_text())
    def test_success_needs_verified_new_boot_full_array_and_exact_RAM_restore(self):
        d=Device();rc,j=self.run_host(d)
        self.assertEqual((rc,j['result']),(0,s.PASS));self.assertEqual(bytes(d.ram),d.before)
        self.assertTrue(j['full_array_verified']and j['scratch_restored_verified']);self.assertFalse(j['journal_programmed'])
        self.assertEqual(d.flash[0x1e0000:0x1ff000],b'\xff'*0x1f000)
    def test_failed_reset_never_overwrites_potentially_live_task(self):
        d=Device();rc,j=self.run_host(d,recover=False)
        self.assertEqual(rc,1);self.assertEqual(j['result'],'recovery_required')
        self.assertEqual(len(d.writes),2);self.assertNotEqual(bytes(d.ram),d.before)
    def test_bad_Flash_preserved_after_verified_reset_RAM_still_sanitized(self):
        d=Device();d.bad_array=True;rc,j=self.run_host(d)
        self.assertEqual(rc,1);self.assertEqual(j['result'],'failed');self.assertEqual(bytes(d.ram),d.before)
        self.assertTrue(j['scratch_restored_verified']);self.assertIn('full-array',j['error'])
if __name__=='__main__':main()
