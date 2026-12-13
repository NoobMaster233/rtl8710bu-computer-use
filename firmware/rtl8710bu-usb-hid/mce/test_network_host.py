#!/usr/bin/env python3
"""No hardware: private logs, strict RWC2, typed health, finite network flow."""
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import check_bulk_trial as bulk
import network_trial as network

def config():
    blob=bytearray(164);blob[:4]=b'RWC2';struct.pack_into('<II',blob,4,2,164)
    blob[12:16]=bytes([4,16])+struct.pack('<H',49152);blob[16:48]=bytes(range(1,33))
    blob[48:64]=bytes(range(1,17));blob[64:68]=b'test';blob[96:112]=b'model-passphrase'
    struct.pack_into('<I',blob,160,zlib.crc32(blob[:160]));return bytes(blob)

def health(state,ip=(0,0,0,0),nonce=0,backend=0):
    words=[0x32485752,2,state,8,0,1000,int.from_bytes(bytes(ip),'little'),2 if state>1 else 0,
           nonce,backend,1,0,33,4,0]
    return b'NETS'+struct.pack('<15I',*words)

class Guards(unittest.TestCase):
    def test_private_provision_log_never_copies_payload_or_bad_reply(self):
        secret=b'PRV2'+config()
        for reply in (b'PNOK',secret[:64],b'bad-reply'):
            record=bulk.exchange_record(secret,reply,private=True)
            encoded=json.dumps(record)
            self.assertNotIn(secret.hex(),encoded);self.assertNotIn(secret[:64].hex(),encoded)
            self.assertNotIn('model-passphrase',encoded)
            self.assertTrue(record['private_payload_redacted'])
            self.assertEqual(record['in'],'504e4f4b' if reply==b'PNOK' else None)

    def test_private_config_permissions_and_crc(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/'private.bin';p.write_bytes(config());os.chmod(p,0o600)
            self.assertEqual(network.load_provision(p),config())
            os.chmod(p,0o644)
            with self.assertRaises(RuntimeError):network.load_provision(p)
            os.chmod(p,0o600);bad=bytearray(config());bad[99]^=1;p.write_bytes(bad)
            with self.assertRaises(RuntimeError):network.load_provision(p)

    def test_health_identity_and_IP_offset(self):
        d=network.decode_network(health(5,(192,168,10,177)))
        self.assertEqual(d['ip'],'192.168.10.177');self.assertEqual(d['state'],5)
        for wrong in (bytes(64),health(5)[:-1],b'NOPE'+health(5)[4:]):
            with self.assertRaises(RuntimeError):network.decode_network(wrong)

    def test_private_provision_then_association_DHCP_and_LAN_flow(self):
        snapshots=iter([health(1),health(3),health(4),health(5,(192,168,10,177))]);requests=[]
        def exchange(request,expected=None,private=False):
            requests.append((request[:4],private))
            if request[:4]==b'PRV2':
                self.assertTrue(private);self.assertEqual(expected,b'PNOK');return b'PNOK'
            return next(snapshots)
        result={};args=SimpleNamespace(private_provision=config(),deadline=12)
        with patch.object(network.time,'monotonic',return_value=100),patch.object(network.time,'sleep'), \
             patch.object(network,'ping_private_address',return_value={'verified':True}) as ping:
            network.run_network_check(exchange,result,args,100,None)
        self.assertEqual(requests[1],(b'PRV2',True));ping.assert_called_once_with('192.168.10.177')
        self.assertTrue(result['network']['association_verified']);self.assertTrue(result['network']['DHCP_address_assigned'])
        self.assertTrue(result['network']['LAN_ping_verified']);self.assertNotIn('model-passphrase',json.dumps(result))

    def test_unexpected_ready_nonce_or_input_rejects_before_provision(self):
        for nonce,backend in ((1,0),(0,1)):
            requests=[]
            def exchange(request,**kwargs):requests.append(request);return health(1,nonce=nonce,backend=backend)
            with patch.object(network.time,'monotonic',return_value=100):
                with self.assertRaises(RuntimeError):network.run_network_check(exchange,{},SimpleNamespace(private_provision=config(),deadline=12),100,None)
            self.assertEqual(requests,[b'NETS'])

    def test_rejected_H2C_remains_reported_while_LAN_diagnosis_continues(self):
        ready=bytearray(health(5,(192,168,10,177)));struct.pack_into('<I',ready,48,3)
        replies=iter([health(1),bytes(ready)])
        def exchange(request,expected=None,private=False):return b'PNOK' if private else next(replies)
        result={}
        with patch.object(network.time,'monotonic',return_value=100), \
             patch.object(network,'ping_private_address',return_value={'verified':True}):
            network.run_network_check(exchange,result,SimpleNamespace(private_provision=config(),deadline=12),100,None)
        self.assertTrue(result['network']['DHCP_address_assigned'])
        self.assertFalse(result['network']['full_H2C_compatibility_verified'])
        self.assertEqual(result['network']['H2C_commands_denied'],3)

    def test_LAN_probe_bounds_before_subprocess(self):
        for address in ('127.0.0.1','0.0.0.0','224.0.0.1','8.8.8.8','169.254.1.2'):
            with patch.object(network.subprocess,'run') as process:
                with self.assertRaises(RuntimeError):network.ping_private_address(address)
                process.assert_not_called()

    def test_network_prerequisites_fail_before_any_USB_open(self):
        import run_ram_trial as runner
        with patch.object(runner,'open_receiver') as hardware:
            with self.assertRaises(RuntimeError):
                runner.network_dependencies(SimpleNamespace(network_storage_proof=None,provision_file=None))
            hardware.assert_not_called()

    def test_network_RAM_restore_requires_new_boot_cookie_and_RWH2(self):
        import run_ram_trial as runner
        dev=runner.TrialReceiver(scan_work=True);before=bytes(runner.SCAN_WORK_BYTES);cookie=b'MCSCAN01abcdefgh'
        current=bytearray(before);struct.pack_into('<2I',current,0x2c,0x32485752,2)
        at=runner.SCAN_COOKIE-runner.SCAN_WORK;current[at:at+16]=cookie
        registers={0x1000b508:0x10017000,0x40002800:1,runner.CALLBACK:runner.OEM,
                   0x10005eb0:0xbf004770,0x1000106c:0x100064c5}
        writes=[]
        dev.read_mem32=lambda address:registers[address]
        dev.read=lambda address,length:bytes(current)
        def write(address,data):writes.append((address,len(data)));current[:]=data
        dev.write_ram=write
        with self.assertRaises(RuntimeError):runner.restore_scan_work(dev,before,cookie,True)
        self.assertFalse(writes)
        registers[0x40002800]=0x56a500a0
        with self.assertRaises(RuntimeError):runner.restore_scan_work(dev,before,cookie,True,network_work=True)
        self.assertFalse(writes);registers[0x40002800]=1
        runner.restore_scan_work(dev,before,cookie,True,network_work=True)
        self.assertEqual(writes,[(runner.SCAN_WORK,runner.SCAN_WORK_BYTES)])
        self.assertEqual(bytes(current),before)

if __name__=='__main__':unittest.main()
