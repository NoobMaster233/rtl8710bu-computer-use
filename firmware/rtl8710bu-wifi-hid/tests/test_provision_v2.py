#!/usr/bin/env python3
"""Cross-language configuration validation and persistent credential lifecycle."""
import ctypes as C
import importlib.util
import json
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import unittest
import zlib

HERE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('provision2',HERE/'tools/make_provision_v2.py')
config=importlib.util.module_from_spec(spec);spec.loader.exec_module(config)
BUILD=HERE/'build-provision-v2';BUILD.mkdir(exist_ok=True)
subprocess.run(['cc','-std=c11','-O1','-g','-shared','-fPIC','-fsanitize=undefined','-Wall','-Wextra','-Werror',
    '-I',str(HERE/'include'),str(HERE/'src/provision_v2.c'),'-o',str(BUILD/'libprovision-v2.so')],check=True)
lib=C.CDLL(str(BUILD/'libprovision-v2.so'))
class Network(C.Structure):
    _fields_=[('key',C.c_uint8*32),('ssid',C.c_char*33),('password',C.c_char*65),
              ('ssid_length',C.c_uint8),('password_length',C.c_uint8),('port',C.c_uint16)]
class Config(C.Structure):_fields_=[('network',Network),('generation_tag',C.c_uint8*16)]
lib.rwk_config_decode_v2.argtypes=[C.c_void_p,C.c_size_t,C.POINTER(Config)]
lib.rwk_config_decode_v2.restype=C.c_int
KEY=bytes(range(1,33));TAG=bytes(range(1,17))
def decode(blob):
    result=Config();C.memset(C.addressof(result),0xa5,C.sizeof(result))
    status=lib.rwk_config_decode_v2(blob,len(blob),C.byref(result))
    if status:assert bytes(result)==b'\xa5'*C.sizeof(result)
    return status,result
def checksum(blob):return bytes(blob[:160])+struct.pack('<I',zlib.crc32(blob[:160]))

class Tests(unittest.TestCase):
    def test_python_c_round_trip_and_boundary_strings(self):
        for ssid in('Example-Wifi','网络','s'*32):
            for password in('password123','p'*63):
                blob=config.encode(ssid,password,KEY,TAG,65535);self.assertEqual(len(blob),164)
                status,out=decode(blob);self.assertEqual(status,0)
                self.assertEqual((out.network.ssid.decode(),out.network.password.decode(),out.network.port),(ssid,password,65535))
                self.assertEqual(bytes(out.network.key),KEY);self.assertEqual(bytes(out.generation_tag),TAG)
    def test_every_byte_corruption_and_length(self):
        blob=config.encode('test','password123',KEY,TAG)
        for n in range(164):
            bad=bytearray(blob);bad[n]^=1;self.assertNotEqual(decode(bytes(bad))[0],0)
        for n in range(164):self.assertNotEqual(decode(blob[:n])[0],0)
        self.assertNotEqual(decode(blob+b'x')[0],0)
    def test_semantic_failures_with_valid_crc(self):
        original=config.encode('test','password123',KEY,TAG)
        for offset,value in((0,ord('X')),(4,1),(8,148),(12,0),(12,33),(13,7),(13,64),(68,1),(159,1),(65,0)):
            bad=bytearray(original);bad[offset]=value;self.assertNotEqual(decode(checksum(bad))[0],0)
        for start,length in((16,32),(48,16),(14,2)):
            bad=bytearray(original);bad[start:start+length]=bytes(length)
            self.assertNotEqual(decode(checksum(bad))[0],0)
    def test_generation_reused_for_network_changes_and_private_files(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);credentials,key,first,second=(root/name for name in('credentials.json','agent.key','first.bin','second.bin'))
            a=config.create('first','password123',credentials,key,first)
            saved=credentials.read_bytes()
            b=config.create('second','password456',credentials,key,second)
            self.assertEqual(credentials.read_bytes(),saved);self.assertEqual(a[16:64],b[16:64])
            for path in(credentials,key,first,second):self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            with self.assertRaises(FileExistsError):config.create('third','password789',credentials,key,first)
            self.assertEqual(first.read_bytes(),a)
    def test_incomplete_or_mismatched_generation_is_refused(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);credentials,key,output=(root/name for name in('credentials.json','agent.key','config.bin'))
            key.write_bytes(KEY)
            with self.assertRaises(ValueError):config.create('test','password123',credentials,key,output)
            self.assertFalse(credentials.exists());self.assertFalse(output.exists())
            config.credentials(credentials)
            with self.assertRaises(ValueError):config.create('test','password123',credentials,key,output)
            self.assertFalse(output.exists())

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    result=unittest.TextTestRunner(verbosity=1).run(suite)
    (BUILD/'verification.json').write_text(json.dumps({'passed':result.wasSuccessful(),'test_groups':result.testsRun,
        'format':'RWC2','bytes':164,'real_credentials_generated':False,'device_changed':False},indent=2)+'\n')
    raise SystemExit(not result.wasSuccessful())
