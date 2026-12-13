#!/usr/bin/env python3
"""Prepare private RWC2 configuration files; never connects to a device."""
import argparse
import getpass
import json
import os
from pathlib import Path
import secrets
import struct
import zlib

FORMAT='RWK2-device-credentials-v1'

def encode(ssid,password,key,generation_tag,port=9444):
    ssid,password=ssid.encode('utf8'),password.encode('utf8')
    if not 1<=len(ssid)<=32 or not 8<=len(password)<=63 or b'\0' in ssid+password:
        raise ValueError('SSID must be1..32 bytes and WPA2 password8..63 bytes, without NUL')
    if len(key)!=32 or not any(key) or len(generation_tag)!=16 or not any(generation_tag) or not 1<=port<=65535:
        raise ValueError('Invalid key, generation tag, or UDP port')
    data=struct.pack('<4sIIBBH32s16s32s64s',b'RWC2',2,164,len(ssid),len(password),port,key,generation_tag,ssid,password)
    return data+struct.pack('<I',zlib.crc32(data))

def private_create(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb')as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno())

def credentials(path):
    path=Path(path)
    if path.exists():
        obj=json.loads(path.read_text())
        if obj.get('format')!=FORMAT:raise ValueError('Unknown credentials format')
        key=bytes.fromhex(obj['key_hex']);tag=bytes.fromhex(obj['generation_tag_hex'])
        if len(key)!=32 or not any(key) or len(tag)!=16 or not any(tag):raise ValueError('Invalid persisted credentials')
        os.chmod(path,0o600)
        return key,tag
    key,tag=secrets.token_bytes(32),secrets.token_bytes(16)
    # One envelope keeps the key and tag together even if a later export is
    # interrupted. Reconnect/SSID changes reuse it; never silently rotate it.
    private_create(path,(json.dumps({'format':FORMAT,'key_hex':key.hex(),'generation_tag_hex':tag.hex()},indent=2)+'\n').encode())
    return key,tag

def create(ssid,password,credential_file,key_file,output,port=9444):
    credential_file,key_file,output=map(Path,(credential_file,key_file,output))
    if len({p.resolve()for p in(credential_file,key_file,output)})!=3:
        raise ValueError('Credential, key and configuration paths must be distinct')
    if output.exists():raise FileExistsError('Configuration output already exists')
    # Validate the nonsecret fields before creating any persistent key files.
    encode(ssid,password,b'\x01'*32,b'\x01'*16,port)
    if key_file.exists() and not credential_file.exists():
        raise ValueError('A raw key alone lacks a generation tag; create a new credential generation explicitly')
    key,tag=credentials(credential_file)
    blob=encode(ssid,password,key,tag,port)
    if key_file.exists():
        if key_file.read_bytes()!=key:raise ValueError('Raw key does not match the credential generation')
        os.chmod(key_file,0o600)
    else:private_create(key_file,key)
    private_create(output,blob)
    return blob

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ssid',required=True)
    parser.add_argument('--credentials',type=Path,required=True)
    parser.add_argument('--key-file',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--port',type=int,default=9444)
    args=parser.parse_args()
    password=getpass.getpass('Wi-Fi password: ')
    create(args.ssid,password,args.credentials,args.key_file,args.output,args.port)
    print('Private RWC2 configuration prepared. No device was changed.')

if __name__=='__main__':main()
