#!/usr/bin/env python3
"""Create a private RAM-provisioning blob; this does not flash or upload it."""
import argparse
import getpass
import os
from pathlib import Path
import secrets
import struct
import zlib


def encode(ssid, password, key, port=9444):
    ssid, password = ssid.encode('utf8'), password.encode('utf8')
    if not 1 <= len(ssid) <= 32 or not 8 <= len(password) <= 63 or b'\0' in ssid+password:
        raise ValueError('SSID must be 1..32 bytes; WPA2 password 8..63 bytes')
    if len(key) != 32 or not any(key) or not 1 <= port <= 65535:
        raise ValueError('Invalid key or UDP port')
    data = struct.pack('<4sIIBBH32s32s64s', b'RWC1', 1, 148, len(ssid), len(password),
                       port, key, ssid, password)
    return data + struct.pack('<I', zlib.crc32(data))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ssid', required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--key-file', type=Path, required=True)
    p.add_argument('--port', type=int, default=9444)
    args = p.parse_args()
    password = getpass.getpass('Wi-Fi password: ')
    key = args.key_file.read_bytes() if args.key_file.exists() else secrets.token_bytes(32)
    data = encode(args.ssid, password, key, args.port)
    os.umask(0o077)
    for path, payload in ((args.key_file,key),(args.output,data)):
        path.parent.mkdir(parents=True, exist_ok=True)
        if path == args.key_file and path.exists(): continue
        with path.open('xb') as f: f.write(payload)
    print('Private configuration created; no device was changed.')


if __name__ == '__main__':
    main()
