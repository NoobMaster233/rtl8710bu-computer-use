#!/usr/bin/env python3
"""Authenticated, encrypted UDP command client; key contents are never printed."""
import argparse
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import socket
import struct
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FRAME_SIZE = 88
HELLO, MOUSE, KEYBOARD, RELEASE, STATUS = range(1, 6)


def mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def frame(op, nonce, seq, deadline=0, body=b'', status=0):
    if len(nonce) != 16 or len(body) > 16 or not 0 < seq < 2**64:
        raise ValueError('Invalid frame fields')
    f = bytearray(FRAME_SIZE)
    struct.pack_into('<4sBBBBQ16sIhH16s', f, 0, b'RWK1', 1, op, len(body), 0,
                     seq, nonce, deadline & 0xffffffff, status, 0,
                     body.ljust(16, b'\0'))
    return f


def crypt_body(f, enc_key, server_nonce):
    material = server_nonce + bytes(f[8:16]) + bytes([f[5], 1])
    iv = mac(enc_key, material)[:16]
    encryptor = Cipher(algorithms.AES(enc_key), modes.CTR(iv)).encryptor()
    f[40:56] = encryptor.update(bytes(f[40:56])) + encryptor.finalize()


class Client:
    def __init__(self, host, port, key, timeout=0.25):
        if len(key) != 32 or not any(key):
            raise ValueError('Key must be 32 nonzero random bytes')
        self.key, self.timeout = key, timeout
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.connect((host, port))
        self.nonce, self.enc_key, self.mac_key = None, None, None
        self.sequence = 0
        self.offset = 0

    def exchange(self, request, verify_key, expected_op):
        request[56:88] = mac(verify_key, bytes(request[:56]))
        for _ in range(3):
            self.socket.send(request)
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                self.socket.settimeout(max(0.001, deadline-time.monotonic()))
                try:
                    reply = bytearray(self.socket.recv(FRAME_SIZE+1))
                except socket.timeout:
                    break
                if (len(reply) != FRAME_SIZE or reply[:5] != b'RWK1\x01' or
                        reply[5] != expected_op or reply[7] or reply[38:40] != b'\0\0' or
                        reply[8:16] != request[8:16] or
                        not hmac.compare_digest(reply[56:], mac(verify_key, reply[:56]))):
                    continue
                return reply
        raise TimeoutError('No authenticated response; command was not retried with a new sequence')

    def hello(self):
        client_nonce = secrets.token_bytes(16)
        seq = secrets.randbelow(2**64-1)+1
        request = frame(HELLO, client_nonce, seq)
        reply = self.exchange(request, self.key, 0x81)
        if reply[6] != 16 or bytes(reply[40:56]) != client_nonce or not any(reply[16:32]):
            raise ValueError('Server hello is not bound to the current challenge')
        self.nonce = bytes(reply[16:32])
        material = client_nonce + self.nonce
        self.enc_key = mac(self.key, b'RWK1 enc' + material)
        self.mac_key = mac(self.key, b'RWK1 mac' + material)
        self.offset = struct.unpack_from('<I', reply, 32)[0] - int(time.monotonic()*1000)
        self.sequence = 0

    def command(self, op, body=b'', ttl_ms=500):
        if not 1 <= ttl_ms <= 750:
            raise ValueError('Command lifetime must be 1..750 ms')
        if self.nonce is None:
            self.hello()
        self.sequence += 1
        deadline = int(time.monotonic()*1000) + self.offset + ttl_ms
        request = frame(op, self.nonce, self.sequence, deadline, body)
        crypt_body(request, self.enc_key, self.nonce)
        reply = self.exchange(request, self.mac_key, op|0x80)
        if bytes(reply[16:32]) != self.nonce or reply[6] != 2:
            raise ValueError('Wrong session or response shape')
        crypt_body(reply, self.enc_key, self.nonce)
        if any(reply[42:56]):
            raise ValueError('Nonzero response padding')
        status = struct.unpack_from('<h', reply, 36)[0]
        # Each authenticated response carries the device's current tick.
        # Follow its clock continuously instead of accumulating oscillator
        # drift from the initial HELLO across a whole session.
        self.offset = struct.unpack_from('<I', reply, 32)[0] - int(time.monotonic()*1000)
        return {'status': status, 'active': bool(reply[40]), 'held': bool(reply[41]),
                'sequence': self.sequence}

    def close(self):
        self.socket.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--host', required=True)
    p.add_argument('--port', type=int, default=9444)
    p.add_argument('--key-file', type=Path, required=True)
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('status'); sub.add_parser('release')
    m = sub.add_parser('mouse'); m.add_argument('dx', type=int); m.add_argument('dy', type=int)
    k = sub.add_parser('key'); k.add_argument('report_hex'); k.add_argument('--hold-ms', type=int, default=50)
    args = p.parse_args()
    client = Client(args.host, args.port, args.key_file.read_bytes())
    try:
        if args.command == 'status': result = client.command(STATUS)
        elif args.command == 'release': result = client.command(RELEASE)
        elif args.command == 'mouse':
            if not -127 <= args.dx <= 127 or not -127 <= args.dy <= 127:
                p.error('Mouse deltas must be -127..127')
            result = client.command(MOUSE, struct.pack('Bbb', 0, args.dx, args.dy))
        else:
            report = bytes.fromhex(args.report_hex)
            if len(report) != 8 or not 1 <= args.hold_ms <= 500:
                p.error('Keyboard requires 8 bytes and a hold of 1..500 ms')
            result = client.command(KEYBOARD, report)
            if result['status'] == 0:
                try: time.sleep(args.hold_ms/1000)
                finally: client.command(RELEASE)
        print(json.dumps(result))
        return int(result['status'] != 0)
    finally:
        client.close()


if __name__ == '__main__':
    raise SystemExit(main())
