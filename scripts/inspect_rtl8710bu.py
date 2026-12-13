#!/usr/bin/env python3
"""Inspect a pinned RTL8710BU using the Linux driver's indirect-read protocol.

The only USB OUT operations select a read address and issue NORMAL_REG_READ
or the explicitly requested native FLASH_READ command.
No NORMAL_REG_WRITE, eFuse programming, flash program/erase, or code upload exists.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import time

import usb.core
import usb.util

ROOT = Path(__file__).resolve().parents[1]
PORT = '1-5'
REGIONS = {
    'syson_cfg': (0x400001F0, 12),
    'syson_eeprom_ctrl': (0x400000E0, 4),
    'cm4_image_version': (0x4000013C, 4),
    'cpuid': (0xE000ED00, 4),
    'spic_flash_size_register': (0x40020124, 4),
    'sdk_flash_parameters_candidate': (0x10000DEC, 80),
    'usoc_configuration': (0x400C2000, 128),
    'amebaz_flash_header_candidate': (0x08000000, 64),
}
ALLOWED = {address for base, length in REGIONS.values()
           for address in range(base, base + length, 4)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--flash-prefix-bytes', type=lambda x: int(x, 0),
                        choices=(64, 4096, 32768, 65536), default=64)
    parser.add_argument('--native-flash-samples', action='store_true',
                        help='Cross-check SDK FLASH_READ command, never program/erase')
    args = parser.parse_args()
    regions = dict(REGIONS)
    regions['amebaz_flash_header_candidate'] = (0x08000000, args.flash_prefix_bytes)
    allowed = ALLOWED | set(range(0x08000000, 0x08000000 + args.flash_prefix_bytes, 4))
    flash_offsets = set(range(0, 64, 4)) | set(range(0x8000, 0x8060, 4))
    if args.native_flash_samples:
        allowed |= flash_offsets
    os.umask(0o077)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    directory = ROOT / 'research/realtek-usb-wifi/live' / f'{stamp}-chip-read-only'
    directory.mkdir(parents=True)
    node = Path('/sys/bus/usb/devices') / PORT
    result = {'started_utc': stamp, 'port': PORT, 'result': 'in_progress',
              'nvm_write_attempted': False, 'firmware_upload_by_probe': False,
              'read_address_setup_writes': [], 'reads': [], 'cleanup_errors': [],
              'indirect_read_count': 0, 'read_setup_write_count': 0}
    dev = None
    claimed = detached = False

    def read32(address):
        data = bytes(dev.ctrl_transfer(0xC0, 5, address, 0, 4, timeout=1000))
        if len(data) != 4:
            raise RuntimeError('Truncated register read')
        return int.from_bytes(data, 'little')

    def setup32(address, value):
        if address == 0x80F8 and value in allowed:
            pass
        elif address == 0x806C and (value == 0x83000000 or
                args.native_flash_samples and value == 0x80000000):
            pass
        else:
            raise ValueError('Outside read-setup whitelist')
        if result['read_setup_write_count'] < 128:
            result['read_address_setup_writes'].append({'register': hex(address), 'value': hex(value)})
        result['read_setup_write_count'] += 1
        if dev.ctrl_transfer(0x40, 5, address, 0,
                             value.to_bytes(4, 'little'), timeout=1000) != 4:
            raise RuntimeError('Truncated read-address setup')

    def indirect(address, command=0x83000000):
        if address not in allowed or address & 3:
            raise ValueError('Outside inspection address whitelist')
        if command != 0x83000000 and not (args.native_flash_samples and
                command == 0x80000000 and address in flash_offsets):
            raise ValueError('Not an allowed read command')
        setup32(0x80F8, address)
        setup32(0x806C, command)
        for _ in range(255):
            status = read32(0x806C)
            if not status & (1 << 31):
                value = read32(0x809C)
                if result['indirect_read_count'] < 64:
                    result['reads'].append({'address': hex(address), 'value': hex(value), 'status': hex(status)})
                result['indirect_read_count'] += 1
                if result['indirect_read_count'] % 4096 == 0:
                    print('Read bytes:', result['indirect_read_count'] * 4, flush=True)
                return value
        raise RuntimeError(f'Indirect read timeout at {address:#x}')

    try:
        if tuple((node / k).read_text().strip() for k in ('idVendor', 'idProduct')) != ('0bda', 'b711'):
            raise RuntimeError('Pinned port is not the expected Realtek Wi-Fi device')
        bus = int((node / 'busnum').read_text())
        address = int((node / 'devnum').read_text())
        dev = usb.core.find(idVendor=0x0BDA, idProduct=0xB711, bus=bus, address=address)
        if dev is None:
            raise RuntimeError('USB device not accessible')
        (directory / 'usb-descriptors.bin').write_bytes((node / 'descriptors').read_bytes())
        proc = subprocess.run(['lsusb', '-v', '-s', f'{bus}:{address}'], capture_output=True, text=True)
        (directory / 'lsusb.txt').write_text(proc.stdout + proc.stderr)
        logs = subprocess.run(['dmesg', '--color=never'], capture_output=True, text=True).stdout
        lines = [line for line in logs.splitlines() if
                 'usb 1-5:' in line or 'rtl8xxxu 1-5:' in line]
        (directory / 'kernel-device-log.txt').write_text('\n'.join(lines[-50:]) + '\n')
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
            detached = True
        usb.util.claim_interface(dev, 0)
        claimed = True
        result['direct_registers'] = {hex(a): hex(read32(a)) for a in
                                      (0x8090, 0x806C, 0x80F8, 0x809C)}
        result['regions'] = {}
        for name, (base, length) in regions.items():
            try:
                data = b''.join(struct.pack('<I', indirect(a)) for a in range(base, base+length, 4))
                (directory / f'{name}.private.bin').write_bytes(data)
                result['regions'][name] = {'address': hex(base), 'bytes': length,
                                           'sha256': hashlib.sha256(data).hexdigest()}
                if length <= 64:
                    result['regions'][name]['hex'] = data.hex()
            except Exception as error:
                result['regions'][name] = {'address': hex(base), 'error': str(error)}
                break
        result['result'] = ('bounded_inspection_complete' if not any('error' in x
                            for x in result['regions'].values()) else 'partial_inspection')
        if args.native_flash_samples and result['result'] == 'bounded_inspection_complete':
            result['native_flash_samples'] = {}
            for base, length in ((0, 64), (0x8000, 96)):
                data = b''.join(struct.pack('<I', indirect(a, 0x80000000))
                                for a in range(base, base+length, 4))
                (directory / f'native-flash-{base:08x}.private.bin').write_bytes(data)
                result['native_flash_samples'][hex(base)] = {
                    'bytes': length, 'sha256': hashlib.sha256(data).hexdigest()}
                if base == 0:
                    mapped = (directory / 'amebaz_flash_header_candidate.private.bin').read_bytes()
                    result['native_flash_header_matches_mapping'] = data == mapped[:64]
    except Exception as error:
        result.update(result='failed', error=str(error))
    finally:
        if claimed:
            try:
                usb.util.release_interface(dev, 0)
            except Exception as error:
                result['cleanup_errors'].append(str(error))
        if detached:
            try:
                dev.attach_kernel_driver(0)
                time.sleep(1.5)
            except Exception as error:
                result['cleanup_errors'].append(str(error))
        if dev is not None:
            usb.util.dispose_resources(dev)
        driver = node.parent / f'{PORT}:1.0' / 'driver'
        result['final_driver'] = driver.resolve().name if driver.exists() else None
        if result['cleanup_errors']:
            result['result'] = 'cleanup_failed'
        (directory / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps({k: v for k, v in result.items()
                          if k not in ('reads', 'read_address_setup_writes')}, indent=2))
        print('Evidence:', directory)
    return 0 if result['result'] == 'bounded_inspection_complete' else 1


if __name__ == '__main__':
    raise SystemExit(main())
