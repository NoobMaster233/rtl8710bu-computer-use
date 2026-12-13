#!/usr/bin/env python3
"""Read a pinned Realtek driver CD; optionally issue a standard SCSI eject.

No vendor commands, memory programming, erase, or SCSI media writes exist here.
The 0bda:1a2b ID is shared by several chips and is not chip identification.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

import usb.core
import usb.util

ROOT = Path(__file__).resolve().parents[1]


class DriverCD:
    def __init__(self, port, backend=None):
        self.node = Path('/sys/bus/usb/devices') / port
        self.port = port
        if not self.node.exists():
            raise RuntimeError(f'USB port {port} has no device')
        if tuple((self.node / k).read_text().strip() for k in
                 ('idVendor', 'idProduct')) != ('0bda', '1a2b'):
            raise RuntimeError('Pinned device is not the expected Realtek CD mode')
        bus = int((self.node / 'busnum').read_text())
        address = int((self.node / 'devnum').read_text())
        self.dev = usb.core.find(idVendor=0x0bda, idProduct=0x1a2b,
                                 bus=bus, address=address, backend=backend)
        if self.dev is None:
            raise RuntimeError('Pinned device is not accessible through USB')
        interface = self.dev.get_active_configuration()[(0, 0)]
        if (interface.bInterfaceClass, interface.bInterfaceSubClass,
                interface.bInterfaceProtocol) != (8, 6, 0x50):
            raise RuntimeError('Not SCSI Bulk-Only mass storage')
        endpoints = list(interface)
        self.ep_in = next(e.bEndpointAddress for e in endpoints
                          if e.bmAttributes & 3 == 2 and e.bEndpointAddress & 0x80)
        self.ep_out = next(e.bEndpointAddress for e in endpoints
                           if e.bmAttributes & 3 == 2 and not e.bEndpointAddress & 0x80)
        self.tag = 0
        self.requests = []
        self.detached = False
        self.claimed = False
        self.switched = False

    def claim(self):
        if self.dev.is_kernel_driver_active(0):
            self.dev.detach_kernel_driver(0)
            self.detached = True
        usb.util.claim_interface(self.dev, 0)
        self.claimed = True

    def scsi(self, cdb, length=0):
        if cdb[0] not in (0x03, 0x12, 0x25, 0x28):
            raise ValueError('Only explicitly allowed SCSI read commands')
        if not 0 < len(cdb) <= 16 or not 0 <= length <= 65536:
            raise ValueError('Invalid CDB or transfer size')
        self.tag += 1
        wrapper = struct.pack('<4sIIBBB16s', b'USBC', self.tag, length,
                              0x80 if length else 0, 0, len(cdb), cdb.ljust(16, b'\0'))
        if self.dev.write(self.ep_out, wrapper, timeout=3000) != 31:
            raise RuntimeError('Short command wrapper')
        data = bytes(self.dev.read(self.ep_in, length, timeout=5000)) if length else b''
        csw = bytes(self.dev.read(self.ep_in, 13, timeout=3000))
        if len(csw) != 13:
            raise RuntimeError('Truncated command status')
        signature, tag, residue, status = struct.unpack('<4sIIB', csw)
        self.requests.append({'opcode': hex(cdb[0]), 'cdb': cdb.hex(),
                              'requested': length, 'received': len(data),
                              'residue': residue, 'status': status})
        if signature != b'USBS' or tag != self.tag or status != 0:
            raise RuntimeError(f'Unexpected command status: {csw.hex()}')
        if len(data) != length or residue:
            raise RuntimeError('Short SCSI read')
        return data

    def read_blocks(self, lba, count, size):
        if not 0 <= lba < 65536 or not 1 <= count <= 32 or size != 2048:
            raise ValueError('Outside bounded CD read')
        cdb = struct.pack('>BBIBHB', 0x28, 0, lba, 0, count, 0)
        return self.scsi(cdb, count * size)

    def eject(self):
        """SCSI START STOP UNIT, LoEj=1/Start=0; no storage content write."""
        self.tag += 1
        cdb = bytes.fromhex('1b0000000200')
        wrapper = struct.pack('<4sIIBBB16s', b'USBC', self.tag, 0,
                              0, 0, len(cdb), cdb.ljust(16, b'\0'))
        if self.dev.write(self.ep_out, wrapper, timeout=3000) != 31:
            raise RuntimeError('Short eject wrapper')
        try:
            response = bytes(self.dev.read(self.ep_in, 13, timeout=3000))
            if len(response) != 13:
                raise RuntimeError('Truncated eject response')
            signature, tag, residue, status = struct.unpack('<4sIIB', response)
            if (signature, tag, residue, status) != (b'USBS', self.tag, 0, 0):
                raise RuntimeError('Device rejected eject')
        except usb.core.USBError as error:
            if error.errno != 19:
                raise
        self.switched = True

    def close(self):
        errors = []
        if self.claimed:
            try:
                usb.util.release_interface(self.dev, 0)
            except usb.core.USBError as error:
                if not self.switched or error.errno != 19:
                    errors.append(str(error))
        if self.detached and not self.switched:
            try:
                self.dev.attach_kernel_driver(0)
            except usb.core.USBError as error:
                errors.append(str(error))
        usb.util.dispose_resources(self.dev)
        return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', default='1-5')
    parser.add_argument('--backup-iso', action='store_true')
    parser.add_argument('--switch', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    label = 'cdrom-eject' if args.switch else 'cdrom-inspection'
    directory = ROOT / 'research/realtek-usb-wifi/live' / f'{stamp}-{label}'
    directory.mkdir(parents=True)
    result = {'started_utc': stamp, 'port': args.port,
              'initial_usb_id': '0bda:1a2b', 'chip_identified': False,
              'nvm_write_attempted': False, 'result': 'in_progress'}
    cd = None
    try:
        cd = DriverCD(args.port)
        (directory / 'usb-descriptors.bin').write_bytes((cd.node / 'descriptors').read_bytes())
        proc = subprocess.run(['lsusb', '-v', '-s',
                               f'{cd.dev.bus}:{cd.dev.address}'], capture_output=True, text=True)
        (directory / 'lsusb.txt').write_text(proc.stdout + proc.stderr)
        cd.claim()
        inquiry = cd.scsi(bytes.fromhex('120000002400'), 36)
        capacity = cd.scsi(bytes.fromhex('25000000000000000000'), 8)
        last_lba, size = struct.unpack('>II', capacity)
        result.update(inquiry_hex=inquiry.hex(), vendor=inquiry[8:16].decode().strip(),
                      product=inquiry[16:32].decode().strip(),
                      revision=inquiry[32:36].decode().strip(),
                      block_size=size, blocks=last_lba + 1,
                      presented_bytes=(last_lba + 1) * size)
        if size != 2048 or last_lba >= 65536:
            raise RuntimeError('Capacity exceeds bounded 128 MiB CD reader')
        pvd = cd.read_blocks(16, 1, size)
        (directory / 'primary-volume-descriptor.bin').write_bytes(pvd)
        if pvd[:7] == b'\x01CD001\x01':
            blocks = struct.unpack_from('<I', pvd, 80)[0]
            result.update(iso_volume=pvd[40:72].decode('ascii').strip(),
                          iso_blocks=blocks)
            if not 17 <= blocks <= last_lba + 1:
                raise RuntimeError('Invalid ISO volume bounds')
            if args.backup_iso:
                path = directory / 'driver-cd.private.iso'
                digest = hashlib.sha256()
                with path.open('wb') as output:
                    for start in range(0, blocks, 32):
                        data = cd.read_blocks(start, min(32, blocks-start), size)
                        output.write(data)
                        digest.update(data)
                result.update(iso_file=str(path.relative_to(ROOT)),
                              iso_bytes=blocks*size, iso_sha256=digest.hexdigest())
        else:
            raise RuntimeError('No ISO9660 primary volume descriptor at sector 16')
        if args.switch:
            cd.eject()
            result['eject_sent'] = True
        result['result'] = 'standard_eject_sent' if args.switch else 'read_only_backup_complete'
    except Exception as error:
        result.update(result='failed', error=str(error))
    finally:
        if cd is not None:
            result['requests'] = cd.requests
            result['cleanup_errors'] = cd.close()
            if result['cleanup_errors']:
                result['result'] = 'cleanup_failed'
        (directory / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps({k: v for k, v in result.items() if k != 'requests'}, indent=2))
        print('Evidence:', directory)
    return 0 if result['result'] in ('read_only_backup_complete', 'standard_eject_sent') else 1


if __name__ == '__main__':
    raise SystemExit(main())
