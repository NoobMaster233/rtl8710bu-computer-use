#!/usr/bin/env python3
"""Test native program/sector erase only in the reviewed last normal-array page.

Preserves the original application, boot, ISO and eFuse. Leaves a documented
32-byte Flash-ready marker after testing; this is data, not custom boot code.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import time
import zlib

from rtl8710bu_transport import Receiver

ROOT = Path(__file__).resolve().parents[1]
SECTOR = 0x1FF000
SECTOR_SIZE = 0x1000
FLASH_SIZE = 0x200000
GOLDEN = ROOT/'research/realtek-usb-wifi/live/20261210T051358070028Z-native-capture/mapped-flash-prefix-00200000-pass1.private.bin'
GOLDEN_SHA = 'e363a99c0aa58af3d3bb58b9271886a0e615e6e4d69dee894b9b8d2bd0077f37'
DIAGNOSTIC = b'R871PROBE0000001' + bytes(range(16))
MARKER = b'R871FLASHREADY01' + struct.pack('<IIII', 1, FLASH_SIZE, 0x410FC241,
                                         zlib.crc32(bytes.fromhex(GOLDEN_SHA)))
assert len(DIAGNOSTIC) == len(MARKER) == 32


class FlashReceiver(Receiver):
    def __init__(self, journal):
        super().__init__()
        self.journal = journal

    def command(self, offset, command, value=None):
        if not SECTOR <= offset < SECTOR+SECTOR_SIZE or offset & 3:
            raise ValueError('NVM access is confined to the reserved final normal sector')
        if command == 0x81000000:
            if value is None:
                raise ValueError('Missing program value')
            old = self.read_flash32(offset)
            if old == value:
                return False
            if old != 0xFFFFFFFF:
                raise ValueError('Refusing program of a nonblank word')
            operations = [(0x80F8, offset), (0x809C, value), (0x806C, command)]
        elif command == 0x82000000 and offset == SECTOR and value is None:
            operations = [(0x80F8, offset), (0x806C, command)]
        else:
            raise ValueError('Only bounded native word PROGRAM or exact last-sector ERASE')
        self.journal('program_word' if value is not None else 'erase_sector',
                     offset=hex(offset), value=hex(value) if value is not None else None)
        for register, word in operations:
            if self.dev.ctrl_transfer(0x40, 5, register, 0,
                                     word.to_bytes(4, 'little'), timeout=1000) != 4:
                raise RuntimeError('Truncated native NVM command')
            self.controls += 1
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status = self._read_control32(0x806C)
            if not status & 0x80000000:
                return True
            time.sleep(0.001)
        raise TimeoutError('Native NVM command exceeded deadline; never retry blindly')

    def program(self, offset, data):
        if len(data) != 32 or offset != SECTOR:
            raise ValueError('Only the reviewed 32-byte diagnostic/ready marker slot')
        if data not in (DIAGNOSTIC, MARKER):
            raise ValueError('Not a known diagnostic payload')
        for n in range(0, len(data), 4):
            self.command(offset+n, 0x81000000, struct.unpack_from('<I', data, n)[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true')
    args = parser.parse_args()
    if not args.run:
        parser.error('Explicit --run is required for the authorized Flash test')
    golden = GOLDEN.read_bytes()
    if len(golden) != FLASH_SIZE or hashlib.sha256(golden).hexdigest() != GOLDEN_SHA:
        raise RuntimeError('Original full normal-array backup is not verified')
    if golden[SECTOR:] != b'\xFF'*SECTOR_SIZE:
        raise RuntimeError('Reserved sector in the original backup is not empty')
    identity_file = ROOT/'research/realtek-usb-wifi/live/20261210T052456862958Z-ram-diagnostic/result.json'
    identity = json.loads(identity_file.read_text())
    if (identity['result'] != 'native_ram_execution_jedec_and_sie_verified' or
            identity['jedec_bytes'] != '1c7015' or identity['flash_status1'] != '0x0'):
        raise RuntimeError('Actual JEDEC identity/status prerequisite is missing')
    os.umask(0o077)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = ROOT/'research/realtek-usb-wifi/live'/(stamp+'-flash-rwe')
    out.mkdir(parents=True)
    result = {'started_utc': stamp, 'result': 'in_progress', 'events': [],
              'nvm_write_attempted': False, 'efuse_write_attempted': False,
              'reserved_sector': hex(SECTOR), 'sector_bytes': SECTOR_SIZE,
              'original_normal_array_sha256': GOLDEN_SHA,
              'cold_boot_verified': False, 'hid_implemented': False}
    device = None

    def save():
        (out/'result.json').write_text(json.dumps(result, indent=2)+'\n')

    def journal(action, **fields):
        result['nvm_write_attempted'] = True
        result['events'].append({'action': action, **fields})
        save()

    print('Evidence:', out, flush=True)
    save()
    try:
        with FlashReceiver(journal) as device:
            if device.read_mem32(0x100001A0) != 0x1000ACED:
                raise RuntimeError('Original maintenance handler is not active')
            otf = device.read_mem32(0x400002D8)
            rdp = device.read_mem32(0x400002FC)
            if otf & 1 or rdp & 8:
                raise RuntimeError('OTF/RDP is active; raw normal-array assumptions invalid')
            result['security'] = {'otf': hex(otf), 'rdp': hex(rdp)}
            if device.read(0x08000000, 0x10000) != golden[:0x10000]:
                raise RuntimeError('Original boot/application prefix changed')
            before = device.read(0x08000000+SECTOR, SECTOR_SIZE)
            (out/'sector-before.private.bin').write_bytes(before)
            expected_marker = MARKER + b'\xFF'*(SECTOR_SIZE-len(MARKER))
            if before == expected_marker:
                result['result'] = 'ready_marker_already_present_no_reprogramming'
                result['marker_preserved'] = True
                save()
            elif before != b'\xFF'*SECTOR_SIZE:
                raise RuntimeError('Reserved sector contains unknown data; refusing any write')
            else:
                device.program(SECTOR, DIAGNOSTIC)
                tested = device.read(0x08000000+SECTOR, SECTOR_SIZE)
                (out/'sector-programmed.private.bin').write_bytes(tested)
                if tested != DIAGNOSTIC+b'\xFF'*(SECTOR_SIZE-len(DIAGNOSTIC)):
                    raise RuntimeError('Program readback or sector boundary mismatch')
                result['program_readback_verified'] = True
                save()
                print('Native 32-byte PROGRAM verified.', flush=True)
                device.command(SECTOR, 0x82000000)
                erased = device.read(0x08000000+SECTOR, SECTOR_SIZE)
                if erased != before:
                    raise RuntimeError('Native sector erase readback mismatch')
                result['erase_readback_verified'] = True
                save()
                print('Native 4KiB ERASE verified.', flush=True)
                device.program(SECTOR, MARKER)
                if device.read(0x08000000+SECTOR, SECTOR_SIZE) != expected_marker:
                    raise RuntimeError('Ready marker final readback mismatch')
                result['marker_preserved'] = True
                result['marker_hex'] = MARKER.hex()
                save()
                expected = golden[:SECTOR] + expected_marker
                after = device.read(0x08000000, FLASH_SIZE,
                    progress=lambda count,total: print(json.dumps({'verify_bytes': count,
                        'total': total}), flush=True) if count % 0x20000 == 0 else None)
                (out/'flash-after-marker.private.bin').write_bytes(after)
                result['final_normal_array_sha256'] = hashlib.sha256(after).hexdigest()
                if after != expected:
                    result['unexpected_difference_count'] = sum(a != b for a,b in zip(after,expected))
                    raise RuntimeError('Normal array differs outside the intended marker')
                result['entire_normal_array_verified'] = True
                result['only_changed_range'] = [hex(SECTOR), hex(SECTOR+len(MARKER))]
                result['result'] = 'native_program_erase_and_preserved_ready_marker_verified'
    except Exception as error:
        result.update(result='failed', error=str(error))
    finally:
        if device:
            result['cleanup_errors'] = device.cleanup_errors
            if device.cleanup_errors:
                result['result'] = 'cleanup_failed'
        driver = Path('/sys/bus/usb/devices/1-5:1.0/driver')
        result['final_driver'] = driver.resolve().name if driver.exists() else None
        save()
        print(json.dumps({k:v for k,v in result.items() if k!='events'},indent=2),flush=True)
    return 0 if result['result'] in (
        'native_program_erase_and_preserved_ready_marker_verified',
        'ready_marker_already_present_no_reprogramming') else 1


if __name__ == '__main__':
    raise SystemExit(main())
