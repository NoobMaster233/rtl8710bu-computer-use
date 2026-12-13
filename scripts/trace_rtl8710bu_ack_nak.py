#!/usr/bin/env python3
"""Test documented SIE ACK/NAK IRQ routing with the verified temporary trace.

Only the CM4 ACK/NAK interrupt masks (bits 19/18) are temporarily enabled.
No SIE/PHY, Flash/eFuse, USB mode or descriptor registers are written.
Each control has its own frozen trace, including unavoidable maintenance traffic.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct

import usb.core

from probe_rtl8710bu_ram import (
    DiagnosticReceiver, ROOT, SCRATCH, SCRATCH_BYTES, CALLBACK, ORIGINAL,
    APP_SHA, TEXT_BYTES,
)

MASK_ADDRESS = 0x40080078
FACTORY_MASK = 0x00F00000
TEST_MASK = FACTORY_MASK | (1 << 19) | (1 << 18)


class AckNakReceiver(DiagnosticReceiver):
    def write_trace_mask(self, value):
        """An exact two-value MMIO operation, not an arbitrary memory writer."""
        if value not in (FACTORY_MASK, TEST_MASK):
            raise ValueError('Only the factory mask or its two documented ACK/NAK bits')
        for register, data in ((0x80F8, MASK_ADDRESS), (0x809C, value),
                               (0x806C, 0x84000000)):
            count = self.dev.ctrl_transfer(0x40, 5, register, 0,
                                          data.to_bytes(4, 'little'), timeout=1000)
            self.controls += 1
            if count != 4:
                raise RuntimeError('Short exact interrupt-mask request')
        self.wait()
        if self.read_mem32(MASK_ADDRESS) != value:
            raise RuntimeError('Interrupt mask readback mismatch')


def run_control(dev, case):
    name, request_type, request, value, index, data = case
    item = dict(name=name, request_type=hex(request_type), request=hex(request),
                value=hex(value), index=index)
    try:
        response = dev.dev.ctrl_transfer(request_type, request, value, index, data, timeout=750)
        if request_type & 0x80:
            response = bytes(response)
            item.update(outcome='data', bytes=len(response), data_hex=response.hex())
        else:
            item.update(outcome='completed', bytes=int(response))
    except usb.core.USBError as error:
        item.update(outcome='usb_error', errno=error.errno,
                    backend_code=error.backend_error_code, error=str(error))
    return item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--run', action='store_true')
    args = parser.parse_args()
    if not args.run:
        parser.error('--run is required')
    manifest = json.loads((args.build / 'manifest.json').read_text())
    emulation = json.loads((args.build / 'emulation-result.json').read_text())
    payload = (args.build / 'irq_trace.bin').read_bytes()
    if (int(manifest['address'], 0) != SCRATCH or len(payload) > SCRATCH_BYTES
            or len(payload) & 3 or hashlib.sha256(payload).hexdigest() != manifest['sha256']
            or emulation['result'] != 'pass'
            or emulation['payload_sha256'] != manifest['sha256']):
        raise RuntimeError('Trace identity/placement/emulation mismatch')
    witness = int(manifest['witness'], 0)
    if not SCRATCH <= witness <= SCRATCH + SCRATCH_BYTES - 576:
        raise RuntimeError('Trace witness outside scratch')
    os.umask(0o077)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = ROOT / 'research/realtek-usb-wifi/live' / (stamp + '-usb-ack-nak-trace')
    out.mkdir()
    result = dict(started_utc=stamp, result='in_progress', nvm_write_attempted=False,
                  payload_sha256=manifest['sha256'], controls=[], cleanup_errors=[],
                  temporary_mask_values=[hex(FACTORY_MASK), hex(TEST_MASK)],
                  limitation='Current OEM USB mode; ACK/NAK events can include maintenance traffic. '
                             'No generic SETUP or descriptor backend is inferred from these IRQs.')
    dev = None
    before = None
    touched = mask_touched = False

    def save():
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')

    print('Evidence:', out, flush=True)
    save()
    try:
        with AckNakReceiver() as dev:
            try:
                if (dev.read_mem32(CALLBACK) != ORIGINAL
                        or dev.read_mem32(0x100000E0) != 0xDE4D
                        or dev.read_mem32(0x1000B508) >= SCRATCH
                        or dev.read_mem32(MASK_ADDRESS) != FACTORY_MASK):
                    raise RuntimeError('Factory callback/vector/heap/mask preflight failed')
                factory = (ROOT / 'research/realtek-usb-wifi/analysis/app_ram.private.bin').read_bytes()
                if (hashlib.sha256(factory).hexdigest() != APP_SHA
                        or dev.read(0x10005000, TEXT_BYTES) != factory[:TEXT_BYTES]):
                    raise RuntimeError('Immutable OEM code identity mismatch')
                before = dev.read(SCRATCH, SCRATCH_BYTES)
                (out / 'scratch-before.private.bin').write_bytes(before)
                cases = [
                    ('baseline_no_control', None, None, None, None, None),
                    ('get_device', 0x80, 6, 0x0100, 0, 18),
                    ('get_configuration', 0x80, 6, 0x0200, 0, 60),
                    ('get_hid_report_descriptor', 0x81, 6, 0x2200, 0, 64),
                    ('hid_get_input_report', 0xA1, 1, 0x0100, 0, 8),
                    ('hid_set_idle', 0x21, 0x0A, 0, 0, b''),
                ]
                for case in cases:
                    if (dev.read_mem32(CALLBACK) != ORIGINAL
                            or dev.read_mem32(0x1000B508) >= SCRATCH):
                        raise RuntimeError('Callback not restored or heap reached scratch')
                    touched = True
                    dev.write_ram(SCRATCH, payload)
                    if dev.read(SCRATCH, len(payload)) != payload:
                        raise RuntimeError('Trace upload mismatch')
                    dev.write_ram32(CALLBACK, SCRATCH | 1)
                    mask_touched = True
                    dev.write_trace_mask(TEST_MASK)
                    item = (dict(name=case[0], outcome='no_control') if case[1] is None
                            else run_control(dev, case))
                    dev.write_trace_mask(FACTORY_MASK)
                    mask_touched = False
                    if dev.fire(0) != 0x31525449:
                        raise RuntimeError('Trace stop marker mismatch')
                    frozen = dev.read(witness, 576)
                    (out / (case[0] + '.private.bin')).write_bytes(frozen)
                    h = struct.unpack_from('<16I', frozen)
                    if (h[:3] != (0x31525449, 1, 32) or h[6:8] != (1, ORIGINAL)
                            or h[10] != 56 or dev.read_mem32(CALLBACK) != ORIGINAL):
                        raise RuntimeError('Trace stop/context/restore failed')
                    item['trace'] = dict(total=h[3], native=h[4], other=h[5],
                                         overflow=h[5] > 32,
                                         events=[dict(zip(('sequence', 'status', 'control', 'ipsr'),
                                                          struct.unpack_from('<4I', frozen, 64 + n*16)))
                                                 for n in range(32)
                                                 if struct.unpack_from('<I', frozen, 64 + n*16)[0]])
                    result['controls'].append(item)
                    save()
                    print(json.dumps(item), flush=True)
                result['result'] = 'documented_ack_nak_irq_routing_test_complete'
            finally:
                if mask_touched:
                    try:
                        dev.write_trace_mask(FACTORY_MASK)
                    except Exception as error:
                        result['cleanup_errors'].append('mask: ' + str(error))
                if touched:
                    try:
                        callback = dev.read_mem32(CALLBACK)
                        if callback == SCRATCH | 1:
                            dev.write_ram32(CALLBACK, ORIGINAL)
                        elif callback != ORIGINAL:
                            raise RuntimeError('Unknown callback, refusing overwrite')
                        dev.write_ram(SCRATCH, before)
                        if dev.read(SCRATCH, SCRATCH_BYTES) != before:
                            raise RuntimeError('Scratch restore mismatch')
                        result['scratch_restored_verified'] = True
                    except Exception as error:
                        result['cleanup_errors'].append('scratch: ' + str(error))
                result['mask_after'] = hex(dev.read_mem32(MASK_ADDRESS))
                result['callback_after'] = hex(dev.read_mem32(CALLBACK))
                result['vector_after'] = hex(dev.read_mem32(0x100000E0))
                save()
    except Exception as error:
        result.update(result='failed', error=str(error))
    finally:
        if dev:
            result['cleanup_errors'].extend(dev.cleanup_errors)
        if result['cleanup_errors']:
            result['result'] = 'recovery_required'
        driver = Path('/sys/bus/usb/devices/1-5:1.0/driver')
        result['final_driver'] = driver.resolve().name if driver.exists() else None
        save()
    return 0 if result['result'] == 'documented_ack_nak_irq_routing_test_complete' else 1


if __name__ == '__main__':
    raise SystemExit(main())
