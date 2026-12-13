#!/usr/bin/env python3
"""Trace existing IRQ40 during bounded standard USB/HID control requests.

No interrupt masks, SIE registers, Flash or eFuse are written. A temporary
RAM callback is stopped and its exact scratch bytes restored afterward.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct

import usb.core

from probe_rtl8710bu_ram import DiagnosticReceiver, ROOT, SCRATCH, SCRATCH_BYTES, CALLBACK, ORIGINAL, APP_SHA, TEXT_BYTES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--run', action='store_true')
    args = parser.parse_args()
    if not args.run:
        parser.error('Explicit --run is required for the authorized temporary trace')
    manifest = json.loads((args.build/'manifest.json').read_text())
    emulation = json.loads((args.build/'emulation-result.json').read_text())
    payload = (args.build/'irq_trace.bin').read_bytes()
    if (int(manifest['address'], 0) != SCRATCH or len(payload) > SCRATCH_BYTES or
            len(payload) & 3 or hashlib.sha256(payload).hexdigest() != manifest['sha256'] or
            emulation['payload_sha256'] != manifest['sha256'] or emulation['result'] != 'pass'):
        raise RuntimeError('Trace placement/identity/emulation mismatch')
    witness = int(manifest['witness'], 0)
    if not SCRATCH <= witness <= SCRATCH+SCRATCH_BYTES-576:
        raise RuntimeError('Trace witness outside reserved scratch')
    os.umask(0o077)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = ROOT/'research/realtek-usb-wifi/live'/(stamp+'-usb-irq-trace')
    out.mkdir(parents=True)
    result = {'started_utc': stamp, 'result': 'in_progress', 'payload_sha256': manifest['sha256'],
              'nvm_write_attempted': False, 'irq_masks_changed': False,
              'controls': [], 'cleanup_errors': [],
              'limit': 'Current OEM mode and existing masks only; absence of IRQ is not a universal hardware impossibility proof.'}
    dev = None
    before = None
    touched = False

    def save():
        (out/'result.json').write_text(json.dumps(result, indent=2)+'\n')

    print('Evidence:', out, flush=True)
    save()
    try:
        with DiagnosticReceiver() as dev:
            try:
                if dev.read_mem32(CALLBACK) != ORIGINAL or dev.read_mem32(0x100000E0) != 0xDE4D:
                    raise RuntimeError('Original callback/vector mismatch')
                if dev.read_mem32(0x1000B508) >= SCRATCH:
                    raise RuntimeError('Heap reached trace scratch')
                factory = (ROOT/'research/realtek-usb-wifi/analysis/app_ram.private.bin').read_bytes()
                if hashlib.sha256(factory).hexdigest() != APP_SHA:
                    raise RuntimeError('Reference image mismatch')
                if dev.read(0x10005000, TEXT_BYTES) != factory[:TEXT_BYTES]:
                    raise RuntimeError('Actual immutable OEM RAM code changed')
                result['irq_masks_before'] = {'sie': hex(dev.read_mem32(0x40080078)),
                                              'usoc': hex(dev.read_mem32(0x400C2030))}
                before = dev.read(SCRATCH, SCRATCH_BYTES)
                (out/'scratch-before.private.bin').write_bytes(before)
                touched = True
                dev.write_ram(SCRATCH, payload)
                if dev.read(SCRATCH, len(payload)) != payload:
                    raise RuntimeError('Trace upload readback mismatch')
                dev.write_ram32(CALLBACK, SCRATCH | 1)
                result['trace_armed'] = True
                save()
                cases = [
                    ('get_device', 0x80, 6, 0x0100, 0, 18),
                    ('get_configuration', 0x80, 6, 0x0200, 0, 60),
                    ('get_hid_report_descriptor', 0x81, 6, 0x2200, 0, 64),
                    ('hid_get_input_report', 0xA1, 1, 0x0100, 0, 8),
                    ('hid_set_idle', 0x21, 0x0A, 0, 0, b''),
                    ('get_device_after_hid_requests', 0x80, 6, 0x0100, 0, 18),
                ]
                for name, request_type, request, value, index, data in cases:
                    prior_events = dev.read_mem32(witness+0x14)
                    item = {'name': name, 'request_type': hex(request_type),
                            'request': hex(request), 'value': hex(value),
                            'index': index, 'recorded_events_before': prior_events}
                    try:
                        response = dev.dev.ctrl_transfer(request_type, request, value,
                                                         index, data, timeout=750)
                        if request_type & 0x80:
                            response = bytes(response)
                            item.update(outcome='data', bytes=len(response), data_hex=response.hex())
                        else:
                            item.update(outcome='completed', bytes=int(response))
                    except usb.core.USBError as error:
                        item.update(outcome='usb_error', errno=error.errno,
                                    backend_code=error.backend_error_code, error=str(error))
                    item['recorded_events_after'] = dev.read_mem32(witness+0x14)
                    result['controls'].append(item)
                    save()
                    print(json.dumps(item), flush=True)
                if dev.fire(0) != 0x31525449:
                    raise RuntimeError('Trace stop marker mismatch')
                frozen = dev.read(witness, 576)
                (out/'trace-witness.private.bin').write_bytes(frozen)
                header = struct.unpack_from('<16I', frozen)
                if header[:3] != (0x31525449, 1, 32) or header[6:8] != (1, ORIGINAL):
                    raise RuntimeError('Frozen trace signature/stopped/restore mismatch')
                if header[10] != 56 or dev.read_mem32(CALLBACK) != ORIGINAL:
                    raise RuntimeError('Trace stop IRQ context or callback mismatch')
                result['trace_header'] = {'total_irqs': header[3], 'pure_native_irqs': header[4],
                                         'recorded_events': header[5], 'stopped': True,
                                         'stop_status': hex(header[8]), 'stop_control': hex(header[9]),
                                         'stop_ipsr': header[10]}
                result['events'] = [dict(zip(('sequence', 'status', 'control', 'ipsr'),
                                             struct.unpack_from('<4I', frozen, 64+n*16)))
                                    for n in range(32) if struct.unpack_from('<I', frozen, 64+n*16)[0]]
                result['irq_masks_after'] = {'sie': hex(dev.read_mem32(0x40080078)),
                                             'usoc': hex(dev.read_mem32(0x400C2030))}
                if result['irq_masks_after'] != result['irq_masks_before']:
                    raise RuntimeError('Existing IRQ masks changed')
                if dev.read_mem32(0x1000B508) >= SCRATCH:
                    raise RuntimeError('Heap changed into scratch')
                result['result'] = 'bounded_standard_and_hid_request_irq_trace_complete'
            finally:
                if touched:
                    try:
                        callback = dev.read_mem32(CALLBACK)
                        if callback == SCRATCH | 1:
                            dev.write_ram32(CALLBACK, ORIGINAL)
                        elif callback != ORIGINAL:
                            raise RuntimeError('Unknown callback; refusing unrelated overwrite')
                        if before is not None:
                            dev.write_ram(SCRATCH, before)
                            if dev.read(SCRATCH, SCRATCH_BYTES) != before:
                                raise RuntimeError('Trace scratch restore mismatch')
                            result['scratch_restored_verified'] = True
                        result['callback_restored_verified'] = dev.read_mem32(CALLBACK) == ORIGINAL
                    except Exception as error:
                        result['cleanup_errors'].append(str(error))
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
        print(json.dumps({k:v for k,v in result.items() if k not in ('controls','events')},indent=2),flush=True)
    return 0 if result['result'] == 'bounded_standard_and_hid_request_irq_trace_complete' else 1


if __name__ == '__main__':
    raise SystemExit(main())
