#!/usr/bin/env python3
"""Bounded SIE optional-byte experiment on the owner's Linux-connected card.

No RAM/Flash/eFuse command, firmware upload, USB reset or driver detach. The
VID/PID shadow must match before one optional bit is changed. The original
option and remote-wake feature state are restored even after a failed query.
Register naming alone is never treated as descriptor mapping proof.
"""
import argparse
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import sys

import usb.core

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from rtl8710bu_usb_context import FreshUsbContext
from usb_geometry import validate_wire_configuration

CONFIG = bytes.fromhex(
    '0902200001010080fa0904000002ffffff020705820200020007050302000200')
PORT = '1-5'
OPTION_REGISTER = 0xfe64
OPTION_BIT = 2


def wire_config(dev):
    data = bytes(dev.ctrl_transfer(0x80, 6, 0x0200, 0, 32, timeout=500))
    validate_wire_configuration(data)
    return data


def device_status(dev):
    status = bytes(dev.ctrl_transfer(0x80, 0, 0, 0, 2, timeout=500))
    if len(status) != 2:
        raise RuntimeError('Device status truncated')
    return status


def wake_feature(dev, enabled):
    if dev.ctrl_transfer(0, 3 if enabled else 1, 1, 0, b'', timeout=500) != 0:
        raise RuntimeError('Remote-wake feature control returned unexpected data')


def inspect(dev, result, probe=False, save=lambda: None):
    before = wire_config(dev)
    result['configuration_before'] = before.hex()
    if before != CONFIG:
        raise RuntimeError('Exact installed v18 profile required for this experiment')
    shadow = bytes(dev.ctrl_transfer(0xc0, 5, 0xfe60, 0, 4, timeout=500))
    result['SIE_VID_PID_shadow'] = shadow.hex()
    save()
    if shadow != bytes.fromhex('84170800'):
        raise RuntimeError('SIE register route not confirmed; no optional write')
    old = bytes(dev.ctrl_transfer(0xc0, 5, OPTION_REGISTER, 0, 1, timeout=500))
    if len(old) != 1:
        raise RuntimeError('SIE option read truncated')
    result['SIE64_before'] = old[0]
    save()
    if not probe:
        result['result'] = 'read_only_option_snapshot_complete'
        return
    if old[0] & OPTION_BIT:
        raise RuntimeError('Candidate bit already set with attributes80; mapping not supported')

    def option(value):
        if value not in (old[0], old[0] | OPTION_BIT):
            raise ValueError('Only original or one-bit candidate permitted')
        sent = dev.ctrl_transfer(0x40, 5, OPTION_REGISTER, 0,
                                 bytes((value,)), timeout=500)
        if sent != 1:
            raise RuntimeError('SIE optional write truncated')

    # Attempted write can take effect even if its acknowledgement is lost.
    try:
        option(old[0] | OPTION_BIT)
        after = bytes(dev.ctrl_transfer(0xc0, 5, OPTION_REGISTER, 0, 1, timeout=500))
        result['SIE64_after'] = after.hex()
        if after != bytes((old[0] | OPTION_BIT,)):
            raise RuntimeError('Optional bit readback differs')
        data = wire_config(dev)
        result['configuration_after'] = data.hex()
        target = bytearray(before)
        target[7] |= 0x20
        result['only_remote_wake_attribute_changed'] = data == bytes(target)
        save()
        if result['only_remote_wake_attribute_changed']:
            status = device_status(dev)
            enabled = bool(status[0] & 2)
            try:
                wake_feature(dev, True)
                set_status = device_status(dev)
                wake_feature(dev, False)
                clear_status = device_status(dev)
                result['wake_feature_status'] = {
                    'before': status.hex(), 'set': set_status.hex(),
                    'clear': clear_status.hex()}
                expected_set = bytes((status[0] | 2, status[1]))
                expected_clear = bytes((status[0] & ~2, status[1]))
                result['standard_wake_feature_verified'] = (
                    set_status == expected_set and clear_status == expected_clear)
            finally:
                # Also covers a failed GET_STATUS after SET_FEATURE.
                result['wake_feature_restored'] = False
                try:
                    wake_feature(dev, enabled)
                    result['wake_feature_restored'] = device_status(dev) == status
                    if not result['wake_feature_restored']:
                        raise RuntimeError('Remote-wake feature restore differs')
                finally:
                    save()
        result['result'] = (
            'mapping_and_feature_verified_volatile_only'
            if result.get('standard_wake_feature_verified')
            else 'optional_mapping_or_feature_not_yet_verified')
    finally:
        result['option_and_configuration_restored'] = False
        try:
            option(old[0])
            restored = bytes(dev.ctrl_transfer(
                0xc0, 5, OPTION_REGISTER, 0, 1, timeout=500))
            cfg = wire_config(dev)
            result['option_and_configuration_restored'] = restored == old and cfg == before
            if not result['option_and_configuration_restored']:
                raise RuntimeError('Optional register/config restore differs')
        finally:
            save()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', action='store_true')
    parser.add_argument('--probe-bit1', action='store_true')
    args = parser.parse_args()
    if not args.run:
        parser.error('Explicit --run required; --probe-bit1 enables the volatile experiment')
    os.umask(0o077)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = ROOT / 'research/realtek-usb-wifi/live' / (stamp + '-SIE-wake-option')
    out.mkdir(parents=True)
    result = {
        'result': 'in_progress', 'Flash_written': False, 'eFuse_written': False,
        'RAM_code_uploaded': False, 'driver_detached': False, 'USB_reset': False,
        'input_sent': False}

    def save():
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')

    print('Evidence:', out, flush=True)
    save()
    try:
        with open(f'/tmp/hy2-rtl8710bu-{PORT}.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with FreshUsbContext(PORT) as context:
                identity = context.identity()
                result['USB'] = identity
                if not identity or (identity['vid'], identity['pid']) != ('1784', '0008'):
                    raise RuntimeError('Development port is not the installed MCE card')
                serial = Path(f'/sys/bus/usb/devices/{PORT}/serial').read_text().strip()
                if serial != '00E04CB82101':
                    raise RuntimeError('Owner card serial differs')
                driver = Path(f'/sys/bus/usb/devices/{PORT}:1.0/driver')
                if not driver.exists() or driver.resolve().name != 'mceusb':
                    raise RuntimeError('Expected original mceusb driver to remain attached')
                dev = context.own_device(usb.core.find(
                    idVendor=0x1784, idProduct=8, bus=identity['busnum'],
                    address=identity['devnum'], backend=context.backend))
                if dev is None:
                    raise RuntimeError('Pinned USB card is not accessible')
                dev._ctx.managed_open()
                if context.identity() != identity:
                    raise RuntimeError('USB identity changed before experiment')
                inspect(dev, result, args.probe_bit1, save)
                result['kernel_driver_still_attached'] = dev.is_kernel_driver_active(0)
    except Exception as error:
        result.update(result='failed_preserve_installed_firmware',
                      error=type(error).__name__ + ': ' + str(error))
    save()
    print(json.dumps(result, indent=2))
    return 0 if result['result'] in (
        'read_only_option_snapshot_complete',
        'mapping_and_feature_verified_volatile_only') else 1


if __name__ == '__main__':
    raise SystemExit(main())
