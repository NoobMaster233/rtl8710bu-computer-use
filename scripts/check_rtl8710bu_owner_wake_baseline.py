#!/usr/bin/env python3
"""Stop the known v18 owner and read a complete, canonical upgrade baseline.

Only authenticated LAN STATUS, USB DONE and the existing native read bridge.
No Flash/eFuse PROGRAM/erase, firmware upload or raw private RAM dump.
"""
import argparse
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import struct
import sys
import time
import usb.core
import usb.util

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'firmware/rtl8710bu-usb-hid/mce'))
import run_autostart_trial as boot
import owner_lan_trial as wire
import watch_autonomous_replug as nonce
from network_trial import load_provision, decode_network
from rwkctl import STATUS
from install_rtl8710bu_scan_safe_storage import durable_json
from rtl8710bu_usb_context import FreshUsbContext
from usb_geometry import validate_wire_configuration

SOURCE = ROOT / 'research/realtek-usb-wifi/live/20261210T173802429968Z-owner-autonomous-boot'
SOURCE_SHA = 'b6d6b6f1d882d19024c6f6bea15060376bf04f3cb5d811c3a76a094201e62ac0'
PASS = 'v18_full_array_and_canonical_boot_journal_read_only_baseline_verified'


def usb_health_and_stop(initial, result, save, expected_configuration='0902200001010080fa0904000002ffffff020705820200020007050302000200'):
    """Two typed diagnostics followed by one DONE; never an input packet."""
    with FreshUsbContext('1-5') as context:
        if context.identity() != initial:
            raise RuntimeError('USB node changed before diagnostics')
        dev = context.own_device(usb.core.find(idVendor=0x1784, idProduct=8,
            bus=initial['busnum'], address=initial['devnum'], backend=context.backend))
        if dev is None:
            raise RuntimeError('Exact running MCE device unavailable')
        config = bytes(dev.ctrl_transfer(0x80, 6, 0x200, 0, 32, timeout=500))
        validate_wire_configuration(config)
        if config.hex() != expected_configuration:
            raise RuntimeError('Running profile differs from restored v18')
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
        usb.util.claim_interface(dev, 0)
        try:
            for command, prefix, decoder, label in (
                    (b'NETS', b'NETS', decode_network, 'USB_network_health'),
                    (b'BOOT', b'BOOT', wire.decode_boot, 'USB_owner_boot')):
                try:
                    if dev.write(3, command, timeout=500) != 4:
                        raise RuntimeError('Short diagnostic write')
                    for _ in range(6):
                        packet = bytes(dev.read(0x82, 512, timeout=500))
                        if packet.startswith(prefix):
                            result[label] = decoder(packet)
                            break
                    else:
                        raise RuntimeError('No matching typed diagnostic response')
                except Exception as error:
                    result[label + '_error'] = type(error).__name__ + ': ' + str(error)
                    save()
                    break
                save()
            done = {'requested': False}
            result['maintenance_DONE'] = done
            if dev.write(3, b'DONE', timeout=500) != 4:
                raise RuntimeError('Short DONE write')
            done['requested'] = True
            for _ in range(6):
                try:
                    packet = bytes(dev.read(0x82, 512, timeout=100))
                    if packet == b'DONE':
                        done['acknowledged'] = True
                        break
                except usb.core.USBError:
                    break
        finally:
            try:
                usb.util.release_interface(dev, 0)
            except usb.core.USBError:
                pass


def validate_array(actual, base, blob):
    if len(actual) != 0x200000 or boot.old.digest(base) != SOURCE_SHA:
        raise RuntimeError('Exact full-array source required')
    count = boot.durable_count(actual, blob)
    if not 12 <= count < 496:
        raise RuntimeError('Counter outside observed Windows lineage or exhausted')
    masked = bytearray(actual)
    masked[0x1e0000:0x1ff000] = base[0x1e0000:0x1ff000]
    if bytes(masked) != base:
        raise RuntimeError('NVM differs outside canonical boot journal; preserve current device')
    return count


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run', action='store_true')
    p.add_argument('--mapping-proof', required=True, type=Path)
    a = p.parse_args()
    if not a.run:
        p.error('Explicit --run required')
    mapping = json.loads(a.mapping_proof.read_text())
    if (mapping.get('result') != 'mapping_and_feature_verified_volatile_only'
            or not mapping.get('option_and_configuration_restored')
            or not mapping.get('wake_feature_restored')
            or mapping.get('configuration_after', '') !=
            '09022000010100a0fa0904000002ffffff020705820200020007050302000200'):
        raise RuntimeError('Actual restored descriptor and feature proof required')
    base = (SOURCE / 'full-array-after.private.bin').read_bytes()
    proof = json.loads((SOURCE / 'result.json').read_text())
    if not proof.get('full_array_verified') or proof.get('cleanup_errors') or proof.get('final_array_sha256') != SOURCE_SHA:
        raise RuntimeError('Last actual full-array source proof differs')
    blob = load_provision(ROOT / 'firmware/rtl8710bu-wifi-hid/local/network-test.private.rwc2')
    os.umask(0o077)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = ROOT / 'research/realtek-usb-wifi/live' / (stamp + '-owner-wake-baseline')
    out.mkdir(parents=True)
    j = {'result': 'in_progress', 'source_full_array_sha256': SOURCE_SHA,
         'mapping_proof': str(a.mapping_proof), 'Flash_written': False,
         'eFuse_written': False, 'firmware_uploaded': False, 'input_sent': False,
         'enumeration_events': [], 'cleanup_errors': []}

    def save():
        durable_json(out / 'result.json', {k: v for k, v in j.items() if not k.startswith('_')})

    print('Evidence:', out, flush=True)
    save()
    dev = None
    try:
        initial = boot.old.port_identity()
        if initial != mapping['USB']:
            raise RuntimeError('Mapped running USB identity changed')
        client = wire.CaptureClient('192.168.10.108', struct.unpack_from('<H', blob, 14)[0], blob[16:48], timeout=.8)
        try:
            j['LAN_phase'] = 'HELLO'
            client.hello()
            matches = []
            for number in range(12, 496):
                try:
                    matches.append((number, nonce.matched_session(blob[16:48], blob[48:64], number, client.nonce)))
                except RuntimeError:
                    pass
            if len(matches) != 1:
                raise RuntimeError('Current nonce has no unique canonical boot/session')
            j['authenticated_boot'], j['authenticated_session'] = matches[0]
            j['LAN_phase'] = 'STATUS'
            status = client.command(STATUS)
            if status['status'] or status['held'] or not status['active']:
                raise RuntimeError('Current LAN owner unhealthy or input held')
            j['authenticated_STATUS_passed'] = True
        except (TimeoutError, OSError) as error:
            j['LAN_precheck_error'] = type(error).__name__ + ': ' + str(error)
        finally:
            client.close()
        save()
        with open('/tmp/hy2-rtl8710bu-1-5.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            j['_trigger'] = time.monotonic()
            usb_health_and_stop(initial, j, save)
            save()
            if not j['maintenance_DONE'].get('requested'):
                raise RuntimeError('DONE was not sent; no native bridge access')
            j['recovered_usb'] = boot.old.wait_recovered(initial, time.monotonic() + 95, j, save)
        print('Original maintenance USB recovered; reading full2MiB', flush=True)
        dev = boot.open_native()
        j['original_state'], _ = boot.old.original_state(dev, out, 'native')
        actual = dev.read(0x08000000, 0x200000, progress=lambda n, total:
                         print(json.dumps({'full_array_bytes': n}), flush=True) if n % 0x20000 == 0 else None)
        (out / 'full-array-after.private.bin').write_bytes(actual)
        count = validate_array(actual, base, blob)
        if j.get('authenticated_boot') is not None and count != j['authenticated_boot']:
            raise RuntimeError('Array boot count differs from preceding authenticated nonce')
        if j.get('USB_owner_boot') and j['USB_owner_boot']['boot_slot'] + 1 != count:
            raise RuntimeError('Array boot count differs from typed USB owner status')
        j.update(result=PASS, full_array_verified=True, durable_boot_number=count,
                 final_array_sha256=boot.old.digest(actual),
                 retained_state=boot.decode_boot_state(dev.read(0x10031f80, 32), 3),
                 immutable_outside_boot_journal_verified=True)
    except Exception as error:
        j.update(result='failed_preserve_installed_v18', error=type(error).__name__ + ': ' + str(error))
    finally:
        if dev is not None:
            dev.close()
            j['cleanup_errors'].extend(dev.cleanup_errors)
        if j['cleanup_errors']:
            j['result'] = 'recovery_required'
        save()
        print(json.dumps({k: v for k, v in j.items() if not k.startswith('_')}, indent=2), flush=True)
    return 0 if j['result'] == PASS else 1


if __name__ == '__main__':
    raise SystemExit(main())
