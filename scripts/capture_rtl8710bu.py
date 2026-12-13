#!/usr/bin/env python3
"""Save selected native ROM/RAM regions privately; no target code execution."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import time

from rtl8710bu_transport import Receiver

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full', action='store_true', help='Capture ROM512KiB and mapped SRAM256KiB')
    parser.add_argument('--efuse', action='store_true', help='Also read physical eFuse512 bytes, never program')
    parser.add_argument('--flash-bytes', type=lambda x: int(x, 0), default=0,
                        help='Read a bounded mapped Flash prefix; not physical capacity proof')
    parser.add_argument('--flash-passes', type=int, choices=(1, 2), default=1)
    args = parser.parse_args()
    if args.flash_bytes < 0 or args.flash_bytes > 0x1000000 or args.flash_bytes & 3:
        parser.error('Flash prefix must be word-aligned and no larger than 16MiB')
    os.umask(0o077)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = ROOT / 'research/realtek-usb-wifi/live' / (stamp + '-native-capture')
    out.mkdir(parents=True)
    result = {'started_utc': stamp, 'port': '1-5', 'result': 'in_progress',
              'nvm_write_attempted': False, 'firmware_upload': False, 'regions': {}}
    started = time.monotonic()

    def save():
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')

    def store(name, address, data, kind='memory'):
        path = out / (name + '.private.bin')
        path.write_bytes(data)
        result['regions'][name] = {'address': hex(address), 'bytes': len(data),
                'kind': kind, 'file': str(path), 'sha256': hashlib.sha256(data).hexdigest()}
        save()
        print(json.dumps({'region': name, 'bytes': len(data), 'sha256': result['regions'][name]['sha256']}), flush=True)

    dev = None
    save()
    print('Evidence:', out, flush=True)
    try:
        with Receiver() as dev:
            result['cpu'] = {hex(a): hex(dev.read_mem32(a)) for a in
                            (0xE000ED00, 0xE000ED08, 0xE000ED88, 0xE000EF40, 0xE000EF44)}
            save()
            print('CPU:', json.dumps(result['cpu']), flush=True)
            regions = [('rom-usb-flash', 0x3000, 0x7000),
                       ('sram-rom-boot', 0x10000000, 0x3000),
                       ('usb-sie-registers', 0x400C0000, 0x100)]
            if args.full:
                regions += [('rom-00000000-00080000', 0, 0x80000),
                            ('sram-10000000-10040000', 0x10000000, 0x40000)]
            for name, address, length in regions:
                data = dev.read(address, length, progress=lambda count, total:
                    print(json.dumps({'region': name, 'progress': count, 'total': total}), flush=True))
                store(name, address, data)
            if args.flash_bytes:
                result['flash_physical_capacity_verified'] = False
                previous = None
                for pass_number in range(1, args.flash_passes + 1):
                    name = f'mapped-flash-prefix-{args.flash_bytes:08x}-pass{pass_number}'
                    data = dev.read(0x08000000, args.flash_bytes,
                        progress=lambda count, total: print(json.dumps({'region': name,
                            'progress': count, 'total': total}), flush=True)
                        if count % 0x20000 == 0 else None)
                    store(name, 0x08000000, data)
                    if previous is not None:
                        result['flash_prefix_passes_equal'] = data == previous
                        if data != previous:
                            raise RuntimeError('Two mapped Flash prefix reads differ')
                    previous = data
                save()
            if args.efuse:
                data = bytes(dev.read_efuse8(a) for a in range(512))
                store('physical-efuse-512', 0, data, 'efuse')
            result['result'] = 'read_only_capture_complete'
    except Exception as error:
        result.update(result='failed', error=str(error))
    finally:
        if dev:
            result['indirect_reads'] = dev.reads
            result['usb_controls'] = dev.controls
            result['cleanup_errors'] = dev.cleanup_errors
            if dev.cleanup_errors:
                result['result'] = 'cleanup_failed'
        driver = Path('/sys/bus/usb/devices/1-5:1.0/driver')
        result['final_driver'] = driver.resolve().name if driver.exists() else None
        result['elapsed_seconds'] = round(time.monotonic() - started, 3)
        save()
        print(json.dumps({k: v for k, v in result.items() if k != 'regions'}, indent=2), flush=True)
    return 0 if result['result'] == 'read_only_capture_complete' else 1


if __name__ == '__main__':
    raise SystemExit(main())
