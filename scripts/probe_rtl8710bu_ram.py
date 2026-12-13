#!/usr/bin/env python3
"""Run a reviewed one-shot diagnostic in reserved temporary SRAM.

The only target memory writes are a 1KiB scratch window and the exact IRQ40
callback slot. Neither Flash nor eFuse writes are implemented. Scratch bytes
and the callback are restored after this diagnostic (not a firmware install).
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import time

from rtl8710bu_transport import Receiver

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = 0x10030000
SCRATCH_BYTES = 0x400
CALLBACK = 0x100001A0
ORIGINAL = 0x1000ACED
APP_SHA = 'e63ffe9c29a8fdce6d3dcaa12b3642878527137dcdff5d2e1786a776ac941253'
TEXT_BYTES = 0x605C  # Actual initialized, mutable data starts at 1000b05c.


class DiagnosticReceiver(Receiver):
    def setup(self, register, value):
        if register not in (0x80F8, 0x809C, 0x806C):
            raise ValueError('Not a bridge setup register')
        if register == 0x806C and value not in (0x84000000, 0x87000000):
            raise ValueError('Only bounded RAM write or diagnostic command')
        if register == 0x80F8 and not (value in (0, 1, 2, 3, CALLBACK) or
                                      SCRATCH <= value < SCRATCH+SCRATCH_BYTES):
            raise ValueError('Outside diagnostic address/operation whitelist')
        if self.dev.ctrl_transfer(0x40, 5, register, 0,
                                 value.to_bytes(4, 'little'), timeout=1000) != 4:
            raise RuntimeError('Truncated diagnostic setup')
        self.controls += 1

    def wait(self):
        deadline = time.monotonic() + 2
        for _ in range(512):
            if not self._read_control32(0x806C) & 0x80000000:
                return self._read_control32(0x809C)
            if time.monotonic() >= deadline:
                break
        raise TimeoutError('Diagnostic bridge did not complete')

    def write_ram32(self, address, value):
        if address & 3:
            raise ValueError('RAM write must be aligned')
        if SCRATCH <= address < SCRATCH + SCRATCH_BYTES:
            pass
        elif address == CALLBACK and value in (ORIGINAL, SCRATCH | 1):
            pass
        else:
            raise ValueError('Outside exact diagnostic RAM/IRQ callback whitelist')
        self.setup(0x80F8, address)
        self.setup(0x809C, value)
        self.setup(0x806C, 0x84000000)
        self.wait()

    def write_ram(self, address, data):
        if address & 3 or len(data) & 3:
            raise ValueError('RAM write must be aligned')
        for offset in range(0, len(data), 4):
            self.write_ram32(address+offset, struct.unpack_from('<I', data, offset)[0])

    def fire(self, operation):
        if operation not in (0, 1, 2, 3):
            raise ValueError('Only marker, read-ID, SIE snapshot, or status1 read')
        self.setup(0x80F8, operation)
        self.setup(0x806C, 0x87000000)
        return self.wait()

    def sie_bytes(self):
        output = bytearray()
        for address in range(0xFE00, 0xFF00):
            value = bytes(self.dev.ctrl_transfer(0xC0, 5, address, 0, 1, timeout=1000))
            self.controls += 1
            if len(value) != 1:
                raise RuntimeError('Short SIE byte read')
            output.extend(value)
        return bytes(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--run', action='store_true')
    args = parser.parse_args()
    if not args.run:
        parser.error('Explicit --run is required for the authorized RAM diagnostic')
    manifest = json.loads((args.build/'manifest.json').read_text())
    emulation = json.loads((args.build/'emulation-result.json').read_text())
    payload = (args.build/'irq_probe.bin').read_bytes()
    if (int(manifest['address'], 0) != SCRATCH or len(payload) > SCRATCH_BYTES or
            len(payload) & 3 or hashlib.sha256(payload).hexdigest() != manifest['sha256'] or
            emulation['payload_sha256'] != manifest['sha256'] or emulation['result'] != 'pass'):
        raise RuntimeError('Payload identity/placement/emulation mismatch')
    witness_address = int(manifest['witness'], 0)
    if not SCRATCH <= witness_address <= SCRATCH+SCRATCH_BYTES-288:
        raise RuntimeError('Witness outside scratch')
    os.umask(0o077)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = ROOT / 'research/realtek-usb-wifi/live' / (stamp + '-ram-diagnostic')
    out.mkdir(parents=True)
    result = {'started_utc': stamp, 'result': 'in_progress', 'nvm_write_attempted': False,
              'ram_write_attempted': False, 'payload_sha256': manifest['sha256'],
              'scratch_address': hex(SCRATCH), 'operations': [], 'cleanup_errors': []}
    original_scratch = None
    touched = False
    dev = None

    def save():
        (out/'result.json').write_text(json.dumps(result, indent=2)+'\n')

    print('Evidence:', out, flush=True)
    save()
    try:
        with DiagnosticReceiver() as dev:
            try:
                initial = {hex(a): hex(dev.read_mem32(a)) for a in
                           (0x100001A0, 0x100000E0, 0x1000B508)}
                result['initial'] = initial
                if int(initial['0x100001a0'], 0) != ORIGINAL or int(initial['0x100000e0'], 0) != 0xDE4D:
                    raise RuntimeError('Original IRQ handler/vector mismatch')
                if int(initial['0x1000b508'], 0) >= SCRATCH:
                    raise RuntimeError('libc heap has reached scratch region')
                reference = (ROOT/'research/realtek-usb-wifi/analysis/app_ram.private.bin').read_bytes()
                if hashlib.sha256(reference).hexdigest() != APP_SHA:
                    raise RuntimeError('Reference image identity mismatch')
                code = dev.read(0x10005000, 25808)
                (out/'app-ram-before.private.bin').write_bytes(code)
                if code[:TEXT_BYTES] != reference[:TEXT_BYTES]:
                    raise RuntimeError('Factory CM4 immutable code/rodata identity mismatch')
                if dev.read(0x08008040, 25808) != reference:
                    raise RuntimeError('Factory CM4 Flash payload identity mismatch')
                result['immutable_ram_bytes_verified'] = TEXT_BYTES
                result['runtime_data_region_excluded'] = ['0x1000b05c', '0x1000b4d0']
                result['security_registers'] = {hex(a): hex(dev.read_mem32(a)) for a in
                    (0x400002D8, 0x400002DC, 0x400002E4, 0x400002E8, 0x400002EC, 0x400002FC)}
                original_scratch = dev.read(SCRATCH, SCRATCH_BYTES)
                (out/'scratch-before.private.bin').write_bytes(original_scratch)
                result['ram_write_attempted'] = True
                touched = True
                save()
                dev.write_ram(SCRATCH, payload)
                if dev.read(SCRATCH, len(payload)) != payload:
                    raise RuntimeError('Payload readback mismatch before execution')
                result['payload_readback_verified'] = True
                save()
                for operation in (0, 1, 2, 3):
                    if dev.read_mem32(0x1000B508) >= SCRATCH:
                        raise RuntimeError('Heap allocation now overlaps scratch')
                    if dev.read_mem32(CALLBACK) != ORIGINAL:
                        raise RuntimeError('Callback is not restored before arming')
                    dev.write_ram(witness_address, bytes(288))
                    dev.write_ram32(CALLBACK, SCRATCH | 1)
                    result['armed_operation'] = operation
                    save()
                    value = dev.fire(operation)
                    witness = dev.read(witness_address, 288)
                    (out/f'witness-op{operation}.private.bin').write_bytes(witness)
                    words = struct.unpack_from('<8I', witness)
                    if words[:4] != (0x31505249, operation, 56, ORIGINAL):
                        raise RuntimeError('Native witness signature/operation/IPSR/restore mismatch')
                    if value != words[4] or dev.read_mem32(CALLBACK) != ORIGINAL:
                        raise RuntimeError('Native result or automatic callback restore mismatch')
                    if dev.read_mem32(0x100000E0) != 0xDE4D:
                        raise RuntimeError('Hardware IRQ vector changed')
                    op = {'operation': operation, 'returned_word': hex(value),
                          'ipsr': words[2], 'callback_restored': True,
                          'sbrk_after': hex(dev.read_mem32(0x1000B508)),
                          'witness_sha256': hashlib.sha256(witness).hexdigest()}
                    if operation == 0 and value != 0x31505249:
                        raise RuntimeError('Execution marker mismatch')
                    if operation == 1:
                        result['jedec_bytes'] = (value & 0xFFFFFF).to_bytes(3, 'little').hex()
                        if value in (0, 0xFFFFFF):
                            raise RuntimeError('Invalid JEDEC identity')
                    if operation == 2:
                        if value != 256:
                            raise RuntimeError('Incorrect SIE snapshot length')
                        sie = witness[32:288]
                        (out/'sie-ldrb.private.bin').write_bytes(sie)
                        result['sie_vid_pid_bytes'] = sie[0x60:0x64].hex()
                    if operation == 3:
                        result['flash_status1'] = hex(value)
                    result['operations'].append(op)
                    save()
                    print(json.dumps(op), flush=True)
                direct = dev.sie_bytes()
                (out/'sie-direct-ep0.private.bin').write_bytes(direct)
                result['direct_sie_vid_pid_bytes'] = direct[0x60:0x64].hex()
                result['sie_paths_equal'] = direct == sie
                result['result'] = 'native_ram_execution_jedec_and_sie_verified'
            finally:
                if touched:
                    try:
                        callback = dev.read_mem32(CALLBACK)
                        if callback == SCRATCH | 1:
                            dev.write_ram32(CALLBACK, ORIGINAL)
                        elif callback != ORIGINAL:
                            raise RuntimeError('Unknown callback value; refusing unrelated overwrite')
                        if original_scratch is not None:
                            dev.write_ram(SCRATCH, original_scratch)
                            if dev.read(SCRATCH, SCRATCH_BYTES) != original_scratch:
                                raise RuntimeError('Scratch cleanup readback mismatch')
                            result['scratch_restored_verified'] = True
                        result['final_callback'] = hex(dev.read_mem32(CALLBACK))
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
        print(json.dumps(result, indent=2), flush=True)
    return 0 if result['result'] == 'native_ram_execution_jedec_and_sie_verified' else 1


if __name__ == '__main__':
    raise SystemExit(main())
