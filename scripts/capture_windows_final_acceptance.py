#!/usr/bin/env python3
"""Record a bounded physical-dongle demonstration in the dedicated test tab."""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'firmware/rtl8710bu-wifi-hid/tools'))
from rwkctl import Client, KEYBOARD, MOUSE, RELEASE
from accept_mce_lan import run_phase


def browser(action, pointer=False):
    script = 'windows_acceptance_pointer.mjs' if pointer else 'windows_acceptance_cdp.mjs'
    return json.loads(subprocess.check_output(['node', str(ROOT/'scripts'/script), action], text=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True)
    parser.add_argument('--expected-boot', type=int, required=True)
    parser.add_argument('--release', choices=('v20','v21'), default='v20')
    parser.add_argument('--provision-file', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    blob = args.provision_file.read_bytes()
    client = Client(args.host, struct.unpack_from('<H', blob, 14)[0], blob[16:48])
    recording = None
    record_log = None
    result = {'utc': datetime.now(timezone.utc).isoformat(), 'release': args.release,
              'input_source': 'authenticated Wi-Fi dongle; Windows inbox USB input driver'}
    def save(name, value):
        (args.output/name).write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n')
    def command(op, body=b'', ttl=500):
        reply = client.command(op, body, ttl_ms=ttl)
        if reply['status']: raise RuntimeError('Dongle refused command')
        return reply
    try:
        client.hello()
        matches = [s for s in range(1, 256) if hmac.compare_digest(client.nonce,
            hmac.new(blob[16:48], b'RWK1/HELLO/nonce-counter/v1'+blob[48:64]+
                     struct.pack('>QQ', args.expected_boot, s), hashlib.sha256).digest()[:16])]
        if len(matches) != 1: raise RuntimeError('Unexpected physical-device boot; input stopped')
        result.update(boot=args.expected_boot, session=matches[0])
        start = browser('start')
        if not start['focus'] or not start['active']: raise RuntimeError('Test page lacks focus')
        record_log = (args.output/'final-capture.log').open('w')
        recording = subprocess.Popen(['node', str(ROOT/'scripts/record_windows_acceptance.mjs'),
            str(args.output/'final-demo.mp4'), '25', '--screencast'], stdout=record_log, stderr=subprocess.STDOUT)
        time.sleep(1.5)
        save('final-keyboard-wire.json', run_phase(client, 'keyboard', sleep=lambda n: time.sleep(max(.18,n))))
        keyboard = browser('snapshot')
        save('final-keyboard-browser.json', keyboard)
        if not keyboard['keyboardPassed']: raise RuntimeError('Real text test failed')
        time.sleep(.8)
        command(KEYBOARD, bytes((2,0,0,0,0,0,0,0)), 300)
        time.sleep(1)
        auto = browser('snapshot')  # Observe before STATUS or any explicit release.
        keys = [e for e in auto['events'] if e.get('code') == 'ShiftLeft']
        save('final-automatic-release-browser.json', auto)
        # An IME can emit both Process and Shift keyup for one physical release.
        downs = [e for e in keys if e['type']=='keydown' and not e['repeat']]
        ups = [e for e in keys if e['type']=='keyup']
        if auto['heldKeys'] or len(downs)!=1 or not ups:
            raise RuntimeError('Automatic release not observed')
        result['automatic_hold_ms'] = ups[0]['ms']-downs[0]['ms']
        command(KEYBOARD, bytes((2,0,0,0,0,0,0,0)), 500)
        time.sleep(.15)
        command(RELEASE)
        time.sleep(.35)
        explicit = browser('snapshot')
        if explicit['heldKeys']: raise RuntimeError('Explicit release not observed')
        save('final-explicit-release-browser.json', explicit)
        pointer = browser('prepare', True)
        for _ in range(20):
            if not pointer['focus']: raise RuntimeError('Test page lost focus')
            point, target = pointer['pointer'], pointer['target']
            if point and abs(point['x']-target['x']) < target['width']*.35 and abs(point['y']-target['y']) < target['height']*.3:
                break
            dx,dy = (2,2) if point is None else (round(target['x']-point['x']), round(target['y']-point['y']))
            command(MOUSE, struct.pack('Bbb', 0, max(-100,min(100,dx)), max(-100,min(100,dy))))
            time.sleep(.15)
            pointer = browser('read', True)
        else: raise RuntimeError('Physical pointer did not enter test pad')
        browser('reset', True)
        save('final-mouse-wire.json', run_phase(client, 'mouse', sleep=lambda n: time.sleep(max(.18,n))))
        time.sleep(1)
        final = browser('snapshot')
        save('final-demo-browser.json', final)
        if not final['keyboardPassed'] or not final['mousePassed'] or final['heldKeys'] or final['heldButtons']:
            raise RuntimeError('Real input final state failed')
        result.update(result='Windows_physical_text_mouse_auto_and_explicit_release_passed',
            typed=final['typed'], keyboard=True, mouse=True, automatic_release=True,
            explicit_release=True, held_keys=[], held_buttons=[],
            trusted_input_events=all(e.get('trusted',True) for e in final['events']))
        save('final-demo-result.json', result)
        print(json.dumps(result, ensure_ascii=False), flush=True)
    finally:
        try:
            command(KEYBOARD, bytes(8))
            command(RELEASE)
        finally:
            client.close()
        if recording:
            if recording.wait(timeout=40): raise RuntimeError('Demo recorder failed')
        if record_log: record_log.close()


if __name__ == '__main__': main()
