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
    parser.add_argument('--release', choices=('v20','v21','v22'), default='v22')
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
            str(args.output/'final-demo.mp4'), '27', '--screencast'], stdout=record_log, stderr=subprocess.STDOUT)
        capture_start=time.monotonic()
        def until(second):time.sleep(max(0,capture_start+second-time.monotonic()))
        until(3)
        save('final-keyboard-wire.json', run_phase(client, 'keyboard', sleep=lambda n: time.sleep(max(.18,n))))
        keyboard = browser('snapshot')
        save('final-keyboard-browser.json', keyboard)
        pressed=[event['code']for event in keyboard['events']if event['type']=='keydown'and not event['repeat']]
        if (not keyboard['keyboardPassed'] or pressed!=['KeyW','KeyI','KeyF','KeyI','Minus','KeyT','KeyE','KeyS','KeyT'] or
            not all(event.get('trusted',True)for event in keyboard['events'])):
            raise RuntimeError('Real text test failed')
        pointer = browser('prepare', True)
        for index in range(20):
            if not pointer['focus']: raise RuntimeError('Test page lost focus')
            point, target = pointer['pointer'], pointer['target']
            if point and abs(point['x']-target['x']) < target['width']*.25 and abs(point['y']-target['y']) < target['height']*.25:
                break
            if point is None:
                dx,dy=[(2,-70),(40,40),(-40,0)][index%3]
            else:dx,dy=round(target['x']-point['x']),round(target['y']-point['y'])
            command(MOUSE, struct.pack('Bbb', 0, max(-100,min(100,dx)), max(-100,min(100,dy))))
            time.sleep(.15)
            pointer = browser('read', True)
        else: raise RuntimeError('Physical pointer did not enter test pad')
        browser('reset', True)
        until(9)
        motion=[]
        for direction in (1,-1):
            for _ in range(8):
                motion.append(command(MOUSE,struct.pack('Bbb',0,6*direction,4*direction)))
                time.sleep(.045)
        save('final-visible-motion-wire.json',motion)
        save('final-mouse-wire.json', run_phase(client, 'mouse', sleep=lambda n: time.sleep(max(.18,n))))
        mouse=browser('snapshot')
        if not mouse['mousePassed']:raise RuntimeError('Real mouse test failed')
        browser('text-focus')
        until(14)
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
        if not 100<=result['automatic_hold_ms']<=800:raise RuntimeError('Unexpected automatic hold duration')
        until(17)
        command(KEYBOARD, bytes((2,0,0,0,0,0,0,0)), 500)
        time.sleep(.15)
        command(RELEASE)
        time.sleep(.35)
        explicit = browser('snapshot')
        if explicit['heldKeys']: raise RuntimeError('Explicit release not observed')
        explicit_down=[event for event in explicit['events']if event.get('code')=='ShiftLeft'and event['type']=='keydown'and not event['repeat']][-1]
        explicit_ups=[event for event in explicit['events']if event.get('code')=='ShiftLeft'and event['type']=='keyup'and event['ms']>=explicit_down['ms']]
        if not explicit_ups:raise RuntimeError('Explicit release event missing')
        result['explicit_hold_ms']=explicit_ups[0]['ms']-explicit_down['ms']
        if not 50<=result['explicit_hold_ms']<=400:raise RuntimeError('Explicit release did not precede lease expiry')
        save('final-explicit-release-browser.json', explicit)
        time.sleep(1)
        final = browser('snapshot')
        save('final-demo-browser.json', final)
        if not final['keyboardPassed'] or not final['mousePassed'] or final['heldKeys'] or final['heldButtons']:
            raise RuntimeError('Real input final state failed')
        result.update(result='Windows_input_verified_recording_pending',
            typed=final['typed'], keyboard=True, mouse=True, automatic_release=True,
            explicit_release=True, held_keys=[], held_buttons=[],
            trusted_input_events=all(e.get('trusted',True) for e in final['events']))
        save('final-demo-result.json', result)
    except Exception as error:
        result.update(result='failed',error=type(error).__name__+': '+str(error))
        save('final-demo-result.json',result)
        raise
    finally:
        try:
            command(KEYBOARD, bytes(8))
            command(RELEASE)
        finally:
            client.close()
        if recording:
            if recording.wait(timeout=40): raise RuntimeError('Demo recorder failed')
        if record_log: record_log.close()
    recording_info=json.loads((args.output/'final-demo.mp4.json').read_text())
    if recording_info.get('inputAPIUsed')is not False or recording_info.get('duration',0)<26:
        raise RuntimeError('Complete real-window recording receipt required')
    result.update(result='Windows_physical_text_mouse_auto_and_explicit_release_passed',
                  recording_complete=True,
                  recording_sha256=hashlib.sha256((args.output/'final-demo.mp4').read_bytes()).hexdigest())
    save('final-demo-result.json',result)
    print(json.dumps(result,ensure_ascii=False),flush=True)


if __name__ == '__main__': main()
