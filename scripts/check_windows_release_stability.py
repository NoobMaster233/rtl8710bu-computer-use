#!/usr/bin/env python3
"""Bounded v22 release checks through the real dongle and dedicated Windows tab."""
import argparse
from datetime import datetime,timezone
import hashlib
import hmac
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'firmware/rtl8710bu-wifi-hid/tools'))
from rwkctl import Client,KEYBOARD,MOUSE,RELEASE

PIN='a04ab0ef2b1ee9af7bd975fcbd1449eb6d58c57601bd3f9ac3199b536a0f9aa4'


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--host',required=True)
    p.add_argument('--expected-boot',required=True,type=int)
    p.add_argument('--firmware-proof',required=True,type=Path)
    p.add_argument('--provision-file',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    p.add_argument('--run-input',action='store_true')
    a=p.parse_args()
    if not a.run_input:p.error('Explicit --run-input required for the dedicated-window check')
    proof=json.loads(a.firmware_proof.read_text())
    if (proof.get('parent_sha256')!=PIN or not proof.get('full_array_verified') or proof.get('cleanup_errors') or
        proof.get('result')!='autonomous_Flash_boot_LAN_USB_capture_maintenance_and_full_recovery_verified'):
        raise SystemExit('Successful installed v22 full-array acceptance required')
    a.output.mkdir(parents=True,exist_ok=True)
    blob=a.provision_file.read_bytes()
    client=Client(a.host,struct.unpack_from('<H',blob,14)[0],blob[16:48])
    report={'utc':datetime.now(timezone.utc).isoformat(),'release':'v22','parent_sha256':PIN,
            'boot':a.expected_boot,'trials':[],'all_released':False,'result':'in_progress'}
    def save():(a.output/'release-stability.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    def browser(action):
        return json.loads(subprocess.check_output(['node',str(ROOT/'scripts/windows_acceptance_cdp.mjs'),action],text=True))
    def command(op,body=b'',ttl=500):
        reply=client.command(op,body,ttl_ms=ttl)
        if reply['status']:raise RuntimeError('Dongle refused test command')
    def hello():
        client.hello()
        if not any(hmac.compare_digest(client.nonce,hmac.new(blob[16:48],
            b'RWK1/HELLO/nonce-counter/v1'+blob[48:64]+struct.pack('>QQ',a.expected_boot,s),hashlib.sha256).digest()[:16])for s in range(1,4097)):
            raise RuntimeError('Unexpected physical-device boot')
        return time.monotonic()
    save()
    try:
        renewed=hello()
        for trial in range(15):
            if time.monotonic()-renewed>20:renewed=hello()
            start=browser('start');browser('neutral-focus')
            if not start['focus']:raise RuntimeError('Dedicated test window lacks focus')
            # A normal key immediately before Shift exercises transition and
            # cancellation of old neutral retries, without editing a document.
            command(KEYBOARD,bytes((0,0,4,0,0,0,0,0)));time.sleep(.06);command(RELEASE)
            gap=(0,.2,.8,1.5,.35)[trial%5];time.sleep(gap)
            command(KEYBOARD,bytes((2,0,0,0,0,0,0,0)),300)
            cross_channel=(trial%3==2)
            if cross_channel:
                time.sleep(.36)
                command(MOUSE,bytes((0,0,0)))
                time.sleep(.49)
            else:time.sleep(.85)
            observed=browser('snapshot')  # No controller-side release or STATUS before this observation.
            keys=[e for e in observed['events']if e.get('code')=='ShiftLeft']
            downs=[e for e in keys if e['type']=='keydown'and not e['repeat']]
            ups=[e for e in keys if e['type']=='keyup']
            hold_ms=ups[0]['ms']-downs[0]['ms']if downs and ups else None
            released=(not observed['heldKeys']and not observed['heldButtons']and len(downs)==1 and
                      hold_ms is not None and 100<=hold_ms<=800)
            row={'trial':trial,'idle_gap_seconds':gap,'released':released,
                 'neutral_mouse_after_360ms':cross_channel,
                 'hold_ms':hold_ms,
                 'trusted':all(e.get('trusted',False)for e in keys)}
            report['trials'].append(row)
            (a.output/f'trial-{trial:02}-browser.json').write_text(json.dumps(observed,ensure_ascii=False,indent=2)+'\n')
            save();print(json.dumps(row),flush=True)
            if not released or not row['trusted']:raise RuntimeError('Unexpected Windows key state or hold duration in this trial')
            command(RELEASE);time.sleep(.1)
        report.update(all_released=True,result='v22_Windows_neutral_delivery_stable')
    except Exception as error:
        report.update(result='failed',error=str(error));raise
    finally:
        for _ in range(3):
            try:command(RELEASE);time.sleep(.08)
            except Exception:break
        client.close();save()


if __name__=='__main__':main()
