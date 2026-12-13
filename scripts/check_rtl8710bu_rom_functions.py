#!/usr/bin/env python3
"""Run reviewed, short pure-ROM checks; restore temporary scratch/callback."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import struct
from pathlib import Path

from probe_rtl8710bu_ram import (
    DiagnosticReceiver, ROOT, SCRATCH, SCRATCH_BYTES, CALLBACK, ORIGINAL,
    APP_SHA, TEXT_BYTES,
)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--run',action='store_true')
    a=p.parse_args()
    if not a.run:p.error('--run required')
    m=json.loads((a.build/'manifest.json').read_text())
    e=json.loads((a.build/'emulation-result.json').read_text())
    payload=(a.build/'irq_rom_checks.bin').read_bytes()
    if (int(m['address'],0)!=SCRATCH or len(payload)>SCRATCH_BYTES or len(payload)&3
            or hashlib.sha256(payload).hexdigest()!=m['sha256']
            or e['result']!='pass' or e['payload_sha256']!=m['sha256']):
        raise RuntimeError('Probe identity/placement/emulation mismatch')
    witness=int(m['witness'],0)
    if not SCRATCH<=witness<=SCRATCH+SCRATCH_BYTES-212:raise RuntimeError('Witness bounds')
    os.umask(0o077)
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-rom-function-checks');out.mkdir()
    r=dict(started_utc=stamp,result='in_progress',payload_sha256=m['sha256'],
           nvm_write_attempted=False,cleanup_errors=[],
           scope='Pure ROM helper entry/ABI checks only; no WiFi initialization or network connection')
    def save():(out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    dev=None;before=None;touched=False
    print('Evidence:',out,flush=True);save()
    try:
        with DiagnosticReceiver() as dev:
            try:
                if (dev.read_mem32(CALLBACK)!=ORIGINAL or dev.read_mem32(0x100000E0)!=0xDE4D
                        or dev.read_mem32(0x1000B508)>=SCRATCH):raise RuntimeError('Factory handoff preflight')
                factory=(ROOT/'research/realtek-usb-wifi/analysis/app_ram.private.bin').read_bytes()
                if (hashlib.sha256(factory).hexdigest()!=APP_SHA
                        or dev.read(0x10005000,TEXT_BYTES)!=factory[:TEXT_BYTES]):
                    raise RuntimeError('Immutable code identity mismatch')
                before=dev.read(SCRATCH,SCRATCH_BYTES);(out/'scratch-before.private.bin').write_bytes(before)
                touched=True;dev.write_ram(SCRATCH,payload)
                if dev.read(SCRATCH,len(payload))!=payload:raise RuntimeError('Probe readback mismatch')
                dev.write_ram32(CALLBACK,SCRATCH|1)
                if dev.fire(0)!=0x31565249:raise RuntimeError('Probe return marker')
                b=dev.read(witness,212);(out/'witness.private.bin').write_bytes(b)
                h=struct.unpack_from('<8I',b)
                if h[:6]!=(0x31565249,1,9,0x1ff,56,ORIGINAL):raise RuntimeError('Witness header mismatch')
                cases=[]
                for i,reference in enumerate(e['cases']):
                    c=dict(zip(('function','arg0','arg1','expected','actual'),struct.unpack_from('<5I',b,32+i*20)))
                    if c!=reference or c['actual']!=c['expected']:raise RuntimeError('Hardware semantic result differs')
                    cases.append(c)
                r.update(result='nine_pure_ROM_cases_verified_on_hardware',cases=cases,ipsr=h[4])
                print(json.dumps(r,indent=2),flush=True)
            finally:
                if touched:
                    try:
                        c=dev.read_mem32(CALLBACK)
                        if c==SCRATCH|1:dev.write_ram32(CALLBACK,ORIGINAL)
                        elif c!=ORIGINAL:raise RuntimeError('Unknown callback; refusing unrelated overwrite')
                        dev.write_ram(SCRATCH,before)
                        if dev.read(SCRATCH,SCRATCH_BYTES)!=before:raise RuntimeError('Scratch restore mismatch')
                        r['scratch_restored_verified']=True
                        r['callback_restored_verified']=dev.read_mem32(CALLBACK)==ORIGINAL
                        r['vector_preserved']=dev.read_mem32(0x100000E0)==0xDE4D
                    except Exception as error:r['cleanup_errors'].append(str(error))
                save()
    except Exception as error:r.update(result='failed',error=str(error))
    finally:
        if dev:r['cleanup_errors'].extend(dev.cleanup_errors)
        if r['cleanup_errors']:r['result']='recovery_required'
        driver=Path('/sys/bus/usb/devices/1-5:1.0/driver')
        r['final_driver']=driver.resolve().name if driver.exists() else None
        save()
    return 0 if r['result']=='nine_pure_ROM_cases_verified_on_hardware' else 1


if __name__=='__main__':raise SystemExit(main())
