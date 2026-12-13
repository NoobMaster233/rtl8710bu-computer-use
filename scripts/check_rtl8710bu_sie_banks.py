#!/usr/bin/env python3
"""Four fixed byte reads testing the SIE address decoder, with reviewed guard.

The compiled guard catches only its own precise BusFault, temporarily using the
HardFault vector. This cannot time out a bus transaction that never completes.
No unknown SIE register is written, and no nonvolatile operation is issued.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct

from probe_rtl8710bu_ram import (
    DiagnosticReceiver, ROOT, SCRATCH, SCRATCH_BYTES, CALLBACK, ORIGINAL,
    APP_SHA, TEXT_BYTES,
)
from rtl8710bu_transport import Receiver

BYTES=(0x400C0060,0x400C0061,0x400C0160,0x400C0260)
ARCH=(0xE000ED24,0xE000ED28,0xE000ED2C,0xE000ED38,0xE000EF34)


class GuardReceiver(DiagnosticReceiver):
    @staticmethod
    def _memory_allowed(address):
        return address in ARCH or Receiver._memory_allowed(address)

    def guarded_byte(self,address):
        if address not in BYTES:raise ValueError('Not one of the four reviewed SIE byte addresses')
        # Do not widen DiagnosticReceiver.setup() or expose an arbitrary call.
        for register,value in ((0x80F8,address),(0x806C,0x87000000)):
            n=self.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)
            self.controls+=1
            if n!=4:raise RuntimeError('Short guarded-byte selector')
        return self.wait()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--run',action='store_true')
    a=p.parse_args()
    if not a.run:p.error('--run is required')
    m=json.loads((a.build/'manifest.json').read_text())
    e=json.loads((a.build/'emulation-result.json').read_text())
    payload=(a.build/'bank_guard.bin').read_bytes()
    if (int(m['address'],0)!=SCRATCH or len(payload)>SCRATCH_BYTES or len(payload)&3
            or hashlib.sha256(payload).hexdigest()!=m['sha256'] or e['result']!='pass'
            or e['payload_sha256']!=m['sha256']):raise RuntimeError('Reviewed probe identity/placement mismatch')
    witness=int(m['witness'],0)
    if not SCRATCH<=witness<=SCRATCH+SCRATCH_BYTES-128:raise RuntimeError('Witness bounds')
    os.umask(0o077)
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-guarded-sie-banks');out.mkdir()
    r=dict(started_utc=stamp,result='in_progress',payload_sha256=m['sha256'],
           nvm_write_attempted=False,sie_register_write_attempted=False,
           probes=[],cleanup_errors=[],
           scope='Address-width/alias sample at four fixed bytes; not a full SIE bank/descriptor scan')
    def save():(out/'result.json').write_text(json.dumps(r,indent=2)+'\n')
    dev=None;before=None;touched=False
    print('Evidence:',out,flush=True);save()
    try:
        with GuardReceiver() as dev:
            try:
                initial={hex(x):hex(dev.read_mem32(x)) for x in (*ARCH,0x1000000C,0x10000014,0x100001A0,0x100000E0,0x1000B508)}
                r['initial']=initial
                if (int(initial['0x1000000c'],0)!=0x119 or int(initial['0x10000014'],0)!=0
                        or int(initial['0x100001a0'],0)!=ORIGINAL
                        or int(initial['0x100000e0'],0)!=0xDE4D
                        or int(initial['0x1000b508'],0)>=SCRATCH
                        or int(initial['0xe000ed24'],0)&0x2700B
                        or int(initial['0xe000ed28'],0) or int(initial['0xe000ed2c'],0)):
                    raise RuntimeError('Fault/vector/heap architectural preflight rejected')
                factory=(ROOT/'research/realtek-usb-wifi/analysis/app_ram.private.bin').read_bytes()
                if (hashlib.sha256(factory).hexdigest()!=APP_SHA
                        or dev.read(0x10005000,TEXT_BYTES)!=factory[:TEXT_BYTES]):
                    raise RuntimeError('Immutable OEM code identity mismatch')
                before=dev.read(SCRATCH,SCRATCH_BYTES);(out/'scratch-before.private.bin').write_bytes(before)
                for address in BYTES:
                    if (dev.read_mem32(CALLBACK)!=ORIGINAL or dev.read_mem32(0x1000000C)!=0x119
                            or dev.read_mem32(0x1000B508)>=SCRATCH):raise RuntimeError('State changed before arm')
                    touched=True;dev.write_ram(SCRATCH,payload)
                    if dev.read(SCRATCH,len(payload))!=payload:raise RuntimeError('Guard readback mismatch')
                    dev.write_ram32(CALLBACK,SCRATCH|1)
                    if dev.guarded_byte(address)!=0x31474642:raise RuntimeError('Guard return signature')
                    b=dev.read(witness,128);(out/f'witness-{address:08x}.private.bin').write_bytes(b)
                    h=struct.unpack('<32I',b)
                    if (h[:3]!=(0x31474642,1,address) or h[5]!=56 or h[6]!=ORIGINAL
                            or h[7]!=h[8] or h[9]!=h[10] or h[11]!=h[12]
                            or h[13]!=h[14] or h[15]!=h[16] or h[18]!=h[19]
                            or h[20]!=0 or dev.read_mem32(0x1000000C)!=0x119):
                        raise RuntimeError('Guard context or restoration witness mismatch')
                    item=dict(address=hex(address),value=hex(h[3]),status=h[4],
                              faulted=bool(h[21]),fault_exc_return=hex(h[22]),
                              fault_pc=hex(h[23]),fault_cfsr=hex(h[24]),
                              fault_hfsr=hex(h[25]),fault_bfar=hex(h[26]),
                              architectural_state_restored=True)
                    r['probes'].append(item);save();print(json.dumps(item),flush=True)
                    if h[4]!=1:
                        r['result']='probe_stopped_after_refusal_or_precise_fault'
                        break
                else:
                    values={int(x['address'],0):int(x['value'],0) for x in r['probes']}
                    if values[0x400C0060]!=0xDA or values[0x400C0061]!=0x0B:
                        raise RuntimeError('Known VID byte controls mismatch')
                    r['sampled_pages_alias_same_vid_byte']=values[0x400C0060]==values[0x400C0160]==values[0x400C0260]
                    r['result']='guarded_address_width_sample_complete'
            finally:
                if touched:
                    try:
                        if dev.read_mem32(0x1000000C)!=0x119:
                            raise RuntimeError('HardFault vector not restored; keeping scratch for recovery')
                        c=dev.read_mem32(CALLBACK)
                        if c==SCRATCH|1:dev.write_ram32(CALLBACK,ORIGINAL)
                        elif c!=ORIGINAL:raise RuntimeError('Unknown callback; refusing overwrite')
                        dev.write_ram(SCRATCH,before)
                        if dev.read(SCRATCH,SCRATCH_BYTES)!=before:raise RuntimeError('Scratch restore mismatch')
                        r['scratch_restored_verified']=True
                        r['final_hardfault']=hex(dev.read_mem32(0x1000000C))
                        r['final_callback']=hex(dev.read_mem32(CALLBACK))
                    except Exception as error:r['cleanup_errors'].append(str(error))
                save()
    except Exception as error:r.update(result='failed',error=str(error))
    finally:
        if dev:r['cleanup_errors'].extend(dev.cleanup_errors)
        if r['cleanup_errors']:r['result']='recovery_required'
        driver=Path('/sys/bus/usb/devices/1-5:1.0/driver')
        r['final_driver']=driver.resolve().name if driver.exists() else None
        save()
    return 0 if r['result'] in ('guarded_address_width_sample_complete','probe_stopped_after_refusal_or_precise_fault') else 1


if __name__=='__main__':raise SystemExit(main())
