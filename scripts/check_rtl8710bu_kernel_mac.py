#!/usr/bin/env python3
"""WDG-protected CPU reference with rtl8xxxu still bound, followed by recovery.

The initial device is never claimed or detached. The only writes are bounded
temporary RAM, its IRQ callback, and the reviewed watchdog probe. No Wi-Fi
configuration, SPI Flash, eFuse, or USB input writes are implemented.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import struct
import time
import usb.util

from check_rtl8710bu_watchdog import (WatchdogReceiver, port_identity, original_identity,
    recover_after_reset, enter_recovered_receiver, restore_abi_scratch, WDT)
from probe_rtl8710bu_ram import SCRATCH, SCRATCH_BYTES, CALLBACK, ORIGINAL
from rtl8710bu_usb_context import FreshUsbContext

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/'research/realtek-usb-wifi/boot-storage/deep-pass/kernel-mac-probe'
PIN='07e32cb0f12448502820d73e5fd82efe0b42d97d8379bfdb75e96414d95978dd'
OP=0x4b4d0001
FIELDS='magic operation ipsr callback phase error watchdog_before watchdog_after mac_cr mac_rcr firmware result reserved0 reserved1 reserved2 reserved3'.split()

def bound_driver():
    path=Path('/sys/bus/usb/devices/1-5:1.0/driver')
    return path.resolve().name if path.exists() else None

class BoundReceiver(WatchdogReceiver):
    """Borrow device-recipient EP0 while preserving the original kernel owner."""
    def __enter__(self):
        try:
            self.lock=open('/tmp/hy2-rtl8710bu-1-5.lock','a')
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            identity=port_identity()
            if not identity or (identity['vid'],identity['pid'])!=('0bda','b711'):
                raise RuntimeError('Expected native receiver on fixed port')
            if bound_driver()!='rtl8xxxu': raise RuntimeError('Reference requires bound rtl8xxxu')
            context=FreshUsbContext(); context.__enter__(); self.owned_context=context
            self.dev=context.find_pinned(identity)
            if self.dev is None: raise RuntimeError('Pinned bound device is unavailable')
            if not self.dev.is_kernel_driver_active(0): raise RuntimeError('Kernel owner is absent')
            # No detach_kernel_driver / claim_interface / configuration change.
            if self.read_mem32(0xe000ed00)!=0x410fc241 or self.read_mem32(0x400001f0)!=0x41000280:
                raise RuntimeError('Unexpected CPU or silicon')
            return self
        except BaseException:
            self.close(); raise

    def setup(self,register,value):
        if register==0x80f8 and value==OP:
            sent=self.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)
            self.controls+=1
            if sent!=4: raise RuntimeError('Truncated fixed probe operation')
        else: super().setup(register,value)

    def fire(self):
        self.setup(0x80f8,OP); self.setup(0x806c,0x87000000)
        return self.wait()

    def mac_usb_reference(self):
        values={}
        for address in (0x90,0x100,0x608):
            wire=address|0x8000 if address<0x100 else address
            data=bytes(self.dev.ctrl_transfer(0xc0,5,wire,0,4,timeout=1000))
            self.controls+=1
            if len(data)!=4: raise RuntimeError('Truncated raw MAC reference')
            values[hex(address)]=hex(int.from_bytes(data,'little'))
        return values

def load_build(path):
    manifest=json.loads((path/'manifest.json').read_text())
    report=json.loads((path/'emulation.json').read_text())
    data=(path/'kernel_mac_probe.bin').read_bytes()
    witness=int(manifest['witness'],0)
    if (hashlib.sha256(data).hexdigest()!=PIN or manifest['sha256']!=PIN or
        len(data)!=352 or int(manifest['entry'],0)!=SCRATCH|1 or
        int(manifest['payload_address'],0)!=SCRATCH or witness!=SCRATCH+0x120 or
        report.get('payload_sha256')!=PIN or report.get('cases_passed')!=8 or
        report.get('actual_rom_and_oem_instructions_executed') is not True or
        report.get('mac_write') is not False or report.get('nvm_write') is not False):
        raise RuntimeError('Exact reviewed build/model identity required')
    return data,witness

def decode(data):
    w=dict(zip(FIELDS,struct.unpack('<16I',data)))
    if (w['magic'],w['operation'],w['ipsr'],w['callback'],w['phase'],w['error'],w['result'])!=(
        0x31504d4b,OP,56,ORIGINAL,5,0,0x31524d4b) or w['watchdog_after']&~0x81000000!=0x56a500a0:
        raise RuntimeError('Probe witness did not complete with the reviewed WDG')
    return w

def known_residue(current,payload,original,witness):
    at=witness-SCRATCH
    return (len(current)==SCRATCH_BYTES and current[:at]==payload[:at] and
            current[at+64:len(payload)]==payload[at+64:] and
            current[len(payload):]==original[len(payload):])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,default=BUILD);p.add_argument('--run',action='store_true')
    args=p.parse_args()
    if not args.run: p.error('Explicit --run is required')
    payload,witness=load_build(args.build)
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-kernel-bound-CPU-MAC');out.mkdir(parents=True)
    result={'started_utc':stamp,'result':'in_progress','payload_sha256':PIN,'cleanup_errors':[],
            'enumeration_events':[],'expected_disconnect_errors':[],
            'initial_kernel_detach_attempted':False,'initial_interface_claim_attempted':False,
            'nvm_write_attempted':False,'efuse_write_attempted':False,'input_samples_sent':False,
            'ram_write_attempted':False,'firmware_uploaded_after_reset':False}
    def save():
        (out/'result.json').write_text(json.dumps({k:v for k,v in result.items() if not k.startswith('_')},indent=2)+'\n')
    print('Evidence:',out,flush=True);save()
    dev=None;backup=None;touched=False;triggered=False
    try:
        dev=BoundReceiver();dev.__enter__()
        initial=port_identity();result['initial_usb']=initial
        result['initial'],marker=original_identity(dev,out)
        if dev.read_mem32(WDT)!=1: raise RuntimeError('Watchdog baseline must be disabled1')
        result['usb_MAC_before']=dev.mac_usb_reference()
        if int(result['usb_MAC_before']['0x90'],0)&0xc6!=0xc6:
            raise RuntimeError('Kernel reference firmware is not ready')
        backup=dev.read(SCRATCH,SCRATCH_BYTES)
        if dev.read(SCRATCH,SCRATCH_BYTES)!=backup: raise RuntimeError('Scratch double-read mismatch')
        (out/'scratch-before.private.bin').write_bytes(backup)
        result['scratch_backup_sha256']=hashlib.sha256(backup).hexdigest()
        touched=True; result['ram_write_attempted']=True; save()
        dev.write_ram(SCRATCH,payload)
        if dev.read(SCRATCH,len(payload))!=payload: raise RuntimeError('Probe upload readback mismatch')
        if (dev.read_mem32(CALLBACK)!=ORIGINAL or dev.read_mem32(0x1000b508)>=SCRATCH or
            dev.read_mem32(WDT)!=1 or bound_driver()!='rtl8xxxu' or not dev.dev.is_kernel_driver_active(0)):
            raise RuntimeError('Kernel/heap/callback/WDG changed before trigger')
        result['kernel_driver_at_trigger']=bound_driver()
        dev.write_ram32(CALLBACK,SCRATCH|1)
        result['_reset_monotonic']=time.monotonic();triggered=True;save()
        try:
            returned=dev.fire()
            data=dev.read(witness,64);(out/'witness-live.private.bin').write_bytes(data)
            w=decode(data)
            if returned!=w['result']: raise RuntimeError('Bridge reply/witness disagreement')
            result['CPU_MAC']={k:hex(v) for k,v in w.items()}
            result['usb_MAC_after']=dev.mac_usb_reference()
            result['kernel_driver_after_probe']=bound_driver()
            save(); print(json.dumps({'CPU_MAC':result['CPU_MAC'],'USB_MAC':result['usb_MAC_after']}),flush=True)
        except Exception as error:
            result['probe_error']=str(error);save()
        # Do not restore or stop a live diagnostic; let its fixed WDG expire.
        recovered=recover_after_reset(dev,initial,result['_reset_monotonic']+45,result,save)
        result['recovered_usb']=recovered
        fresh=enter_recovered_receiver(time.monotonic()+15,result,save)
        try:
            result['recovered'],after_marker=original_identity(fresh,out,True)
            if after_marker!=marker: raise RuntimeError('Successful Flash marker changed')
            current=fresh.read(SCRATCH,SCRATCH_BYTES)
            (out/'scratch-after-reset.private.bin').write_bytes(current)
            if not known_residue(current,payload,backup,witness):
                raise RuntimeError('Unknown scratch state after reset; preserved without overwrite')
            residue=current[witness-SCRATCH:witness-SCRATCH+64]
            result['post_reset_witness']={k:hex(v) for k,v in zip(FIELDS,struct.unpack('<16I',residue))}
            restore_abi_scratch(fresh,backup,result)
            result['flash_marker_preserved']=True
            result['result']='kernel_bound_CPU_MAC_reference_and_recovery_verified' if 'CPU_MAC' in result else 'probe_incomplete_original_recovered'
        finally:
            fresh.close();result['cleanup_errors'].extend(fresh.cleanup_errors)
    except Exception as error:
        result['result']='failed';result['error']=str(error)
    finally:
        if dev is not None:
            if touched and not triggered and backup is not None:
                try: restore_abi_scratch(dev,backup,result)
                except Exception as error:result['cleanup_errors'].append(str(error))
            dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if result['cleanup_errors']: result['result']='recovery_required'
        result['final_driver']=bound_driver();save()
        print(json.dumps({k:v for k,v in result.items() if not k.startswith('_')},indent=2),flush=True)
    return 0 if result['result']=='kernel_bound_CPU_MAC_reference_and_recovery_verified' else 1

if __name__=='__main__': raise SystemExit(main())
