#!/usr/bin/env python3
"""Run the reviewed temporary watchdog ABI/reset probe on fixed USB port1-5.

No Flash/eFuse programming or firmware installation exists here. Reset mode
requires a successful same-payload hardware ABI log. Physical unplug is never
requested. The only target RAM writes are the reviewed 1KiB scratch and exact
IRQ40 callback slot; target WDG writes are performed by the reviewed probe.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import time

import usb.core
import usb.util

from inspect_realtek_cdrom import DriverCD
from probe_rtl8710bu_ram import DiagnosticReceiver, APP_SHA, CALLBACK, ORIGINAL, SCRATCH, SCRATCH_BYTES, TEXT_BYTES
from rtl8710bu_transport import Receiver
from rtl8710bu_usb_context import FreshUsbContext

ROOT=Path(__file__).resolve().parents[1]
PORT='1-5'
WDT=0x40002800
PULSE_MASK=(1<<31)|(1<<24)
STABLE_MASK=0xffffffff^PULSE_MASK
SNAPSHOT=0x57440000
ROUNDTRIP=0x57440001
RESET=0x57440002
OPERATIONS=(SNAPSHOT,ROUNDTRIP,RESET)
ABI_PASS='watchdog_rom_abi_and_stop_restore_verified'
RESET_PASS='watchdog_reset_and_original_usb_recovery_verified'
FIELDS='signature operation ipsr callback before after_init after_enable after_disable after_restore expected_enabled result reset_armed'.split()


class WatchdogReceiver(DiagnosticReceiver):
    """Keep the inherited RAM write bounds; extend reads by one WDG register."""
    def __init__(self,backend=None,owned_context=None):
        super().__init__(backend=backend)
        self.owned_context=owned_context
        self.reset_disappearance_observed=False
        self.expected_disconnect_errors=[]

    def __enter__(self):
        answer=super().__enter__()
        if self.owned_context is not None:self.owned_context.own_device(self.dev)
        return answer

    @staticmethod
    def _memory_allowed(address):
        return address==WDT or Receiver._memory_allowed(address)

    def setup(self,register,value):
        if register==0x80F8 and value in OPERATIONS:
            if self.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:
                raise RuntimeError('Truncated reviewed watchdog operation setup')
            self.controls+=1
        else:
            super().setup(register,value)

    def fire(self,operation):
        if operation not in OPERATIONS:
            raise ValueError('Only reviewed watchdog snapshot/roundtrip/reset operations')
        self.setup(0x80F8,operation)
        self.setup(0x806C,0x87000000)
        return self.wait()

    def close(self):
        # Typed ENODEV handling is allowed only after reset-mode sysfs evidence.
        for attr,action in [('claimed',lambda:usb.util.release_interface(self.dev,0)),
                            ('detached',lambda:self.dev.attach_kernel_driver(0))]:
            if getattr(self,attr,False):
                try:action()
                except Exception as error:
                    if self.reset_disappearance_observed and isinstance(error,usb.core.USBError) and error.errno==19:
                        self.expected_disconnect_errors.append({'action':attr,'errno':19,'error':str(error)})
                    else:self.cleanup_errors.append(str(error))
                setattr(self,attr,False)
        if self.dev is not None:
            try:usb.util.dispose_resources(self.dev)
            except Exception as error:
                if self.reset_disappearance_observed and isinstance(error,usb.core.USBError) and error.errno==19:
                    self.expected_disconnect_errors.append({'action':'dispose','errno':19,'error':str(error)})
                else:self.cleanup_errors.append(str(error))
            self.dev=None
        if self.lock is not None:self.lock.close();self.lock=None
        if self.owned_context is not None:
            context=self.owned_context;self.owned_context=None
            try:context.close()
            except Exception as error:self.cleanup_errors.append(str(error))


def port_identity():
    node=Path('/sys/bus/usb/devices')/PORT
    try:
        return {'vid':(node/'idVendor').read_text().strip(),'pid':(node/'idProduct').read_text().strip(),
                'busnum':int((node/'busnum').read_text()),'devnum':int((node/'devnum').read_text())}
    except (FileNotFoundError,NotADirectoryError):
        return None


def load_build(path):
    manifest=json.loads((path/'manifest.json').read_text())
    emulation=json.loads((path/'emulation.json').read_text())
    payload=(path/'wdt_probe.bin').read_bytes()
    digest=hashlib.sha256(payload).hexdigest()
    if (int(manifest['payload_address'],0)!=SCRATCH or int(manifest['entry'],0)!=SCRATCH|1 or
        len(payload)!=manifest['bytes'] or not 0<len(payload)<=SCRATCH_BYTES or len(payload)&3 or digest!=manifest['sha256'] or
        emulation.get('payload_sha256')!=digest or not emulation.get('actual_rom_instructions_executed') or emulation.get('cases_passed',0)<8 or
        emulation.get('nvm_write') is not False or emulation.get('sysclk_or_shcsr_write') is not False):
        raise RuntimeError('Reviewed watchdog build/emulation identity mismatch')
    witness=int(manifest['witness'],0)
    if not SCRATCH<=witness<=SCRATCH+len(payload)-48:
        raise RuntimeError('Witness outside the reviewed payload')
    return manifest,payload,witness


def verify_abi_prerequisite(path,sha256):
    if path is None:raise RuntimeError('Reset mode requires --abi-log from this exact build')
    record=json.loads(path.read_text())
    if (record.get('result')!=ABI_PASS or record.get('payload_sha256')!=sha256 or
        not record.get('scratch_restored_verified') or record.get('cleanup_errors') or record.get('nvm_write_attempted') is not False):
        raise RuntimeError('ABI prerequisite did not pass and clean up with this exact payload')
    ops={int(x['operation'],0):x for x in record.get('operations',[])}
    if set(ops)!={SNAPSHOT,ROUNDTRIP} or not all(x.get('verified') for x in ops.values()):
        raise RuntimeError('ABI prerequisite lacks both verified native operations')
    return record


def validate_witness(operation,value,data):
    values=struct.unpack('<12I',data);w=dict(zip(FIELDS,values))
    if (w['signature'],w['operation'],w['ipsr'],w['callback'])!=(0x31504457,operation,56,ORIGINAL):
        raise RuntimeError('Watchdog signature/op/IPSR/self-restored callback mismatch')
    if value!=w['result']:raise RuntimeError('HOST_DATA differs from watchdog witness')
    if operation==SNAPSHOT:
        if value!=0x30534457 or w['reset_armed']:raise RuntimeError('Snapshot changed watchdog state')
    elif operation==ROUNDTRIP:
        expected=0x56a500a0
        if (value!=0x31524457 or w['expected_enabled']!=expected or w['reset_armed'] or
            w['after_init']&STABLE_MASK != expected&~0x00ff0000 or
            w['after_enable']&STABLE_MASK != expected or
            (w['after_disable']>>16)&255 or
            w['after_restore']&STABLE_MASK != w['before']&STABLE_MASK):
            raise RuntimeError('Actual ROM watchdog arm/stop/restore fields failed ABI checks')
    elif operation==RESET:
        if value!=0x32524457 or w['expected_enabled']!=0x50a5001f or not w['reset_armed'] or w['after_enable']&STABLE_MASK!=0x50a5001f:
            raise RuntimeError('Short-reset operation did not arm the reviewed watchdog')
    return w


def original_identity(dev,out,post_reset=False):
    reference=(ROOT/'research/realtek-usb-wifi/analysis/app_ram.private.bin').read_bytes()
    if hashlib.sha256(reference).hexdigest()!=APP_SHA:raise RuntimeError('Factory app reference changed')
    if dev.read_mem32(CALLBACK)!=ORIGINAL or dev.read_mem32(0x100000E0)!=0xDE4D:
        raise RuntimeError('Original IRQ callback/vector mismatch')
    if dev.read_mem32(0x1000B508)>=SCRATCH:raise RuntimeError('Current libc heap overlaps scratch')
    code=dev.read(0x10005000,TEXT_BYTES)
    if code!=reference[:TEXT_BYTES]:raise RuntimeError('Original immutable RAM code/rodata mismatch')
    if dev.read(0x08008040,len(reference))!=reference:raise RuntimeError('Original Flash app mismatch')
    marker=dev.read(0x081FF000,32)
    return {'callback':hex(ORIGINAL),'vector':'0xde4d','sbrk':hex(dev.read_mem32(0x1000B508)),
            'watchdog':hex(dev.read_mem32(WDT)),'ready_marker_sha256':hashlib.sha256(marker).hexdigest(),
            'post_reset':post_reset},marker


def restore_abi_scratch(dev,original,result):
    callback=dev.read_mem32(CALLBACK)
    if callback==SCRATCH|1:dev.write_ram32(CALLBACK,ORIGINAL)
    elif callback!=ORIGINAL:raise RuntimeError('Unknown callback; refusing unrelated overwrite')
    if (dev.read_mem32(WDT)>>16)&255==0xa5:
        raise RuntimeError('Watchdog still enabled; not writing a 1KiB cleanup through a pending reset')
    dev.write_ram(SCRATCH,original)
    if dev.read(SCRATCH,SCRATCH_BYTES)!=original:raise RuntimeError('Full scratch restore mismatch')
    result['scratch_restored_verified']=True
    result['final_callback']=hex(dev.read_mem32(CALLBACK))


def probe_residue(current,payload,original,witness_address):
    at=witness_address-SCRATCH
    if len(current)!=SCRATCH_BYTES:return False
    if (current[:at]!=payload[:at] or current[at+48:len(payload)]!=payload[at+48:] or
        current[len(payload):]!=original[len(payload):]):return False
    try:w=validate_witness(RESET,0x32524457,current[at:at+48])
    except (ValueError,RuntimeError):return False
    return w['callback']==ORIGINAL


def usb_transport_ready(identity):
    """Read-only readiness check; sysfs can lead usbfs/libusb after a reset."""
    node=Path('/dev/bus/usb')/f"{identity['busnum']:03d}"/f"{identity['devnum']:03d}"
    if not node.exists():return False,'usbfs_node_not_present'
    # Never repeat enumeration on the process-cached default context after a
    # hotplug. Each readiness attempt sees a new independent libusb context.
    with FreshUsbContext(PORT) as context:
        try:device=context.find_pinned(identity)
        except usb.core.USBError as error:
            if error.errno in (2,13,19):return False,'fresh_libusb_open_not_ready_'+str(error.errno)
            raise
        if device is None:return False,'fresh_libusb_not_enumerable'
    return True,None


def known_identity(identity):
    return identity is not None and identity['vid']=='0bda' and identity['pid'] in ('b711','1a2b')


def await_transport(identity,deadline,result,save):
    """Wait only while the same known sysfs identity remains at the pinned port."""
    last_reason=None
    while time.monotonic()<deadline:
        current=port_identity()
        if current is None:return False
        if not known_identity(current):raise RuntimeError('Unrelated USB identity while waiting for transport readiness')
        if current!=identity:return False
        ready,reason=usb_transport_ready(identity)
        if ready:return True
        if reason!=last_reason:
            result.setdefault('transport_readiness_waits',[]).append({'identity':identity,'reason':reason})
            last_reason=reason;save()
        time.sleep(0.05)
    raise TimeoutError('USB node/libusb did not become ready within the reset recovery deadline')


def enter_recovered_receiver(deadline,result,save):
    """Close the narrow find/open race once more before native identity checks."""
    while time.monotonic()<deadline:
        identity=port_identity()
        if identity is None:time.sleep(0.05);continue
        if not known_identity(identity) or identity['pid']!='b711':
            raise RuntimeError('Original b711 mode changed before recovery open')
        if not await_transport(identity,deadline,result,save):continue
        context=FreshUsbContext(PORT);context.__enter__()
        fresh=WatchdogReceiver(backend=context.backend,owned_context=context)
        try:
            fresh.__enter__()
            return fresh
        except RuntimeError as error:
            # __enter__ closes its partially initialized handle itself.
            if str(error)!='Cannot open pinned USB device' or port_identity()!=identity:raise
            result.setdefault('transport_readiness_waits',[]).append({'identity':identity,'reason':'receiver_find_open_race'})
            save();time.sleep(0.05)
    raise TimeoutError('Recovered receiver could not be opened within45s')


def eject_cd_once(cd,identity,deadline,result,save):
    """A personality switch may remove the CD before its CSW can be read.

    Never repeat eject on a transfer error. Accept that error only after the
    same physical port actually becomes a new, known native Wi-Fi node.
    """
    try:
        cd.eject()
    except usb.core.USBError as error:
        if error.errno not in (5,19):raise
        until=min(deadline,time.monotonic()+3)
        while time.monotonic()<until:
            now=port_identity()
            if now is not None:
                if not known_identity(now):
                    raise RuntimeError('Unexpected USB identity after CD eject transfer error')from error
                if (now['pid']=='b711' and now['busnum']==identity['busnum'] and
                    now['devnum']!=identity['devnum']):
                    result['cd_eject_expected_disconnect_error']={'errno':error.errno,'message':str(error),'recovered_identity':now}
                    save();return
            time.sleep(0.05)
        raise


def recover_after_reset(dev,initial,deadline,result,save):
    seen_missing=False;changed=False;last=initial
    while time.monotonic()<deadline:
        now=port_identity()
        if now!=last:
            result['enumeration_events'].append({'elapsed_seconds':round(time.monotonic()-result['_reset_monotonic'],3),'identity':now})
            last=now;save()
        if now is None:seen_missing=True
        elif now['vid']!='0bda' or now['pid'] not in ('b711','1a2b'):
            raise RuntimeError('Pinned USB port acquired an unrelated identity; refusing access')
        elif now['devnum']!=initial['devnum'] or now['busnum']!=initial['busnum'] or seen_missing:
            changed=True;break
        time.sleep(0.05)
    if not changed:raise TimeoutError('No USB disappearance/re-enumeration observed within45s')
    dev.reset_disappearance_observed=True
    dev.close()
    result['expected_disconnect_errors'].extend(dev.expected_disconnect_errors)
    if dev.cleanup_errors:raise RuntimeError('Unexpected old-device cleanup errors after reset')
    result['reset_enumeration_observed']=True;save()
    cd_ejected=False
    while time.monotonic()<deadline:
        now=port_identity()
        if now is None:time.sleep(0.05);continue
        if now['vid']!='0bda':raise RuntimeError('Unexpected new USB vendor after reset')
        if now['pid']=='b711':
            if await_transport(now,deadline,result,save):return now
            continue
        if now['pid']!='1a2b':raise RuntimeError('Unexpected new USB PID after reset')
        if not cd_ejected:
            if deadline-time.monotonic()<7:raise TimeoutError('Insufficient remaining recovery time for standard CD eject')
            if not await_transport(now,deadline,result,save):continue
            context=FreshUsbContext(PORT);context.__enter__()
            try:cd=DriverCD(PORT,backend=context.backend);context.own_device(cd.dev)
            except Exception as error:
                # sysfs and even an earlier libusb open can race one another.
                # Retry this constructor failure only, for the same matching
                # CD identity. Never swallow claim/eject/CSW failures below.
                context.close()
                if not isinstance(error,RuntimeError) or str(error)!='Pinned device is not accessible through USB' or port_identity()!=now:raise
                result.setdefault('transport_readiness_waits',[]).append({'identity':now,'reason':'driver_cd_find_open_race'})
                save();time.sleep(0.05);continue
            try:
                cd.claim();eject_cd_once(cd,now,deadline,result,save);cd_ejected=True
                result['standard_cd_eject_sent']=True
            finally:
                try:
                    errors=cd.close()
                    if errors:raise RuntimeError('CD eject cleanup failed: '+repr(errors))
                finally:context.close()
            save()
        time.sleep(0.05)
    raise TimeoutError('Original Wi-Fi mode did not return within45s reset recovery deadline')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--mode',choices=('abi','reset'),default='abi')
    p.add_argument('--abi-log',type=Path);p.add_argument('--run',action='store_true')
    args=p.parse_args()
    if not args.run:p.error('Explicit --run is required for this authorized volatile watchdog test')
    manifest,payload,witness_address=load_build(args.build)
    if args.mode=='reset':verify_abi_prerequisite(args.abi_log,manifest['sha256'])
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-watchdog-'+args.mode);out.mkdir(parents=True)
    result={'started_utc':stamp,'result':'in_progress','mode':args.mode,'payload_sha256':manifest['sha256'],
            'nvm_write_attempted':False,'efuse_write_attempted':False,'ram_write_attempted':False,
            'operations':[],'cleanup_errors':[],'expected_disconnect_errors':[],'enumeration_events':[],
            'physical_cold_boot_verified':False,'firmware_uploaded_after_reset':False}
    def save():(out/'result.json').write_text(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2)+'\n')
    print('Evidence:',out,flush=True);save()
    dev=None;original_scratch=None;marker_before=None;touched=False;reset_possible=False
    try:
        dev=WatchdogReceiver();dev.__enter__()
        initial=port_identity();result['initial_usb']=initial
        result['initial'],marker_before=original_identity(dev,out)
        if (dev.read_mem32(WDT)>>16)&255==0xa5:raise RuntimeError('A preexisting watchdog owner is active; test refuses takeover')
        original_scratch=dev.read(SCRATCH,SCRATCH_BYTES);(out/'scratch-before.private.bin').write_bytes(original_scratch)
        result['ram_write_attempted']=True;touched=True;save()
        dev.write_ram(SCRATCH,payload)
        if dev.read(SCRATCH,len(payload))!=payload:raise RuntimeError('Watchdog probe upload readback failed')
        for operation in ((SNAPSHOT,ROUNDTRIP) if args.mode=='abi' else (RESET,)):
            if dev.read_mem32(CALLBACK)!=ORIGINAL or dev.read_mem32(0x1000B508)>=SCRATCH:
                raise RuntimeError('Callback/heap changed before arming')
            dev.write_ram(witness_address,bytes(48));dev.write_ram32(CALLBACK,SCRATCH|1)
            result['armed_operation']=hex(operation);save()
            if operation==RESET:
                reset_possible=True;result['reset_trigger_attempted']=True
                result['_reset_monotonic']=time.monotonic()
                result['reset_observation_deadline_seconds']=45
                save()
            try:
                value=dev.fire(operation)
                data=dev.read(witness_address,48);(out/f'witness-{operation:08x}.private.bin').write_bytes(data)
                decoded=validate_witness(operation,value,data)
            except Exception as error:
                if operation!=RESET:raise
                # A short watchdog can reset before the old handle finishes a
                # witness read. Still recover the hardware; retain the missing
                # proof as a failed check, never as a passing reset report.
                result['reset_command_or_witness_error']=str(error);save();break
            op={'operation':hex(operation),'returned_word':hex(value),'witness':{k:hex(v)for k,v in decoded.items()},
                'verified':True,'witness_sha256':hashlib.sha256(data).hexdigest()}
            result['operations'].append(op);save();print(json.dumps(op),flush=True)
            if dev.read_mem32(CALLBACK)!=ORIGINAL:raise RuntimeError('Probe did not leave original callback')
            if operation!=RESET and dev.read_mem32(WDT)&STABLE_MASK!=decoded['before']&STABLE_MASK:
                raise RuntimeError('Watchdog stable control bits not restored')
        if args.mode=='abi':
            restore_abi_scratch(dev,original_scratch,result)
            if dev.read(0x081FF000,32)!=marker_before:raise RuntimeError('Successful Flash marker changed')
            result['flash_marker_preserved']=True;result['result']=ABI_PASS
        else:
            deadline=result['_reset_monotonic']+45
            recovered=recover_after_reset(dev,initial,deadline,result,save)
            result['recovered_usb']=recovered
            fresh=enter_recovered_receiver(deadline,result,save)
            try:
                result['recovered'],marker_after=original_identity(fresh,out,True)
                if marker_after!=marker_before:raise RuntimeError('Successful Flash marker changed across reset')
                result['flash_marker_preserved']=True
                scratch=fresh.read(SCRATCH,SCRATCH_BYTES)
                (out/'scratch-after-reset.private.bin').write_bytes(scratch)
                if probe_residue(scratch,payload,original_scratch,witness_address) and ((fresh.read_mem32(WDT)>>16)&255)!=0xa5:
                    restore_abi_scratch(fresh,original_scratch,result)
                    result['scratch_cleanup']='exact_probe_residue_restored_after_new_boot'
                else:
                    result['scratch_cleanup']='new_boot_state_preserved_no_overwrite'
                    result['scratch_after_reset_sha256']=hashlib.sha256(scratch).hexdigest()
                result['result']=RESET_PASS if not result.get('reset_command_or_witness_error') else 'watchdog_reset_recovered_without_valid_witness'
            finally:
                fresh.close();result['cleanup_errors'].extend(fresh.cleanup_errors)
    except Exception as error:
        result['result']='failed';result['error']=str(error)
    finally:
        if dev is not None:
            if touched and not reset_possible and not result.get('scratch_restored_verified') and original_scratch is not None:
                try:restore_abi_scratch(dev,original_scratch,result)
                except Exception as error:result['cleanup_errors'].append(str(error))
            # In reset mode never issue old-context scratch writes after op02.
            dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
            result['expected_disconnect_errors'].extend(x for x in dev.expected_disconnect_errors if x not in result['expected_disconnect_errors'])
        if result['cleanup_errors']:result['result']='recovery_required'
        driver=Path('/sys/bus/usb/devices/1-5:1.0/driver')
        result['final_driver']=driver.resolve().name if driver.exists() else None
        save();print(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2),flush=True)
    return 0 if result['result'] in (ABI_PASS,RESET_PASS) else 1


if __name__=='__main__':raise SystemExit(main())
