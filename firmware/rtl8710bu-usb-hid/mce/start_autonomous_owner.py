#!/usr/bin/env python3
"""Start the installed owner, exercise authenticated LAN, and leave it running.

The original kernel MCE driver retains the USB interface. No bulk diagnostics,
input reports, business firmware upload, USB reset or host Flash writes occur.
Only the previously verified watchdog trigger is temporarily placed in RAM.
"""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time
import run_autostart_trial as boot
import watch_autonomous_replug as nonce
import install_rtl8710bu_owner_vfs_storage as release
from rwkctl import Client,STATUS,frame
from owner_lan_trial import CaptureClient

PASS='installed_owner_running_authenticated_LAN_stable'

def require_success(proof_file,pin,candidate):
    value=json.loads(proof_file.read_text())
    if (value.get('result')!=boot.PASS or value.get('parent_sha256')!=pin or
        value.get('candidate_sha256')!=candidate or value.get('cleanup_errors')or
        not all(value.get(k)for k in('full_array_verified','scan_work_restored_verified','high_and_reset_scratch_restored_verified'))):
        raise RuntimeError('Same-image complete autonomous acceptance required')
    return value

def checked_prefix(dev,expected):
    # Same USB node and just-completed full-array proof admit a bounded reread.
    # Include Boot/App/selector, parent, credentials and the entire journal.
    for start,end in((0,0x10000),(0x1c0000,0x1c8000),(0x1dd000,0x1de000),(0x1e0000,0x1ff000)):
        if dev.read(0x08000000+start,end-start)!=expected[start:end]:
            raise RuntimeError('Installed boot/config/journal changed since full-array recovery')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true')
    for name in('storage-proof','prior-trial','successful-proof','provision-file'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--seconds',type=int,default=600);p.add_argument('--release',choices=('vfs18','wake19','neutral20','retry21','channel22'),default='vfs18');a=p.parse_args()
    if not a.run:p.error('Explicit --run required')
    if not 30<=a.seconds<=1800:p.error('Finite status-only observation must be30..1800seconds')
    selected_release=release
    if a.release=='wake19':
        import install_rtl8710bu_owner_wake_storage as selected_release
    elif a.release=='neutral20':
        import install_rtl8710bu_owner_neutral_storage as selected_release
    elif a.release=='retry21':
        import install_rtl8710bu_owner_retry_storage as selected_release
    elif a.release=='channel22':
        import install_rtl8710bu_owner_channel_storage as selected_release
    success=require_success(a.successful_proof,selected_release.PARENT_SHA,selected_release.CANDIDATE_SHA)
    expected,blob,meta,payload,trigger,witness,layout=boot.inputs(a.storage_proof,a.provision_file,selected_release,a.prior_trial)
    previous=json.loads(a.prior_trial.read_text());base=boot.durable_count(expected,blob)
    if base>=496:raise RuntimeError('Boot journal exhausted')
    if boot.old.port_identity()!=previous.get('recovered_usb'):raise RuntimeError('Native node changed since recovered baseline')
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=boot.ROOT/'research/realtek-usb-wifi/live'/(stamp+'-autonomous-service');out.mkdir(parents=True)
    j={'result':'in_progress','started_utc':stamp,'baseline_proof':str(a.prior_trial),'successful_proof':str(a.successful_proof),
        'last_full_array_verified_boot':base,'last_full_array_sha256':boot.old.digest(expected),'parent_sha256':selected_release.PARENT_SHA,
        'candidate_sha256':selected_release.CANDIDATE_SHA,'host_Flash_programmed':False,'host_Flash_erased':False,
        'business_firmware_uploaded':False,'USB_reset_sent':False,'USB_bulk_commands_sent':False,'input_sent':False,
        'kernel_MCE_driver_kept_attached':True,'samples':[],'events':[],'cleanup_errors':[],
        'initial_usb':previous['recovered_usb'],'expected_disconnect_errors':[]}
    def save():boot.durable_json(out/'result.json',j)
    def phase(value):j['phase']=value;save();print(value,flush=True)
    dev=None;scratch=None;armed=False;fired=False;client=None
    print('Evidence:',out,flush=True);save()
    try:
        phase('native_same_image_preflight');dev=boot.open_native()
        j['initial'],marker=boot.old.original_state(dev,out,'initial');checked_prefix(dev,expected)
        state=boot.decode_boot_state(dev.read(0x10031f80,32),3)
        if state['failures']or state['maintenance']or dev.read_mem32(0x1000b508)>=boot.old.SCAN_WORK:raise RuntimeError('Native startup guard or heap differs')
        scratch=dev.read(boot.watchdog.SCRATCH,boot.watchdog.SCRATCH_BYTES)
        if dev.read(boot.watchdog.SCRATCH,boot.watchdog.SCRATCH_BYTES)!=scratch:raise RuntimeError('Reset scratch not stable')
        (out/'reset-trigger-scratch-before.private.bin').write_bytes(scratch)
        phase('known_watchdog_trigger_only');armed=True;dev.write_ram(boot.watchdog.SCRATCH,trigger)
        if dev.read(boot.watchdog.SCRATCH,len(trigger))!=trigger:raise RuntimeError('Reset trigger readback differs')
        dev.write_ram32(boot.old.CALLBACK,boot.watchdog.SCRATCH|1);fired=True
        try:dev.fire(boot.watchdog.RESET)
        except Exception as e:j['expected_reset_return_error']=type(e).__name__
        boot.old.close_old(dev,j);dev=None
        phase('kernel_owned_USB_and_authenticated_LAN');started=time.monotonic();last=None;until=started+75
        host=success['bulk']['network']['health']['ip'];port=struct.unpack_from('<H',blob,14)[0]
        actual=None;session=None
        while time.monotonic()<until:
            identity=boot.old.port_identity()
            if identity!=last:j['events'].append({'seconds':round(time.monotonic()-started,3),'USB':identity});last=identity;save()
            if not identity or(identity['vid'],identity['pid'])!=('1784','0008'):time.sleep(.1);continue
            candidate=CaptureClient(host,port,blob[16:48],timeout=.3)
            try:
                candidate.hello()
                for number in range(base+1,min(base+3,496)+1):
                    try:session=nonce.matched_session(blob[16:48],blob[48:64],number,candidate.nonce);actual=number;break
                    except RuntimeError:pass
                if actual is None:raise RuntimeError('Fresh boot nonce does not match admitted journal')
                client=candidate;break
            except (TimeoutError,OSError):candidate.close();time.sleep(.2)
            except Exception:candidate.close();raise
        if client is None:raise RuntimeError('Installed owner did not become authenticated on LAN')
        j.update(current_authenticated_durable_boot=actual,initial_session=session,initial_USB=identity)
        driver=Path('/sys/bus/usb/devices/1-5:1.0/driver')
        j['bound_USB_driver']=driver.resolve().name if driver.exists()else None
        if j['bound_USB_driver']!='mceusb':raise RuntimeError('Native MCE kernel consumer did not bind')
        j['expected_current_array_sha256']=boot.old.digest(boot.committed_array(expected,blob,actual,selected_release.ACTIVE_SELECTOR,base_boot=base))
        if meta.get('sie64_wake_probe'):
            node=Path('/sys/bus/usb/devices/1-5')
            j['remote_wake_attributes_sysfs']=(node/'bmAttributes').read_text().strip()
            if j['remote_wake_attributes_sysfs'].lower()!='a0':raise RuntimeError('Installed autonomous wake image did not expose attributesA0')
        # Exercise the rejection path without ever requesting an input report.
        bad=frame(1,b'negative-test-01',1)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM)as invalid:
            invalid.connect((host,port));invalid.settimeout(.2)
            for _ in range(100):invalid.send(bad)
            try:invalid.recv(89);raise RuntimeError('Unauthenticated request received a reply')
            except socket.timeout:j['invalid_HMAC100_no_reply']=True
        reply=client.command(STATUS)
        if reply['status']or not reply['active']or reply['held']:raise RuntimeError('Initial status unhealthy')
        request,answer=client.last_request,client.last_reply
        for _ in range(100):
            if bytes(client.exchange(bytearray(request),client.mac_key,0x85))!=answer:raise RuntimeError('Repeated status response changed')
        j['identical_STATUS100_retries_ACKed']=True
        phase('continuous_status_only_service');steady=time.monotonic();last_hello=steady
        while time.monotonic()-steady<a.seconds:
            if boot.old.port_identity()!=identity:raise RuntimeError('USB owner changed during continuous service')
            if time.monotonic()-last_hello>=20:
                client.hello();session=nonce.matched_session(blob[16:48],blob[48:64],actual,client.nonce,session+1,session+32);last_hello=time.monotonic()
            reply=client.command(STATUS)
            if reply['status']or not reply['active']or reply['held']:raise RuntimeError('Authenticated owner status unhealthy')
            j['samples'].append({'seconds':round(time.monotonic()-steady,3),'session':session,'status':reply['status'],'held':reply['held'],
                'clock':client.last_clock_sample.copy()})
            save();time.sleep(min(1,max(0,a.seconds-(time.monotonic()-steady))))
        j.update(result=PASS,stable_seconds=round(time.monotonic()-steady,3),final_session=session,device_left_running=True,
            final_USB=boot.old.port_identity(),last_full_array_verified_boot=base)
    except Exception as e:j.update(result='failed_preserve_installed_owner',error=type(e).__name__+': '+str(e))
    finally:
        if client is not None:client.close()
        if dev is not None:
            if armed and not fired and scratch is not None:
                try:
                    if dev.read_mem32(boot.old.CALLBACK)==boot.watchdog.SCRATCH|1:dev.write_ram32(boot.old.CALLBACK,boot.old.OEM)
                    dev.write_ram(boot.watchdog.SCRATCH,scratch)
                    j['pretrigger_scratch_restored']=dev.read(boot.watchdog.SCRATCH,len(scratch))==scratch
                except Exception as e:j['cleanup_errors'].append(str(e))
            dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        save();print(json.dumps(j,indent=2),flush=True)
    return 0 if j['result']==PASS else 1
if __name__=='__main__':raise SystemExit(main())
