#!/usr/bin/env python3
"""Observe a user replug and verify the next durable boot over authenticated LAN.

No firmware upload, USB reset, MCE initialization or input command exists here.
USB observation is sysfs only; moving the card to another computer is supported.
Actual physical power removal is confirmed separately by the user.
"""
import argparse
from datetime import datetime,timezone
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import struct
import sys
import time
import run_autostart_trial as admission
from network_trial import load_provision
from run_config_provision import config_image
sys.path.insert(0,str(admission.ROOT/'firmware/rtl8710bu-wifi-hid/tools'))
from rwkctl import Client,STATUS
def running_next_boot(proof_file,proof,image,blob,running_file):
    live=json.loads(running_file.read_text());boot=proof['durable_boot_number'];current=live.get('current_authenticated_durable_boot')
    if (live.get('result')!='installed_owner_running_authenticated_LAN_stable' or
        Path(live.get('baseline_proof','')).resolve()!=proof_file.resolve()or
        live.get('parent_sha256')!=proof.get('parent_sha256')or live.get('candidate_sha256')!=proof.get('candidate_sha256')or
        live.get('last_full_array_verified_boot')!=boot or live.get('last_full_array_sha256')!=hashlib.sha256(image).hexdigest()or
        live.get('cleanup_errors')or live.get('stable_seconds',0)<30 or not live.get('device_left_running')or
        not all(live.get(k)is False for k in('host_Flash_programmed','host_Flash_erased','business_firmware_uploaded','USB_reset_sent','input_sent'))or
        not isinstance(current,int)or not boot<current<=min(boot+3,495)):
        raise RuntimeError('Completed same-image authenticated running receipt required')
    expected=admission.committed_array(image,blob,current,int(proof['selector_after'],16),base_boot=boot)
    if live.get('expected_current_array_sha256')!=hashlib.sha256(expected).hexdigest():raise RuntimeError('Running boot lineage differs')
    return current+1
def inputs(proof_file,private_file,running_file=None):
    proof=json.loads(proof_file.read_text());blob=load_provision(private_file)
    allowed=(admission.PASS,'autonomous_trial_failed_original_and_all_reserved_RAM_recovered')if running_file else(admission.PASS,)
    if (proof.get('result')not in allowed or not proof.get('full_array_verified') or
        not proof.get('high_and_reset_scratch_restored_verified') or not proof.get('scan_work_restored_verified') or
        proof.get('cleanup_errors') or proof.get('host_USB_reset_attempted') or proof.get('business_firmware_uploaded') or
        (running_file is None and not proof.get('bulk',{}).get('continuous_runtime_verified'))):
        raise RuntimeError('Completed autonomous Flash/USB/LAN/full recovery acceptance required')
    image=(proof_file.parent/'full-array-after.private.bin').read_bytes();boot=proof.get('durable_boot_number')
    if not isinstance(boot,int)or not 1<=boot<496 or len(image)!=0x200000 or hashlib.sha256(image).hexdigest()!=proof.get('final_array_sha256'):
        raise RuntimeError('Actual last full-array and boot lineage required')
    if image[0x1dd000:0x1de000]!=config_image(blob):raise RuntimeError('Same committed private key/config required')
    for count in range(1,boot+1):
        at=0x1e0000+(count-1)*256
        if image[at:at+256]!=admission.owner.record(count,blob[48:64])+b'\xff'*244:raise RuntimeError('Prior durable journal differs')
    next_boot=running_next_boot(proof_file,proof,image,blob,running_file)if running_file else boot+1
    return proof,blob,next_boot
def matched_session(key,tag,boot,nonce,first=1,last=64):
    for session in range(first,last+1):
        expected=hmac.new(key,b'RWK1/HELLO/nonce-counter/v1'+tag+struct.pack('>QQ',boot,session),hashlib.sha256).digest()[:16]
        if hmac.compare_digest(nonce,expected):return session
    raise RuntimeError('Authenticated nonce does not match the next durable device boot')
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true');p.add_argument('--proof',type=Path,required=True)
    p.add_argument('--provision-file',type=Path,required=True);p.add_argument('--running-proof',type=Path)
    p.add_argument('--host');p.add_argument('--timeout-seconds',type=float,default=1800);a=p.parse_args()
    if not a.run:p.error('Explicit --run required for this finite read-only replug observation')
    if not 60<=a.timeout_seconds<=14400:p.error('Finite observation window must be60..14400seconds')
    proof,blob,boot=inputs(a.proof,a.provision_file,a.running_proof)
    host=a.host or proof['bulk']['network']['health']['ip'];ip=ipaddress.ip_address(host)
    if not ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified:raise RuntimeError('Expected home LAN address')
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=admission.ROOT/'research/realtek-usb-wifi/live'/(stamp+'-autonomous-replug');out.mkdir(parents=True)
    started=time.monotonic();initial=admission.old.port_identity();last=initial;missing=None
    j={'result':'waiting_for_user_replug','started_utc':stamp,'source_proof':str(a.proof),
        'source_running_proof':str(a.running_proof)if a.running_proof else None,'expected_durable_boot':boot,
        'initial_usb':initial,'USB_events':[],'LAN_status_samples':[],'host':host,'input_sent':False,
        'firmware_uploaded':False,'USB_reset_sent':False,'manual_MCE_init_sent':False,'physical_power_cycle_user_confirmed':False}
    def save():(out/'result.json').write_text(json.dumps(j,indent=2)+'\n')
    print('Evidence:',out,flush=True);save();client=None;stable=None;last_hello=0;session=0
    try:
        while time.monotonic()-started<a.timeout_seconds:
            now=admission.old.port_identity();elapsed=round(time.monotonic()-started,3)
            if now!=last:
                j['USB_events'].append({'seconds':elapsed,'identity':now});last=now
                if now is None:missing=time.monotonic();j['original_port_removal_observed']=True
                elif missing is not None:j['original_port_missing_seconds']=round(time.monotonic()-missing,3)
                save()
            if not j.get('original_port_removal_observed'):
                time.sleep(.1);continue
            try:
                if client is None:
                    client=Client(host,struct.unpack_from('<H',blob,14)[0],blob[16:48],timeout=.25);client.hello()
                    session=matched_session(blob[16:48],blob[48:64],boot,client.nonce);last_hello=time.monotonic()
                    stable=last_hello;j['result']='next_boot_authenticated_verifying30s';j['server_nonce_matches_next_durable_boot']=True
                elif time.monotonic()-last_hello>=20:
                    client.hello();session=matched_session(blob[16:48],blob[48:64],boot,client.nonce,session+1,session+32);last_hello=time.monotonic()
                reply=client.command(STATUS)
                if reply['status'] or reply['held']or not reply['active']:raise RuntimeError('Next-boot status failed or input held')
                j['LAN_status_samples'].append({'seconds':elapsed,'status':reply['status'],'active':reply['active'],'held':reply['held'],'session':session});save()
                if time.monotonic()-stable>=30:
                    j.update(result='replug_next_durable_boot_and30s_authenticated_LAN_verified',new_durable_boot=boot,
                        original_port_returned=now is not None,final_usb=now,stable_seconds=round(time.monotonic()-stable,3))
                    break
            except (TimeoutError,OSError,RuntimeError)as error:
                j['last_check_error']=type(error).__name__+': '+str(error)
                if client is not None:client.close();client=None
                stable=None;save()
            time.sleep(1)
        else:j['result']='observation_deadline_no_completed_replug_acceptance'
    finally:
        if client is not None:client.close()
        save();print(json.dumps(j,indent=2),flush=True)
    return 0 if j['result']=='replug_next_durable_boot_and30s_authenticated_LAN_verified'else 1
if __name__=='__main__':raise SystemExit(main())
