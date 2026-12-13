#!/usr/bin/env python3
"""Read a freshly restarted v21 card into a complete active-image baseline.

Authenticated STATUS, typed USB diagnostics, one DONE, then full Flash read.
No Flash PROGRAM/erase, firmware upload, USB reset or input command.
"""
import argparse
from datetime import datetime,timezone
import fcntl
import json
import os
from pathlib import Path
import struct
import time
import check_rtl8710bu_owner_wake_baseline as old

ROOT=old.ROOT
SOURCE=ROOT/'research/realtek-usb-wifi/live/20261213T175328901773Z-owner-neutral-retry-storage'
SOURCE_SHA='35800fed3e4cf3dfbb5bb1ec3cf72793de8e183971929b795956706eb69a1a82'
PARENT_SHA='024b7aee90ad8da7adf3c18549b844fcb22b34309f86eac1380368ded8e7415c'
CANDIDATE_SHA='2b979c8f832f30e91f7363d77c06b260f3b3096a4bd32e35bfeb3b648554c99c'
PASS='v21_fresh_active_readonly_full_baseline_verified'
SCHEMA='RWK_OWNER_ACTIVE_BASELINE_1'
CONFIG='09022000010100a0fa0904000002ffffff020705820200020007050302000200'


def source():
    proof=json.loads((SOURCE/'result.json').read_text())
    image=(SOURCE/'full-array-after.private.bin').read_bytes()
    if (proof.get('result')!='owner_neutral_retry_stored_selector_F000' or not proof.get('full_array_verified') or
        proof.get('cleanup_errors') or proof.get('storage_boot')!=39 or
        proof.get('final_array_sha256')!=SOURCE_SHA or old.boot.old.digest(image)!=SOURCE_SHA or
        proof.get('parent_sha256')!=PARENT_SHA or proof.get('candidate_sha256')!=CANDIDATE_SHA):
        raise RuntimeError('Exact installed v21 storage/full-array boot39 proof required')
    return image


def validate_array(image,base,blob):
    if len(image)!=0x200000 or old.boot.old.digest(base)!=SOURCE_SHA:
        raise RuntimeError('Exact v21 storage baseline required')
    count=old.boot.durable_count(image,blob)
    if not 41<=count<495:raise RuntimeError('Canonical journal or upgrade capacity differs')
    masked=bytearray(image);masked[0x1e0000:0x1ff000]=base[0x1e0000:0x1ff000]
    struct.pack_into('<I',masked,0x5004,0xfffff000)
    if bytes(masked)!=base or struct.unpack_from('<II',image,0x5000)!=(0x08002000,0xffffe000):
        raise RuntimeError('v21 changed outside the exact activation bit and canonical boot journal; preserve device')
    return count


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true')
    p.add_argument('--host',default='192.168.10.109')
    p.add_argument('--resume-read',type=Path,help='Resume only a completed same-node DONE stopped at native lock admission')
    a=p.parse_args()
    if not a.run:p.error('Explicit --run required')
    base=source();blob=old.load_provision(ROOT/'firmware/rtl8710bu-wifi-hid/local/network-test.private.rwc2')
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-owner-active-baseline');out.mkdir(parents=True)
    j={'result':'in_progress','source_full_array_sha256':SOURCE_SHA,'Flash_written':False,'eFuse_written':False,
       'firmware_uploaded':False,'USB_reset_sent':False,'input_sent':False,'RAM_written':False,'borrowed_RAM':False,
       'schema':SCHEMA,'parent_sha256':PARENT_SHA,'candidate_sha256':CANDIDATE_SHA,'enumeration_events':[],'cleanup_errors':[]}
    def save():old.durable_json(out/'result.json',{k:v for k,v in j.items()if not k.startswith('_')})
    dev=None;print('Evidence:',out,flush=True);save()
    try:
        if a.resume_read:
            receipt=json.loads(a.resume_read.read_text())
            if (receipt.get('result')!='failed_preserve_installed_v21' or receipt.get('source_full_array_sha256')!=SOURCE_SHA or
                receipt.get('error')!='BlockingIOError: [Errno 11] Resource temporarily unavailable' or receipt.get('cleanup_errors') or
                not receipt.get('authenticated_STATUS_passed') or not receipt.get('maintenance_DONE',{}).get('acknowledged') or
                receipt.get('recovered_usb')!=old.boot.old.port_identity() or
                receipt.get('recovered_usb',{}).get('vid')!='0bda' or receipt.get('recovered_usb',{}).get('pid')!='b711' or
                any(receipt.get(k)is not False for k in('Flash_written','eFuse_written','firmware_uploaded','USB_reset_sent','input_sent'))):
                raise RuntimeError('Exact same-node completed maintenance/lock-only stop receipt required')
            for name in('authenticated_boot','authenticated_session','authenticated_STATUS_passed','maintenance_DONE','recovered_usb','USB_owner_boot','USB_network_health'):
                if name in receipt:j[name]=receipt[name]
            j['resumed_stopped_receipt']=str(a.resume_read);j['additional_DONE_or_reset_sent']=False;save()
        else:
            with open('/tmp/hy2-rtl8710bu-1-5.lock','a')as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                initial=old.boot.old.port_identity()
                if not initial or initial.get('vid')!='1784' or initial.get('pid')!='0008':
                    raise RuntimeError('Known running MCE card required at the fixed development port')
                client=old.wire.CaptureClient(a.host,struct.unpack_from('<H',blob,14)[0],blob[16:48],timeout=.8)
                try:
                    client.hello();matches=[]
                    for number in range(41,495):
                        try:matches.append((number,old.nonce.matched_session(blob[16:48],blob[48:64],number,client.nonce)))
                        except RuntimeError:pass
                    if len(matches)!=1:raise RuntimeError('One current canonical device boot required')
                    j['authenticated_boot'],j['authenticated_session']=matches[0]
                    status=client.command(old.STATUS)
                    if status['status'] or status['held'] or not status['active']:raise RuntimeError('Owner not neutral and healthy')
                    stable=time.monotonic();j['authenticated_status_samples']=0
                    while time.monotonic()-stable<12:
                        status=client.command(old.STATUS)
                        if status['status'] or status['held'] or not status['active']:raise RuntimeError('Fresh owner status changed during startup guard')
                        j['authenticated_status_samples']+=1;time.sleep(.5)
                    j['authenticated_stability_seconds']=round(time.monotonic()-stable,3)
                    j['authenticated_STATUS_passed']=True
                finally:client.close()
                save();j['_trigger']=time.monotonic()
                old.usb_health_and_stop(initial,j,save,CONFIG);save()
                if not j.get('maintenance_DONE',{}).get('requested'):raise RuntimeError('Maintenance not requested')
                j['recovered_usb']=old.boot.old.wait_recovered(initial,time.monotonic()+95,j,save)
        # FreshUsbContext takes the same exclusive lease for the native bridge.
        # Release the stopping-phase lease before entering that context.
        dev=old.boot.open_native();j['original_state'],_=old.boot.old.original_state(dev,out,'native');j['original_boot_verified']=True
        image=dev.read(0x08000000,0x200000,progress=lambda n,total:print(json.dumps({'full_array_bytes':n}),flush=True)if n%0x20000==0 else None)
        (out/'full-array-after.private.bin').write_bytes(image);count=validate_array(image,base,blob)
        if count!=j['authenticated_boot']:raise RuntimeError('Full array differs from actual preceding nonce')
        if j.get('USB_owner_boot') and j['USB_owner_boot']['boot_slot']+1!=count:raise RuntimeError('Typed USB owner count differs')
        j.update(result=PASS,full_array_verified=True,durable_boot_number=count,final_array_sha256=old.boot.old.digest(image),
            retained_state=old.boot.decode_boot_state(dev.read(0x10031f80,32),3),immutable_outside_boot_journal_verified=True,active_selector=0xffffe000,no_old_RAM_restoration_after_replug=True)
    except Exception as error:j.update(result='failed_preserve_installed_v21',error=type(error).__name__+': '+str(error))
    finally:
        if dev is not None:dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        if j['cleanup_errors']:j['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in j.items()if not k.startswith('_')},indent=2),flush=True)
    return 0 if j['result']==PASS else 1


if __name__=='__main__':raise SystemExit(main())
