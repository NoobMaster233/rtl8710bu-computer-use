#!/usr/bin/env python3
"""Store the v22 independent-channel parent/wrapper after a fresh complete v21 baseline.

E000->C000 selects original App first; only fixed nine existing code sectors
are eligible, wrapper last. No metadata erase/config/journal write/activation.
"""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import struct
import time
import install_rtl8710bu_owner_wake_storage as previous
import check_rtl8710bu_owner_active_baseline as baseline
from rtl8710bu_selector import program_once
from install_rtl8710bu_scan_safe_storage import durable_json

prior=previous.prior;ROOT=previous.ROOT;PAGES=previous.PAGES;PAGE=4096;MAPPED=previous.MAPPED;SIZE=previous.SIZE;sha=previous.sha
SCHEMA='RWK_OWNER_CHANNEL_NEUTRAL_STORAGE_1'
PARENT_SHA='a04ab0ef2b1ee9af7bd975fcbd1449eb6d58c57601bd3f9ac3199b536a0f9aa4'
CANDIDATE_SHA='09a6501edb5dcfca48c2fc5b2a146048fe5628cf1749f1d77a2e589eb19e001e'
PARENT=ROOT/'firmware/rtl8710bu-usb-hid/mce/runtime-v22-owner-channel-neutral'
BOOT=ROOT/'firmware/rtl8710bu-boot/owner-autostart/build-channel-neutral'
PLAN=ROOT/'research/realtek-usb-wifi/boot-storage/owner-autostart/channel-neutral-storage-plan.json'
RECEIPT=ROOT/'firmware/rtl8710bu-wifi-hid/local/channel-neutral-upgrade.private.json'
STORED_SELECTOR=0xffffc000;ACTIVE_SELECTOR=0xffff8000;BOOT_STATE_VERSION=3
VARIANT=22;STORAGE_PASS='owner_channel_neutral_stored_selector_C000'
SOURCE=None;SOURCE_SHA=None;BASE_SHA=None;STORAGE_BOOT=0


def inputs(proof_file=None):
    global SOURCE,SOURCE_SHA,BASE_SHA,STORAGE_BOOT
    if proof_file is None:
        saved=json.loads(RECEIPT.read_text());proof_file=Path(saved['baseline_proof'])
        if not proof_file.is_absolute():proof_file=ROOT/proof_file
    proof=json.loads(proof_file.read_text());SOURCE=proof_file.parent
    image=(SOURCE/'full-array-after.private.bin').read_bytes()
    blob=baseline.old.load_provision(ROOT/'firmware/rtl8710bu-wifi-hid/local/network-test.private.rwc2')
    count=baseline.validate_array(image,baseline.source(),blob)
    if (proof.get('result')!=baseline.PASS or not proof.get('full_array_verified') or proof.get('cleanup_errors') or
        proof.get('durable_boot_number')!=count or proof.get('authenticated_boot')!=count or
        not proof.get('authenticated_STATUS_passed') or not proof.get('immutable_outside_boot_journal_verified') or
        proof.get('final_array_sha256')!=sha(image) or
        proof.get('schema')!=baseline.SCHEMA or proof.get('parent_sha256')!=baseline.PARENT_SHA or
        proof.get('candidate_sha256')!=baseline.CANDIDATE_SHA or not proof.get('original_boot_verified') or
        proof.get('authenticated_stability_seconds',0)<12 or not proof.get('no_old_RAM_restoration_after_replug') or
        proof.get('retained_state',{}).get('failures')!=0 or proof.get('retained_state',{}).get('maintenance')!=0 or not 41<=count<495 or
        any(proof.get(k)is not False for k in('RAM_written','borrowed_RAM','Flash_written','eFuse_written','firmware_uploaded','USB_reset_sent','input_sent'))):
        raise RuntimeError('Fresh actual v21 full-array, neutral STATUS and completed maintenance receipt required')
    SOURCE_SHA=sha(image);STORAGE_BOOT=count
    parent=(PARENT/'runtime_probe.bin').read_bytes();candidate=(BOOT/'candidate-sector-00002000.bin').read_bytes()
    meta=json.loads((PARENT/'manifest.json').read_text())
    if (sha(parent)!=PARENT_SHA or sha(candidate)!=CANDIDATE_SHA or meta.get('variant')!=22 or not meta.get('neutral_retry_per_channel') or
        not meta.get('neutral_delivery_retries') or not meta.get('neutral_release_marker') or not meta.get('sie64_wake_probe') or meta.get('boot_state_version')!=3):
        raise RuntimeError('Exact fixed v22 channel-neutral/wake/schema3 images required')
    for path,key,pin,groups in((PARENT/'owner-emulation-result.json','payload_sha256',PARENT_SHA,9),
        (PARENT/'bootstrap-emulation-result.json','payload_sha256',PARENT_SHA,10),
        (BOOT/'boot-emulation-result.json','candidate_sha256',CANDIDATE_SHA,22)):
        model=json.loads(path.read_text())
        if not model.get('passed') or model.get(key)!=pin or model.get('case_count')!=groups:
            raise RuntimeError('Exact instruction-model receipt missing: '+path.name)
    sequence=json.loads((ROOT/'research/realtek-usb-wifi/mce-research/windows-neutral-release-sequence.json').read_text())
    if sequence.get('result')!='pass' or sequence.get('candidate_neutral_body')!='0x3e000000' or sequence.get('candidate_actual_HID_report')!='05000000':
        raise RuntimeError('Actual Windows neutral-code instruction proof missing')
    inactive=bytearray(image);struct.pack_into('<I',inactive,0x5004,STORED_SELECTOR);BASE_SHA=sha(inactive)
    target=bytearray(inactive);target[0x1c0000:0x1c8000]=parent;target[0x2000:0x3000]=candidate
    plan={'schema':SCHEMA,'source_sha256':SOURCE_SHA,'baseline_sha256':BASE_SHA,'parent_sha256':PARENT_SHA,
        'candidate_sha256':CANDIDATE_SHA,'expected_array_sha256':sha(target),'storage_boot':count,
        'original_selection_first':['0xffffe000','0xffffc000'],'stored_selector':hex(STORED_SELECTOR),
        'activation_supported':False,'metadata_erase_supported':False,'config_or_counter_write_supported':False,
        'boot_state_version':3,'wrapper_last':True,'parent_range':['0x1c0000','0x1c8000'],'wrapper_range':['0x2000','0x3000'],
        'pages':[{'offset':hex(at),'before_sha256':sha(inactive[at:at+PAGE]),'target_sha256':sha(target[at:at+PAGE])}for at in PAGES]}
    return bytes(inactive),bytes(target),plan


def repair_pages(path):
    if path is None:return set()
    record=json.loads(path.read_text())
    if (any(record.get(k)!=v for k,v in {'schema':SCHEMA,'source_sha256':SOURCE_SHA,'baseline_sha256':BASE_SHA,
        'parent_sha256':PARENT_SHA,'candidate_sha256':CANDIDATE_SHA}.items())or not record.get('inactive_selection_verified')):
        raise RuntimeError('Resume requires the same exact migration and original selection')
    values=record.get('destructive_sectors')
    if not isinstance(values,list)or any(not isinstance(v,str)for v in values):raise RuntimeError('Malformed erase intent')
    repair={int(v,0)for v in values}
    if not repair<=set(PAGES):raise RuntimeError('Resume broadens the fixed code sectors')
    return repair


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true')
    p.add_argument('--prepare-only',action='store_true');p.add_argument('--baseline-proof',type=Path);p.add_argument('--resume-log',type=Path);a=p.parse_args()
    if a.prepare_only:
        if a.run or not a.baseline_proof:p.error('Preparation needs only --baseline-proof')
        _,_,plan=inputs(a.baseline_proof)
        durable_json(PLAN,plan);durable_json(RECEIPT,{'baseline_proof':str(a.baseline_proof.resolve()),'source_sha256':SOURCE_SHA})
        print(json.dumps(plan,indent=2));return 0
    if not a.run:p.error('Explicit --run or --prepare-only required')
    base,target,plan=inputs();repair=repair_pages(a.resume_log);image=(SOURCE/'full-array-after.private.bin').read_bytes()
    if json.loads(PLAN.read_text())!=plan:raise RuntimeError('Sealed migration plan differs')
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-owner-channel-neutral-storage');out.mkdir(parents=True)
    j={**{k:plan[k]for k in('schema','source_sha256','baseline_sha256','parent_sha256','candidate_sha256','expected_array_sha256')},
       'result':'in_progress','started_utc':stamp,'storage_boot':STORAGE_BOOT,'inactive_selection_verified':False,
       'destructive_sectors':[hex(at)for at in sorted(repair)],'events':[],'cleanup_errors':[],
       'boot_activation_attempted':False,'metadata_sector_erased':False,'config_or_counter_written':False}
    def save():durable_json(out/'result.json',j)
    def journal(action,**fields):
        if action=='erase_intent'and fields['offset']not in j['destructive_sectors']:j['destructive_sectors'].append(fields['offset'])
        j['events'].append({'action':action,**fields});save()
        if action.endswith('verified'):print(json.dumps(j['events'][-1]),flush=True)
    def array(dev,label):
        value=dev.read(MAPPED,SIZE,progress=lambda n,total:print(json.dumps({'phase':label,'bytes':n}),flush=True)if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(value);return value
    save();print('Evidence:',out,flush=True);dev=None
    try:
        dev=prior.enter_recovered_receiver(time.monotonic()+10,j,save);j['identity'],_=prior.original_identity(dev,out);j['heap']=prior.verify_heap(dev)
        if dev.read_mem32(prior.WDT)!=1 or dev.read_mem32(0x10005eb0)!=0xbf004770:raise RuntimeError('Native owner changed')
        actual=array(dev,'full-array-before')
        if actual==image:
            program_once(dev,0xffffe000,STORED_SELECTOR,journal)
            if dev.read(MAPPED+0x5000,PAGE)!=base[0x5000:0x6000]:raise RuntimeError('Metadata differs beyond the exact one-bit selection')
        else:prior.classify(actual,base,target,repair)
        j['inactive_selection_verified']=True;save()
        Writer=type('ChannelNeutralWriter',(prior.Writer,),{'baseline_sha256':BASE_SHA,'parent_sha256':PARENT_SHA,
            'candidate_sha256':CANDIDATE_SHA,'inactive_selector':STORED_SELECTOR})
        Writer(dev,base,target,repair,journal).apply();after=array(dev,'full-array-after')
        if after!=target:raise RuntimeError('Complete upgraded array differs')
        j.update(result=STORAGE_PASS,full_array_verified=True,final_array_sha256=sha(after))
    except Exception as error:j.update(result='failed',error=str(error))
    finally:
        if dev is not None:dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        if j['cleanup_errors']:j['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in j.items()if k!='events'},indent=2),flush=True)
    return 0 if j['result']==STORAGE_PASS else 1


if __name__=='__main__':raise SystemExit(main())
