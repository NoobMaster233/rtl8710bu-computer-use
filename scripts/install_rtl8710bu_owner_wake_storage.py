#!/usr/bin/env python3
"""Store fixed v19 wake-compatible parent/wrapper after actual bit proof.

Select original App with one80->00 bit before the same nine-sector migration.
No metadata erase, config/counter writes or FE00 activation in this installer.
"""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import struct
import time
import install_rtl8710bu_owner_vfs_storage as previous
import check_rtl8710bu_owner_wake_baseline as baseline
from rtl8710bu_selector import program_once
from install_rtl8710bu_scan_safe_storage import durable_json
prior=previous.prior;ROOT=previous.ROOT;PAGES=previous.PAGES;PAGE=4096;MAPPED=previous.MAPPED;SIZE=previous.SIZE;sha=previous.sha
SCHEMA='RWK_OWNER_WAKE_STORAGE_1'
SOURCE_SHA='40a00a3d21bb48ae5faf5e36df8092127650c49c073ece64f05aa5e6ce0d3b77'
BASE_SHA='a6715bdb58bcc615b0713d42a48c8e47537fc0a40e49570eef9376d864b8ca1b'
PARENT_SHA='cf77d45d6676191fade623d943bb86f7f172fcd94196bc2fd2eac50a062df180'
CANDIDATE_SHA='9bbad402a58ee99c11928cfeb1c15096ed16c1f7a960a51f700196041a958222'
SOURCE=ROOT/'research/realtek-usb-wifi/live/20261211T122643820175Z-owner-wake-baseline'
PARENT=ROOT/'firmware/rtl8710bu-usb-hid/mce/runtime-v19-owner-sie64-wake-probe'
BOOT=ROOT/'firmware/rtl8710bu-boot/owner-autostart/build-sie64-wake'
PLAN=ROOT/'research/realtek-usb-wifi/boot-storage/owner-autostart/wake-storage-plan.json'
STORED_SELECTOR=0xffffff00;ACTIVE_SELECTOR=0xfffffe00;BOOT_STATE_VERSION=3
VARIANT=19;STORAGE_BOOT=15;STORAGE_PASS="owner_wake_stored_selector_00"
def inputs():
    proof=json.loads((SOURCE/'result.json').read_text());source=(SOURCE/'full-array-after.private.bin').read_bytes()
    old=(baseline.SOURCE/'full-array-after.private.bin').read_bytes()
    blob=baseline.load_provision(ROOT/'firmware/rtl8710bu-wifi-hid/local/network-test.private.rwc2')
    if (proof.get('result')!=baseline.PASS or not proof.get('full_array_verified') or proof.get('cleanup_errors') or
        proof.get('durable_boot_number')!=STORAGE_BOOT or proof.get('final_array_sha256')!=SOURCE_SHA or sha(source)!=SOURCE_SHA or
        baseline.validate_array(source,old,blob)!=STORAGE_BOOT or
        struct.unpack_from('<II',source,0x5000)!=(0x08002000,0xffffff80)):
        raise RuntimeError('Actual unchanged v18 full-array/boot15 baseline required')
    mapping_path=Path(proof['mapping_proof'])
    if not mapping_path.is_absolute():mapping_path=ROOT/mapping_path
    mapping=json.loads(mapping_path.read_text())
    if (mapping.get('result')!='mapping_and_feature_verified_volatile_only' or
        not all(mapping.get(k)for k in('only_remote_wake_attribute_changed','standard_wake_feature_verified','wake_feature_restored','option_and_configuration_restored')) or
        mapping.get('SIE64_before')!=64 or mapping.get('SIE64_after')!='42'):
        raise RuntimeError('Actual SIE64 descriptor and standard-feature proof required')
    parent=(PARENT/'runtime_probe.bin').read_bytes();candidate=(BOOT/'candidate-sector-00002000.bin').read_bytes();meta=json.loads((PARENT/'manifest.json').read_text())
    if sha(parent)!=PARENT_SHA or sha(candidate)!=CANDIDATE_SHA or meta.get('variant')!=19 or not meta.get('sie64_wake_probe')or not meta.get('cold_vfs_owner')or meta.get('boot_state_version')!=3:
        raise RuntimeError('Exact fixed wake-compatible/schema3/canonical-selector image required')
    for path,key,pin,count in((PARENT/'owner-emulation-result.json','payload_sha256',PARENT_SHA,9),
        (PARENT/'bootstrap-emulation-result.json','payload_sha256',PARENT_SHA,10),
        (BOOT/'boot-emulation-result.json','candidate_sha256',CANDIDATE_SHA,18)):
        model=json.loads(path.read_text())
        if not model.get('passed')or model.get(key)!=pin or model.get('case_count')!=count:raise RuntimeError('Exact cold instruction proof missing: '+path.name)
    inactive=bytearray(source);struct.pack_into('<I',inactive,0x5004,STORED_SELECTOR)
    if sha(inactive)!=BASE_SHA:raise RuntimeError('Inactive original-selection baseline differs')
    target=bytearray(inactive);target[0x1c0000:0x1c8000]=parent;target[0x2000:0x3000]=candidate
    plan={'schema':SCHEMA,'source_sha256':SOURCE_SHA,'baseline_sha256':BASE_SHA,'parent_sha256':PARENT_SHA,'candidate_sha256':CANDIDATE_SHA,
        'expected_array_sha256':sha(target),'original_selection_first':['0xffffff80','0xffffff00'],'metadata_erase_supported':False,
        'stored_selector':hex(STORED_SELECTOR),'activation_supported':False,'boot_state_version':3,
        'parent_range':['0x1c0000','0x1c8000'],'wrapper_range':['0x2000','0x3000'],'wrapper_last':True,
        'pages':[{'offset':hex(at),'before_sha256':sha(inactive[at:at+PAGE]),'target_sha256':sha(target[at:at+PAGE])}for at in PAGES]}
    return bytes(inactive),bytes(target),plan
def repair_pages(path):
    if path is None:return set()
    j=json.loads(path.read_text())
    if any(j.get(k)!=v for k,v in {'schema':SCHEMA,'source_sha256':SOURCE_SHA,'baseline_sha256':BASE_SHA,'parent_sha256':PARENT_SHA,'candidate_sha256':CANDIDATE_SHA}.items())or not j.get('inactive_selection_verified'):
        raise RuntimeError('Resume requires this exact cold migration and verified original selection')
    values=j.get('destructive_sectors')
    if not isinstance(values,list)or any(not isinstance(v,str)for v in values):raise RuntimeError('Malformed erase intent')
    result={int(v,0)for v in values}
    if not result<=set(PAGES):raise RuntimeError('Resume broadens fixed nine sectors')
    return result
class Writer(prior.Writer):
    baseline_sha256=BASE_SHA;parent_sha256=PARENT_SHA;candidate_sha256=CANDIDATE_SHA;inactive_selector=STORED_SELECTOR
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true');p.add_argument('--resume-log',type=Path);a=p.parse_args()
    if not a.run:p.error('Explicit --run required')
    base,target,plan=inputs();repair=repair_pages(a.resume_log);source=(SOURCE/'full-array-after.private.bin').read_bytes()
    if json.loads(PLAN.read_text())!=plan:raise RuntimeError('Sealed cold migration differs')
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-owner-wake-storage');out.mkdir(parents=True)
    j={**{k:plan[k]for k in('schema','source_sha256','baseline_sha256','parent_sha256','candidate_sha256','expected_array_sha256')},'result':'in_progress',
        'started_utc':stamp,'inactive_selection_verified':False,'destructive_sectors':[hex(v)for v in sorted(repair)],'events':[],'cleanup_errors':[],
        'boot_activation_attempted':False,'metadata_sector_erased':False,'config_or_counter_written':False}
    def save():durable_json(out/'result.json',j)
    def journal(action,**fields):
        if action=='erase_intent'and fields['offset']not in j['destructive_sectors']:j['destructive_sectors'].append(fields['offset'])
        j['events'].append({'action':action,**fields});save()
        if action.endswith('verified'):print(json.dumps(j['events'][-1]),flush=True)
    def array(dev,label):
        data=dev.read(MAPPED,SIZE,progress=lambda n,total:print(json.dumps({'phase':label,'bytes':n}),flush=True)if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    save();print('Evidence:',out,flush=True);dev=None
    try:
        dev=prior.enter_recovered_receiver(time.monotonic()+10,j,save);j['identity'],_=prior.original_identity(dev,out);j['heap']=prior.verify_heap(dev)
        if dev.read_mem32(prior.WDT)!=1 or dev.read_mem32(0x10005eb0)!=0xbf004770:raise RuntimeError('Native owner changed')
        actual=array(dev,'full-array-before')
        if actual==source:
            program_once(dev,0xffffff80,STORED_SELECTOR,journal)
            if dev.read(MAPPED+0x5000,PAGE)!=base[0x5000:0x6000]:raise RuntimeError('Metadata sector differs beyond exact one-bit selection')
        else:prior.classify(actual,base,target,repair)
        j['inactive_selection_verified']=True;save()
        (out/'successful-v18-candidate.private.bin').write_bytes(base[0x2000:0x3000])
        Writer(dev,base,target,repair,journal).apply();after=array(dev,'full-array-after')
        if after!=target:raise RuntimeError('Full cold-corrected array differs')
        j.update(result=STORAGE_PASS,full_array_verified=True,final_array_sha256=sha(after))
    except Exception as error:j.update(result='failed',error=str(error))
    finally:
        if dev is not None:dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        if j['cleanup_errors']:j['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in j.items()if k!='events'},indent=2),flush=True)
    return 0 if j['result']==STORAGE_PASS else 1
if __name__=='__main__':raise SystemExit(main())
