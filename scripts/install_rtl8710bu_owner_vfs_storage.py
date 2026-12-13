#!/usr/bin/env python3
"""Fixed v18 original-libc/VFS initialization after recovered v17 failure.

Select original App with one E0->C0 bit first. Migrate only the same nine
inactive sectors, wrapper last, preserve all config/counters/Boot/App/banks.
This installer never activates80 and never erases the metadata sector.
"""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import struct
import time
import install_rtl8710bu_owner_cold_storage as previous
from rtl8710bu_selector import program_once
from install_rtl8710bu_scan_safe_storage import durable_json
prior=previous.prior;ROOT=previous.ROOT;PAGES=previous.PAGES;PAGE=4096;MAPPED=previous.MAPPED;SIZE=previous.SIZE;sha=previous.sha
SCHEMA='RWK_OWNER_VFS_STORAGE_1'
SOURCE_SHA='546e6fe59cd4b4e99f78d38d54f025688043121b1eec4129a40ebcb55fae6ee8'
BASE_SHA='bceb7fc342998eebaf66ab086964726a914c7066c244aa88cbdc107b59f65443'
PARENT_SHA='d563ff120db4a758a4579b9ad810af9eef49fa8d5ec6c72697a1d7624510eea2'
CANDIDATE_SHA='0f4b0903e906f23a6877a62790e92c685be174b9dbc817d0ee395721082029f7'
SOURCE=ROOT/'research/realtek-usb-wifi/live/20261210T163126363237Z-owner-autonomous-boot'
PARENT=ROOT/'firmware/rtl8710bu-usb-hid/mce/runtime-v18-owner-cold-vfs'
BOOT=ROOT/'firmware/rtl8710bu-boot/owner-autostart/build-cold-vfs'
PLAN=ROOT/'research/realtek-usb-wifi/boot-storage/owner-autostart/vfs-storage-plan.json'
STORED_SELECTOR=0xffffffc0;ACTIVE_SELECTOR=0xffffff80;BOOT_STATE_VERSION=3
VARIANT=18;STORAGE_PASS="owner_vfs_stored_selector_C0"
def inputs():
    _,guardtarget,_=previous.inputs();proof=json.loads((SOURCE/'result.json').read_text());source=(SOURCE/'full-array-after.private.bin').read_bytes()
    older=bytearray(guardtarget);struct.pack_into('<I',older,0x5004,0xffffffe0)
    if (source!=older or sha(source)!=SOURCE_SHA or proof.get('result')!='autonomous_trial_failed_original_and_all_reserved_RAM_recovered' or
        not all(proof.get(k)for k in('full_array_verified','scan_work_restored_verified','high_and_reset_scratch_restored_verified')) or
        proof.get('cleanup_errors') or proof.get('durable_boot_number')!=4 or proof.get('retained_state',{}).get('failures')!=3 or
        proof.get('post_reset_owner_task_witness',{}).get('error')!=0x4000 or proof['post_reset_owner_task_witness'].get('sbrk_before')!=0):
        raise RuntimeError('Actual recovered v17 VFS0 failure, boot4 and full NVM proof required')
    parent=(PARENT/'runtime_probe.bin').read_bytes();candidate=(BOOT/'candidate-sector-00002000.bin').read_bytes();meta=json.loads((PARENT/'manifest.json').read_text())
    if sha(parent)!=PARENT_SHA or sha(candidate)!=CANDIDATE_SHA or meta.get('variant')!=18 or not meta.get('cold_vfs_owner')or meta.get('boot_state_version')!=3:
        raise RuntimeError('Exact corrected cold-VFS/schema3/canonical-selector image required')
    for path,key,pin,count in((PARENT/'owner-emulation-result.json','payload_sha256',PARENT_SHA,9),
        (PARENT/'bootstrap-emulation-result.json','payload_sha256',PARENT_SHA,10),
        (BOOT/'boot-emulation-result.json','candidate_sha256',CANDIDATE_SHA,16)):
        model=json.loads(path.read_text())
        if not model.get('passed')or model.get(key)!=pin or model.get('case_count')!=count:raise RuntimeError('Exact cold instruction proof missing: '+path.name)
    inactive=bytearray(source);struct.pack_into('<I',inactive,0x5004,STORED_SELECTOR)
    if sha(inactive)!=BASE_SHA:raise RuntimeError('Inactive original-selection baseline differs')
    target=bytearray(inactive);target[0x1c0000:0x1c8000]=parent;target[0x2000:0x3000]=candidate
    plan={'schema':SCHEMA,'source_sha256':SOURCE_SHA,'baseline_sha256':BASE_SHA,'parent_sha256':PARENT_SHA,'candidate_sha256':CANDIDATE_SHA,
        'expected_array_sha256':sha(target),'original_selection_first':['0xffffffe0','0xffffffc0'],'metadata_erase_supported':False,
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
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-owner-vfs-storage');out.mkdir(parents=True)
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
            program_once(dev,0xffffffe0,STORED_SELECTOR,journal)
            if dev.read(MAPPED+0x5000,PAGE)!=base[0x5000:0x6000]:raise RuntimeError('Metadata sector differs beyond exact one-bit selection')
        else:prior.classify(actual,base,target,repair)
        j['inactive_selection_verified']=True;save()
        (out/'prior-v17-candidate.private.bin').write_bytes(base[0x2000:0x3000])
        Writer(dev,base,target,repair,journal).apply();after=array(dev,'full-array-after')
        if after!=target:raise RuntimeError('Full cold-corrected array differs')
        j.update(result='owner_vfs_stored_selector_C0',full_array_verified=True,final_array_sha256=sha(after))
    except Exception as error:j.update(result='failed',error=str(error))
    finally:
        if dev is not None:dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        if j['cleanup_errors']:j['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in j.items()if k!='events'},indent=2),flush=True)
    return 0 if j['result']=='owner_vfs_stored_selector_C0'else 1
if __name__=='__main__':raise SystemExit(main())
