#!/usr/bin/env python3
"""Migrate inactive owner images to fixed v16 USB-enumeration watchdog guard.

Same nine-sector allocation and native writer; only different sectors are
erased/programmed. MetadataFC, configuration and all boot pages stay unchanged.
"""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import time
import install_rtl8710bu_owner_autostart_storage as prior
from install_rtl8710bu_scan_safe_storage import durable_json
ROOT=prior.ROOT;PAGES=prior.PAGES;PAGE=prior.PAGE;MAPPED=prior.MAPPED;SIZE=prior.SIZE;sha=prior.sha
SCHEMA='RWK_OWNER_ENUMERATION_GUARD_STORAGE_1'
BASE_SHA='e1d4f35119f5209f5ff325824a35b7bdb5726313931f1d2c1c43f81a4d38037b'
PARENT_SHA='993607e0a40dad395403912a56a28bcc391bca949ae19afe7653481994b22281'
CANDIDATE_SHA='880e2891807c2340ac0f3b2254e6548323e0708cdaa75a337d274fc981882981'
SOURCE=ROOT/'research/realtek-usb-wifi/live/20261210T155156729908Z-owner-autostart-storage'
PARENT=ROOT/'firmware/rtl8710bu-usb-hid/mce/runtime-v16-owner-guard'
BOOT=ROOT/'firmware/rtl8710bu-boot/owner-autostart/build-enumeration-guard'
PLAN=ROOT/'research/realtek-usb-wifi/boot-storage/owner-autostart/guard-storage-plan.json'
def inputs():
    _,oldtarget,oldplan=prior.inputs();proof=json.loads((SOURCE/'result.json').read_text());base=(SOURCE/'full-array-after.private.bin').read_bytes()
    if (sha(base)!=BASE_SHA or base!=oldtarget or proof.get('result')!='owner_autostart_parent_and_wrapper_stored_selector_FC' or
        proof.get('final_array_sha256')!=BASE_SHA or not proof.get('full_array_verified') or proof.get('cleanup_errors')):
        raise RuntimeError('Exact completed inactive v15 storage proof required')
    parent=(PARENT/'runtime_probe.bin').read_bytes();candidate=(BOOT/'candidate-sector-00002000.bin').read_bytes()
    meta=json.loads((PARENT/'manifest.json').read_text())
    if len(parent)!=0x8000 or sha(parent)!=PARENT_SHA or sha(candidate)!=CANDIDATE_SHA or meta.get('variant')!=16 or not meta.get('enumeration_guard'):
        raise RuntimeError('Exact v16 enumeration guard binaries required')
    for path,key,pin,count in [(PARENT/'owner-emulation-result.json','payload_sha256',PARENT_SHA,9),
        (PARENT/'bootstrap-emulation-result.json','payload_sha256',PARENT_SHA,6),
        (BOOT/'boot-emulation-result.json','candidate_sha256',CANDIDATE_SHA,9)]:
        model=json.loads(path.read_text())
        if not model.get('passed')or model.get(key)!=pin or model.get('case_count')!=count:raise RuntimeError('Exact guard instruction model proof missing')
    target=bytearray(base);target[0x1c0000:0x1c8000]=parent;target[0x2000:0x3000]=candidate
    plan={**oldplan,'schema':SCHEMA,'baseline_sha256':BASE_SHA,'parent_sha256':PARENT_SHA,'candidate_sha256':CANDIDATE_SHA,
        'expected_array_sha256':sha(target),'inactive_old_candidate_sha256':sha(base[0x2000:0x3000]),'enumeration_guard':True,
        'pages':[{'offset':hex(at),'before_sha256':sha(base[at:at+PAGE]),'target_sha256':sha(target[at:at+PAGE])}for at in PAGES]}
    return base,bytes(target),plan
def repair_pages(path):
    if path is None:return set()
    j=json.loads(path.read_text())
    if any(j.get(k)!=v for k,v in {'schema':SCHEMA,'baseline_sha256':BASE_SHA,'parent_sha256':PARENT_SHA,'candidate_sha256':CANDIDATE_SHA}.items()):raise RuntimeError('Wrong guard storage resume journal')
    values=j.get('destructive_sectors')
    if not isinstance(values,list)or any(not isinstance(v,str)for v in values):raise RuntimeError('Malformed erase intent')
    result={int(v,0)for v in values}
    if not result<=set(PAGES):raise RuntimeError('Journal broadens fixed guard storage pages')
    return result
class Writer(prior.Writer):
    baseline_sha256=BASE_SHA
    parent_sha256=PARENT_SHA
    candidate_sha256=CANDIDATE_SHA
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true');p.add_argument('--resume-log',type=Path);a=p.parse_args()
    if not a.run:p.error('Explicit --run required')
    base,target,plan=inputs();repair=repair_pages(a.resume_log)
    if json.loads(PLAN.read_text())!=plan:raise RuntimeError('Sealed guard plan differs')
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-owner-guard-storage');out.mkdir(parents=True)
    j={**{k:plan[k]for k in('schema','baseline_sha256','parent_sha256','candidate_sha256','expected_array_sha256')},'result':'in_progress',
        'started_utc':stamp,'destructive_sectors':[hex(v)for v in sorted(repair)],'events':[],'cleanup_errors':[],
        'boot_activation_attempted':False,'config_or_counter_written':False,'metadata_sector_erased':False}
    def save():durable_json(out/'result.json',j)
    def journal(action,**fields):
        if action=='erase_intent'and fields['offset']not in j['destructive_sectors']:j['destructive_sectors'].append(fields['offset'])
        j['events'].append({'action':action,**fields});save()
        if action=='sector_verified':print(json.dumps(j['events'][-1]),flush=True)
    def array(dev,label):
        data=dev.read(MAPPED,SIZE,progress=lambda n,total:print(json.dumps({'phase':label,'bytes':n}),flush=True)if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    save();print('Evidence:',out,flush=True);dev=None
    try:
        dev=prior.enter_recovered_receiver(time.monotonic()+10,j,save);j['identity'],_=prior.original_identity(dev,out);j['heap']=prior.verify_heap(dev)
        if dev.read_mem32(prior.WDT)!=1 or dev.read_mem32(0x10005eb0)!=0xbf004770:raise RuntimeError('Original native owner changed')
        before=array(dev,'full-array-before');prior.classify(before,base,target,repair)
        (out/'prior-v15-candidate.private.bin').write_bytes(base[0x2000:0x3000]);save()
        Writer(dev,base,target,repair,journal).apply();after=array(dev,'full-array-after')
        if after!=target:raise RuntimeError('Full guarded owner array differs')
        j.update(result='owner_enumeration_guard_stored_selector_FC',full_array_verified=True,final_array_sha256=sha(after))
    except Exception as error:j.update(result='failed',error=str(error))
    finally:
        if dev is not None:dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        if j['cleanup_errors']:j['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in j.items()if k!='events'},indent=2),flush=True)
    return 0 if j['result']=='owner_enumeration_guard_stored_selector_FC'else 1
if __name__=='__main__':raise SystemExit(main())
