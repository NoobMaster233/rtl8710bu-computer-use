#!/usr/bin/env python3
"""Store the fixed autonomous owner parent and wrapper; leave selectorFC.

Eight reviewed ISO overlay sectors are written/verified first, then the old
inactive4KiB wrapper is backed up and migrated. No activation, config, boot
journal, metadata sector, OTP or eFuse mutation is supported here.
"""
import argparse
from datetime import datetime,timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import time
from check_rtl8710bu_watchdog import ROOT,WDT,CALLBACK,ORIGINAL,enter_recovered_receiver,original_identity
from check_rtl8710bu_stage2_ram import verify_heap
from install_rtl8710bu_scan_safe_storage import durable_json
SCHEMA='RWK_OWNER_AUTOSTART_STORAGE_1';SIZE=0x200000;MAPPED=0x08000000;PAGE=4096
PAGES=(*range(0x1c0000,0x1c8000,PAGE),0x2000) # inactive wrapper LAST
BASE_SHA='3319375138837bd3ba047ef9d06fe10f20dc07d89465099502e36dd207fe4f51'
PARENT_SHA='eb1ea5d169f296726bdd9aeaf70f1d30d59c8305b81b3aa60f612dbd40c0849e'
CANDIDATE_SHA='d5f2a2d4a728c7098d2563dcbcb8280d163c82eb4e19b4a16c074585ab7028da'
SOURCE=ROOT/'research/realtek-usb-wifi/live/20261210T154024899043Z-owner-LAN-USB-capture'
PARENT=ROOT/'firmware/rtl8710bu-usb-hid/mce/runtime-v15-owner-autostart'
BOOT=ROOT/'firmware/rtl8710bu-boot/owner-autostart/build-offline'
PLAN=ROOT/'research/realtek-usb-wifi/boot-storage/owner-autostart/storage-plan.json'
def sha(data):return hashlib.sha256(data).hexdigest()
def inputs():
    proof=json.loads((SOURCE/'result.json').read_text());base=(SOURCE/'full-array-after.private.bin').read_bytes()
    if (len(base)!=SIZE or sha(base)!=BASE_SHA or proof.get('result')!='stored_config_durable_boot_LAN_to_USB_capture_and_recovery_verified' or
        not all(proof.get(k)for k in('full_array_verified','scan_work_restored_verified','scratch_restored_verified')) or proof.get('cleanup_errors') or
        not proof.get('bulk',{}).get('continuous_runtime_verified') or proof['bulk'].get('sustained_sessions_verified')!=3):
        raise RuntimeError('Exact actual boot4 continuous/reconnect/USB/full recovery proof required')
    parent=(PARENT/'runtime_probe.bin').read_bytes();candidate=(BOOT/'candidate-sector-00002000.bin').read_bytes()
    if len(parent)!=0x8000 or sha(parent)!=PARENT_SHA or len(candidate)!=PAGE or sha(candidate)!=CANDIDATE_SHA:
        raise RuntimeError('Exact autonomous parent/wrapper binaries required')
    for path,key,pin,count in [(PARENT/'owner-emulation-result.json','payload_sha256',PARENT_SHA,9),
        (PARENT/'bootstrap-emulation-result.json','payload_sha256',PARENT_SHA,5),
        (BOOT/'boot-emulation-result.json','candidate_sha256',CANDIDATE_SHA,9)]:
        result=json.loads(path.read_text())
        if not result.get('passed')or result.get(key)!=pin or result.get('case_count')!=count:raise RuntimeError('Exact instruction model proof missing: '+path.name)
    if struct.unpack_from('<II',base,0x5000)!=(0x08002000,0xfffffffc) or base[0x3000:0x5000]!=b'\xff'*0x2000:
        raise RuntimeError('Expected inactive original-selector and untouched counter/scratch required')
    original=(ROOT/'research/realtek-usb-wifi/live/20261210T051358070028Z-native-capture/mapped-flash-prefix-00200000-pass1.private.bin').read_bytes()
    if sha(original)!='e363a99c0aa58af3d3bb58b9271886a0e615e6e4d69dee894b9b8d2bd0077f37' or base[:0x2000]!=original[:0x2000] or base[0x8000:0x10000]!=original[0x8000:0x10000]:
        raise RuntimeError('Preserved original Boot/App proof differs')
    spec=importlib.util.spec_from_file_location('iso_extents',ROOT/'research/realtek-usb-wifi/boot-storage/iso-reclaim/audit_storage.py')
    iso=importlib.util.module_from_spec(spec);spec.loader.exec_module(iso)
    _,_,files=iso.iso_files(original[0x11000:0x1ff000])
    affected=[f for f in files if max(int(f['flash_range'][0],0),0x1c0000)<min(int(f['flash_range'][1],0),0x1c8000)]
    if len(affected)!=2 or {f['path'].lower()for f in affected}!={'/setupinstall.exe'}:raise RuntimeError('Parent allocation intersects another ISO file')
    setup=original[0x1e000:0x1fedd3];pe=struct.unpack_from('<I',setup,0x3c)[0]
    if setup[pe:pe+4]!=b'PE\0\0':raise RuntimeError('Original installer PE missing')
    count=struct.unpack_from('<H',setup,pe+6)[0];optional=struct.unpack_from('<H',setup,pe+20)[0]
    overlay=max(sum(struct.unpack_from('<II',setup,pe+24+optional+40*n+16))for n in range(count))
    if not overlay<=0x1c0000-0x1e000<0x1c8000-0x1e000<=len(setup):raise RuntimeError('Parent is outside installer overlay')
    if base[0x1c0000:0x1c8000]!=original[0x1c0000:0x1c8000]:raise RuntimeError('Parent allocation already used')
    target=bytearray(base);target[0x1c0000:0x1c8000]=parent;target[0x2000:0x3000]=candidate
    return base,bytes(target),{'schema':SCHEMA,'baseline_sha256':BASE_SHA,'parent_sha256':PARENT_SHA,
        'candidate_sha256':CANDIDATE_SHA,'expected_array_sha256':sha(target),'inactive_old_candidate_sha256':sha(base[0x2000:0x3000]),
        'parent_only_original_ISO_installer_overlay':True,'wrapper_written_last':True,'metadata_selector_unchanged':'0xfffffffc',
        'counter_config_and_marker_preserved':True,'boot_activation_supported':False,
        'pages':[{'offset':hex(at),'before_sha256':sha(base[at:at+PAGE]),'target_sha256':sha(target[at:at+PAGE])}for at in PAGES]}
def repair_pages(path):
    if path is None:return set()
    j=json.loads(path.read_text())
    if any(j.get(k)!=v for k,v in {'schema':SCHEMA,'baseline_sha256':BASE_SHA,'parent_sha256':PARENT_SHA,'candidate_sha256':CANDIDATE_SHA}.items()):
        raise RuntimeError('Not this fixed wrapper/parent storage journal')
    values=j.get('destructive_sectors')
    if not isinstance(values,list)or any(not isinstance(x,str)for x in values):raise RuntimeError('Malformed erase intent')
    result={int(v,0)for v in values}
    if not result<=set(PAGES):raise RuntimeError('Journal broadens nine fixed sectors')
    return result
def classify(data,base,target,repair):
    if len(data)!=SIZE:raise RuntimeError('Complete array required')
    masked=bytearray(data)
    for at in PAGES:
        if data[at:at+PAGE]not in(base[at:at+PAGE],target[at:at+PAGE])and at not in repair:raise RuntimeError('Unknown page without exact durable intent')
        masked[at:at+PAGE]=base[at:at+PAGE]
    if bytes(masked)!=base:raise RuntimeError('Outside reviewed nine sectors differs; preserve successful banks/config/counters/metadata')
class Writer:
    baseline_sha256=BASE_SHA
    parent_sha256=PARENT_SHA
    candidate_sha256=CANDIDATE_SHA
    inactive_selector=0xfffffffc
    def __init__(self,dev,base,target,repair,journal):
        if sha(base)!=self.baseline_sha256 or sha(target[0x2000:0x3000])!=self.candidate_sha256 or sha(target[0x1c0000:0x1c8000])!=self.parent_sha256:
            raise ValueError('Only fixed parent and wrapper can be written')
        classify(target,base,target,set());self.dev=dev;self.base=base;self.target=target;self.repair=repair;self.journal=journal;self.erased=set();self.halted=False
    def operation(self,at,word=None):
        if self.halted:raise RuntimeError('Failed NVM operation halts all subsequent writes')
        page=at&~(PAGE-1)
        if at&3 or page not in PAGES:raise ValueError('Outside fixed nine sectors')
        if word is None:
            if at!=page:raise ValueError('Erase must be sector aligned')
            current=self.dev.read(MAPPED+at,PAGE)
            if current not in(self.base[at:at+PAGE],self.target[at:at+PAGE])and at not in self.repair:raise RuntimeError('Unknown page without prior erase intent')
            self.journal('erase_intent',offset=hex(at));fields=((0x80f8,at),(0x806c,0x82000000))
        else:
            if page not in self.erased:raise ValueError('PROGRAM requires verified erase in this run')
            if word!=struct.unpack_from('<I',self.target,at)[0]:raise ValueError('PROGRAM differs from sealed image')
            current=self.dev.read_flash32(at)
            if current==word:return False
            if current!=0xffffffff:raise RuntimeError('PROGRAM of nonblank word refused')
            fields=((0x80f8,at),(0x809c,word),(0x806c,0x81000000))
        try:
            for register,value in fields:
                if self.dev.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:raise RuntimeError('Truncated fixed NVM request')
                self.dev.controls+=1
            until=time.monotonic()+5
            while time.monotonic()<until:
                value=self.dev._read_control32(0x806c)
                if value==0xeaeaeaea:raise RuntimeError('Native bridge unavailable')
                if not value&0x80000000:break
                time.sleep(.001)
            else:raise TimeoutError('NVM deadline, no retry')
            if word is None:
                if self.dev.read(MAPPED+at,PAGE)!=b'\xff'*PAGE:raise RuntimeError('Full erased sector verification differs')
                self.erased.add(at)
            elif self.dev.read_flash32(at)!=word:raise RuntimeError('PROGRAM readback differs')
        except BaseException:self.halted=True;raise
        return True
    def apply(self):
        for at in PAGES:
            wanted=self.target[at:at+PAGE]
            if self.dev.read(MAPPED+at,PAGE)==wanted:self.journal('sector_identical_skip',offset=hex(at));continue
            if self.dev.read_mem32(CALLBACK)!=ORIGINAL or self.dev.read_mem32(WDT)!=1 or self.dev.read_flash32(0x5004)!=self.inactive_selector:
                raise RuntimeError('Native/WDG/FC selection owner changed')
            if at==0x2000 and self.dev.read(MAPPED+0x1c0000,0x8000)!=self.target[0x1c0000:0x1c8000]:raise RuntimeError('Do not migrate wrapper before exact parent verified')
            self.operation(at);words=0
            for offset in range(0,PAGE,4):
                value=struct.unpack_from('<I',wanted,offset)[0]
                if value!=0xffffffff:words+=int(self.operation(at+offset,value))
            if self.dev.read(MAPPED+at,PAGE)!=wanted:self.halted=True;raise RuntimeError('Complete programmed sector differs')
            self.journal('sector_verified',offset=hex(at),program_words=words)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true');p.add_argument('--resume-log',type=Path);a=p.parse_args()
    if not a.run:p.error('Explicit --run required for fixed reviewed storage migration')
    base,target,plan=inputs();repair=repair_pages(a.resume_log)
    if json.loads(PLAN.read_text())!=plan:raise RuntimeError('Sealed plan differs; no USB access')
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-owner-autostart-storage');out.mkdir(parents=True)
    j={**{k:plan[k]for k in('schema','baseline_sha256','parent_sha256','candidate_sha256','expected_array_sha256')},
        'result':'in_progress','started_utc':stamp,'destructive_sectors':[hex(v)for v in sorted(repair)],'events':[],'cleanup_errors':[],
        'nvm_write_attempted':False,'boot_activation_attempted':False,'config_or_counter_written':False,'metadata_sector_erased':False}
    def save():durable_json(out/'result.json',j)
    def journal(action,**fields):
        if action=='erase_intent':
            j['nvm_write_attempted']=True
            if fields['offset']not in j['destructive_sectors']:j['destructive_sectors'].append(fields['offset'])
        j['events'].append({'action':action,**fields});save()
        if action=='sector_verified':print(json.dumps(j['events'][-1]),flush=True)
    def array(dev,label):
        data=dev.read(MAPPED,SIZE,progress=lambda n,total:print(json.dumps({'phase':label,'bytes':n}),flush=True)if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    save();print('Evidence:',out,flush=True);dev=None
    try:
        dev=enter_recovered_receiver(time.monotonic()+10,j,save);j['identity'],_=original_identity(dev,out);j['heap']=verify_heap(dev)
        if dev.read_mem32(WDT)!=1 or dev.read_mem32(0x10005eb0)!=0xbf004770 or dev.read_mem32(0x400002d8)&1 or dev.read_mem32(0x400002fc)&8:
            raise RuntimeError('Original owner/Flash assumptions differ')
        before=array(dev,'full-array-before');classify(before,base,target,repair)
        (out/'successful-old-candidate.private.bin').write_bytes(base[0x2000:0x3000]);j['old_candidate_backup_sha256']=sha(base[0x2000:0x3000]);save()
        Writer(dev,base,target,repair,journal).apply();after=array(dev,'full-array-after')
        if after!=target:raise RuntimeError('Full stored array differs; selector remains inactive')
        j.update(result='owner_autostart_parent_and_wrapper_stored_selector_FC',full_array_verified=True,final_array_sha256=sha(after),all_successful_business_banks_preserved=True)
    except Exception as error:j.update(result='failed',error=str(error))
    finally:
        if dev is not None:dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        if j['cleanup_errors']:j['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in j.items()if k!='events'},indent=2),flush=True)
    return 0 if j['result']=='owner_autostart_parent_and_wrapper_stored_selector_FC'else 1
if __name__=='__main__':raise SystemExit(main())
