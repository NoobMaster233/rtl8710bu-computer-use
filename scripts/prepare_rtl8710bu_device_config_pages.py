#!/usr/bin/env python3
"""Prepare exactly32 ISO sectors for a new private config/journal namespace.

Erase only, with durable intent before each OUT. No PROGRAM, config, nonce,
eFuse or boot activation. Runtime configuration is a separate reviewed step.
"""
import argparse
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import time
from check_rtl8710bu_watchdog import ROOT,WDT,CALLBACK,ORIGINAL,enter_recovered_receiver,original_identity
from check_rtl8710bu_stage2_ram import verify_heap
from install_rtl8710bu_scan_safe_storage import durable_json

SCHEMA='RWK_DEVICE_CONFIG_FRESH_1';SIZE=0x200000;MAPPED=0x08000000;PAGE=4096
PAGES=(0x1dd000,*range(0x1e0000,0x1ff000,PAGE))
BASE_SHA='6a9d5435c0661336c50bfc67c38d480d60ed0273df483583ce96098fa79bcb68'
PLAN=ROOT/'research/realtek-usb-wifi/boot-storage/device-config-pages/prepare-plan.json'
SOURCE=ROOT/'research/realtek-usb-wifi/live/20261210T143737741304Z-owner-bank-c-install'
def sha(data):return hashlib.sha256(data).hexdigest()
def inputs():
    plan=json.loads(PLAN.read_text());base=(SOURCE/'full-array-after.private.bin').read_bytes()
    proof=json.loads((SOURCE/'result.json').read_text())
    if (len(base)!=SIZE or sha(base)!=BASE_SHA or proof.get('result')!='network_bank_c_stored_no_activation' or
        not proof.get('full_array_verified') or proof.get('final_array_sha256')!=BASE_SHA or proof.get('cleanup_errors')):
        raise RuntimeError('Exact actual bankC storage/recovery baseline required')
    expected=bytearray(base)
    for at in PAGES:expected[at:at+PAGE]=b'\xff'*PAGE
    if (plan.get('schema')!=SCHEMA or plan.get('baseline_sha256')!=BASE_SHA or plan.get('target_array_sha256')!=sha(expected) or
        plan.get('pages')!=[{'offset':hex(at),'before_sha256':sha(base[at:at+PAGE])}for at in PAGES] or
        not plan.get('new_namespace_not_previously_used') or not plan.get('only_original_setup_installer_overlay_and_FF_padding')):
        raise RuntimeError('Sealed fresh32sector plan differs')
    return plan,base,bytes(expected)
def repair_pages(path):
    if path is None:return set()
    j=json.loads(path.read_text())
    if j.get('schema')!=SCHEMA or j.get('baseline_sha256')!=BASE_SHA:raise RuntimeError('Wrong preparation resume journal')
    rows=j.get('destructive_sectors')
    if not isinstance(rows,list)or any(not isinstance(v,str)for v in rows):raise RuntimeError('Malformed intent journal')
    result={int(v,0)for v in rows}
    if not result<=set(PAGES):raise RuntimeError('Resume broadens fixed32sectors')
    return result
def classify(data,base,repair):
    if len(data)!=SIZE:raise RuntimeError('Full array required')
    # A real committed namespace is never reset by a stale preparation log.
    if data[0x1ddf00:0x1ddf04]==b'RPC3' or any(data[at:at+4]==b'BPJ1'for at in range(0x1e0000,0x1ff000,256)):
        raise RuntimeError('Existing config/boot namespace must be preserved')
    masked=bytearray(data)
    for at in PAGES:
        current=data[at:at+PAGE]
        if current not in(base[at:at+PAGE],b'\xff'*PAGE) and at not in repair:
            raise RuntimeError('Unknown sector without exact erase intent')
        masked[at:at+PAGE]=base[at:at+PAGE]
    if bytes(masked)!=base:raise RuntimeError('Outside fixed config/journal sectors differs')
class Eraser:
    def __init__(self,dev,base,repair,journal):self.dev=dev;self.base=base;self.repair=repair;self.journal=journal;self.halted=False
    def erase(self,at):
        if self.halted:raise RuntimeError('Failed erase halts; no retry')
        if at not in PAGES:raise ValueError('Outside fixed32 sectors')
        current=self.dev.read(MAPPED+at,PAGE)
        if current==b'\xff'*PAGE:self.journal('sector_FF_skip',offset=hex(at));return
        if current!=self.base[at:at+PAGE]and at not in self.repair:raise RuntimeError('Unknown unjournaled sector')
        if self.dev.read_mem32(CALLBACK)!=ORIGINAL or self.dev.read_mem32(WDT)>>16&255==0xa5:raise RuntimeError('USB/WDG owner changed')
        self.journal('erase_intent',offset=hex(at))
        try:
            for register,value in ((0x80f8,at),(0x806c,0x82000000)):
                if self.dev.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:raise RuntimeError('Truncated fixed erase')
                self.dev.controls+=1
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                control=self.dev._read_control32(0x806c)
                if control==0xeaeaeaea:raise RuntimeError('Unavailable bridge')
                if not control&0x80000000:break
                time.sleep(.001)
            else:raise TimeoutError('Erase deadline; no retry')
            if self.dev.read(MAPPED+at,PAGE)!=b'\xff'*PAGE:raise RuntimeError('Full sector erase readback differs')
        except BaseException:self.halted=True;raise
        self.journal('sector_erased_verified',offset=hex(at))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true');p.add_argument('--resume-log',type=Path);a=p.parse_args()
    if not a.run:p.error('Explicit --run required')
    plan,base,expected=inputs();repair=repair_pages(a.resume_log);os.umask(0o077)
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-device-config-pages-prepare');out.mkdir(parents=True)
    j={'schema':SCHEMA,'started_utc':stamp,'baseline_sha256':BASE_SHA,'result':'in_progress','destructive_sectors':[hex(v)for v in sorted(repair)],
        'events':[],'cleanup_errors':[],'private_config_written':False,'counter_programmed':False,'boot_activation_attempted':False,'nvm_erase_attempted':False}
    def save():durable_json(out/'result.json',j)
    def journal(action,**fields):
        if action=='erase_intent':
            j['nvm_erase_attempted']=True
            if fields['offset']not in j['destructive_sectors']:j['destructive_sectors'].append(fields['offset'])
        j['events'].append({'action':action,**fields});save();print(json.dumps(j['events'][-1]),flush=True)
    def array(dev,label):
        data=dev.read(MAPPED,SIZE,progress=lambda n,total:print(json.dumps({'phase':label,'bytes':n}),flush=True)if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;save();print('Evidence:',out,flush=True)
    try:
        dev=enter_recovered_receiver(time.monotonic()+10,j,save);j['identity'],_=original_identity(dev,out);j['heap']=verify_heap(dev)
        if dev.read_mem32(WDT)!=1 or dev.read_mem32(0x10005eb0)!=0xbf004770 or dev.read_mem32(0x400002d8)&1 or dev.read_mem32(0x400002fc)&8:
            raise RuntimeError('Original firmware/Flash assumptions differ')
        classify(array(dev,'full-array-before'),base,repair);save();eraser=Eraser(dev,base,repair,journal)
        for at in PAGES:eraser.erase(at)
        after=array(dev,'full-array-after')
        if after!=expected:raise RuntimeError('Full prepared array differs')
        j.update(result='device_config_and_boot_pages_fresh_verified',full_array_verified=True,final_array_sha256=sha(after))
    except Exception as error:j.update(result='failed',error=str(error))
    finally:
        if dev is not None:dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        if j['cleanup_errors']:j['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in j.items()if k!='events'},indent=2),flush=True)
    return 0 if j['result']=='device_config_and_boot_pages_fresh_verified'else 1
if __name__=='__main__':raise SystemExit(main())
