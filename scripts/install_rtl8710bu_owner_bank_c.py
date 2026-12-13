#!/usr/bin/env python3
"""Store one pinned owner-network candidate in60 ISO sectors; preserve banksA/B.

No boot activation, counter, configuration, eFuse or successful scan overwrite.
All erases are journaled durably before USB OUT. Only this exact image can be
programmed, and only after an erase verified by this writer in this run.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import time

from check_rtl8710bu_watchdog import ROOT,WDT,CALLBACK,ORIGINAL,original_identity,enter_recovered_receiver
from check_rtl8710bu_stage2_ram import verify_heap
from install_rtl8710bu_scan_safe_storage import durable_json

START=0x180000;END=0x1bc000;PAGE=4096;MAPPED=0x08000000;SIZE=0x200000
BASE_SHA='0a10bfc0ff5cecee4f2ba251adb7ef2d95bd0bb4d460d7b21b6ff331a3fb259b'
PAYLOAD_SHA='3f5b057bce2bd5e22004f4ee2e22d60b565d91cb5c2ade2c125a7899e856b06e'
ELF_SHA='4e06e9fd5cee2b1502d9aa37f95c2445dbc790b87e45d7b1cbb1740c267b02af'
SCHEMA='RWK_OWNER_BANK_C_1'
BUILD=ROOT/'firmware/rtl8710bu-wifi-hid/build-plugin-rom2-network-owner'
PLAN=ROOT/'research/realtek-usb-wifi/boot-storage/network-bank-c/storage-plan.json'
BASE_PATH=ROOT/'research/realtek-usb-wifi/live/20261210T134943577102Z-mce-ram-transport/full-array-before.private.bin'
RF_PROOF=ROOT/'research/realtek-usb-wifi/live/20261210T131230222061Z-mce-ram-transport/result.json'

def sha(data):return hashlib.sha256(data).hexdigest()

def load_inputs():
    plan=json.loads(PLAN.read_text());base=BASE_PATH.read_bytes()
    payload=(BUILD/'ACTUAL_ROM2_NETWORK_REVIEW_DO_NOT_INSTALL.bin').read_bytes()
    elf=(BUILD/'ACTUAL_ROM2_NETWORK_REVIEW_DO_NOT_INSTALL.elf').read_bytes()
    manifest=json.loads((BUILD/'review-manifest.json').read_text())
    proof=json.loads(RF_PROOF.read_text())
    if len(base)!=SIZE or sha(base)!=BASE_SHA or len(payload)!=243276 or sha(payload)!=PAYLOAD_SHA or sha(elf)!=ELF_SHA:
        raise RuntimeError('Exact original/scan/network identity mismatch')
    if (manifest.get('binary_sha256')!=PAYLOAD_SHA or int(manifest['entry_thumb'],0)!=0x08189345 or
        manifest.get('work_RAM')!=['0x10020000','0x1002e32c'] or
        int(manifest['health_address'],0)!=0x1002002c):
        raise RuntimeError('Network entry/RAM/health review differs')
    for name in ('network-budget-model.json','nic-h2c-semantics.json','network-safety-audit.json'):
        model=json.loads((BUILD/name).read_text())
        if not model.get('passed') or model.get('elf_sha256')!=ELF_SHA:
            raise RuntimeError('Actual network instruction/model proof missing: '+name)
    owner_dir=ROOT/'firmware/rtl8710bu-usb-hid/mce/runtime-v12-owner-offline'
    owner=json.loads((owner_dir/'owner-emulation-result.json').read_text())
    owner_manifest=json.loads((owner_dir/'manifest.json').read_text())
    if (not owner.get('passed') or owner.get('case_count')!=9 or owner.get('child_sha256')!=PAYLOAD_SHA or
        not owner.get('independent_full_HMAC_oracles_passed') or
        not owner.get('original_Linux_decoder_verified_on_actual_modeled_DMA_bytes') or
        owner.get('payload_sha256')!=owner_manifest.get('sha256') or
        owner.get('payload_sha256')!=sha((owner_dir/'runtime_probe.bin').read_bytes())):
        raise RuntimeError('Matching bounded owner/RPC/crypto/decoder proof missing')
    if (proof.get('result')!='mce_ram_transport_and_watchdog_recovery_verified' or
        proof.get('payload_sha256')!='11b2587c33c2cc8aad4451aaacbacf8579f9d220e179303514d60d4ef25cb2c9' or
        not proof.get('radio_reception_verified') or not proof.get('full_flash_preserved') or
        not proof.get('scan_work_restored_verified') or not proof.get('scratch_restored_verified') or proof.get('cleanup_errors')):
        raise RuntimeError('Prior actual combined8AP/USB/full recovery proof required')
    target=payload+b'\xff'*(END-START-len(payload))
    expected=base[:START]+target+base[END:]
    if (plan.get('schema')!=SCHEMA or plan.get('range')!=[hex(START),hex(END)] or
        plan.get('sector_count')!=60 or plan.get('baseline_sha256')!=BASE_SHA or
        plan.get('payload_sha256')!=PAYLOAD_SHA or plan.get('target_window_sha256')!=sha(target) or
        plan.get('target_full_array_sha256')!=sha(expected) or plan.get('scan_bank_preserved') is not True or
        plan.get('network_bank_B_preserved') is not True or
        plan.get('only_original_ISO_installer_overlay') is not True):
        raise RuntimeError('Sealed60sector bankC plan differs')
    if len(plan['pages'])!=60:raise RuntimeError('Incomplete page plan')
    for item,at in zip(plan['pages'],range(START,END,PAGE)):
        if (item['offset']!=hex(at) or item['before_sha256']!=sha(base[at:at+PAGE]) or
            item['target_sha256']!=sha(target[at-START:at-START+PAGE])):
            raise RuntimeError('Original/target page fingerprint differs')
    return plan,base,target

def resume_source(path,plan):
    if path is None:return set()
    d=json.loads(path.read_text())
    if any(d.get(k)!=v for k,v in {'schema':SCHEMA,'payload_sha256':PAYLOAD_SHA,
        'baseline_sha256':BASE_SHA,'target_window_sha256':plan['target_window_sha256']}.items()):
        raise RuntimeError('Resume journal is not from this exact bank/image')
    touched=d.get('destructive_sectors')
    if not isinstance(touched,list) or any(not isinstance(x,str) for x in touched):
        raise RuntimeError('Invalid erase-intent journal')
    addresses={int(x,0) for x in touched}
    if not addresses<=set(range(START,END,PAGE)):raise RuntimeError('Journal broadens exact60sectors')
    return addresses

def classify(data,base,target,repair):
    if len(data)!=SIZE or data[:START]!=base[:START] or data[END:]!=base[END:]:
        raise RuntimeError('Outside bankC differs; preserve Boot/scan/counters/metadata/App/marker')
    if data[START:END]==target:return 'installed'
    for at in range(START,END,PAGE):
        if data[at:at+PAGE]!=base[at:at+PAGE] and at not in repair:
            raise RuntimeError('Unknown or unjournaled bankC sector')
    return 'journaled_partial' if repair else 'original'

class BankWriter:
    def __init__(self,dev,base,target,repair,journal):
        payload=(BUILD/'ACTUAL_ROM2_NETWORK_REVIEW_DO_NOT_INSTALL.bin').read_bytes()
        if sha(base)!=BASE_SHA or sha(payload)!=PAYLOAD_SHA or target!=payload+b'\xff'*(END-START-len(payload)):
            raise ValueError('Only this exact network image is writable')
        self.dev=dev;self.base=base;self.target=target;self.repair=set(repair);self.journal=journal
        self.erased=set();self.halted=False

    def transact(self,at,word=None):
        if self.halted:raise RuntimeError('Previous NVM operation failed; no blind retry')
        if at&3 or not START<=at<END:raise ValueError('Outside exact bankC sectors')
        if word is None:
            if at%PAGE:raise ValueError('Erase must identify an exact4KiB sector')
            old=self.dev.read(MAPPED+at,PAGE);wanted=self.target[at-START:at-START+PAGE]
            if old not in (self.base[at:at+PAGE],wanted) and at not in self.repair:
                raise RuntimeError('Unknown unjournaled page; no erase')
            self.journal('erase_intent',offset=hex(at))
            fields=((0x80f8,at),(0x806c,0x82000000))
        else:
            if at&~(PAGE-1) not in self.erased:raise ValueError('PROGRAM requires verified erase in this run')
            if word!=struct.unpack_from('<I',self.target,at-START)[0]:raise ValueError('Word differs from sealed target')
            old=self.dev.read_flash32(at)
            if old==word:return False
            if old!=0xffffffff:raise RuntimeError('Refuse repeated PROGRAM of nonblank word')
            fields=((0x80f8,at),(0x809c,word),(0x806c,0x81000000))
        try:
            for register,value in fields:
                if self.dev.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:
                    raise RuntimeError('Truncated sealed storage transfer')
                self.dev.controls+=1
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                control=self.dev._read_control32(0x806c)
                if control==0xeaeaeaea:raise RuntimeError('Unavailable native bus; stop')
                if not control&0x80000000:break
                time.sleep(0.001)
            else:raise TimeoutError('NVM operation timeout; no retry')
            if word is None:
                if self.dev.read(MAPPED+at,PAGE)!=b'\xff'*PAGE:raise RuntimeError('Erase readback mismatch')
                self.erased.add(at)
            elif self.dev.read_flash32(at)!=word:raise RuntimeError('PROGRAM readback mismatch')
        except BaseException:self.halted=True;raise
        return True

    def apply(self):
        for at in range(START,END,PAGE):
            wanted=self.target[at-START:at-START+PAGE]
            if self.dev.read(MAPPED+at,PAGE)==wanted:
                self.journal('sector_identical_skip',offset=hex(at));continue
            if self.dev.read_mem32(CALLBACK)!=ORIGINAL or self.dev.read_mem32(WDT)>>16&255==0xa5:
                raise RuntimeError('Maintenance/WDG owner changed')
            self.transact(at);count=0
            for offset in range(0,PAGE,4):
                word=struct.unpack_from('<I',wanted,offset)[0]
                if word!=0xffffffff:count+=int(self.transact(at+offset,word))
            if self.dev.read(MAPPED+at,PAGE)!=wanted:
                self.halted=True;raise RuntimeError('Full programmed sector mismatch')
            self.journal('sector_verified',offset=hex(at),program_words=count)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',action='store_true');p.add_argument('--resume-log',type=Path);args=p.parse_args()
    if not args.run:p.error('Explicit --run required for reviewed bankC storage')
    plan,base,target=load_inputs();repair=resume_source(args.resume_log,plan)
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-owner-bank-c-install');out.mkdir(parents=True)
    result={'schema':SCHEMA,'started_utc':stamp,'result':'in_progress','payload_sha256':PAYLOAD_SHA,
            'baseline_sha256':BASE_SHA,'target_window_sha256':sha(target),'destructive_sectors':[hex(x) for x in sorted(repair)],
            'events':[],'cleanup_errors':[],'nvm_write_attempted':False,'boot_activation_attempted':False,
            'configuration_or_counter_write':False,'efuse_write_attempted':False,'scan_bank_preserved':True,
            'network_bank_B_preserved':True,'parent_runtime_installed':False}
    result['resume_source']=str(args.resume_log) if args.resume_log else None
    def save():durable_json(out/'result.json',result)
    def journal(action,**fields):
        if action=='erase_intent':
            result['nvm_write_attempted']=True
            if fields['offset'] not in result['destructive_sectors']:result['destructive_sectors'].append(fields['offset'])
        event={'action':action,**fields};result['events'].append(event);save()
        if action=='sector_verified':print(json.dumps(event),flush=True)
    def array(dev,label):
        data=dev.read(MAPPED,SIZE,progress=lambda n,total:print(json.dumps({'phase':label,'bytes':n,'total':total}),flush=True) if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;print('Evidence:',out,flush=True);save()
    try:
        dev=enter_recovered_receiver(time.monotonic()+10,result,save)
        result['identity'],_=original_identity(dev,out);result['heap']=verify_heap(dev)
        if args.resume_log and not dev.detached and not dev.dev.is_kernel_driver_active(0):
            # The interrupted owner may have detached the original driver.
            # Resume owns its restoration after releasing this same known
            # native interface; no controller reset or network change.
            dev.detached=True;result['original_driver_recovery_owned']=True
        if (dev.read_mem32(WDT)>>16&255==0xa5 or dev.read_mem32(0x10005eb0)!=0xbf004770 or
            dev.read_mem32(0x400002d8)&1 or dev.read_mem32(0x400002fc)&8):raise RuntimeError('Maintenance/Flash assumptions differ')
        before=array(dev,'full-array-before');result['initial_state']=classify(before,base,target,repair)
        result['before_sha256']=sha(before);save()
        BankWriter(dev,base,target,repair,journal).apply()
        after=array(dev,'full-array-after');expected=base[:START]+target+base[END:]
        if after!=expected:raise RuntimeError('Full Flash differs inside/outside exact bankC')
        result.update(result='network_bank_c_stored_no_activation',final_array_sha256=sha(after),full_array_verified=True,
                      original_boot_app_candidate_metadata_counters_scratch_marker_preserved=True)
    except Exception as error:result.update(result='failed',error=str(error))
    finally:
        if dev is not None:dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if result['cleanup_errors']:result['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in result.items() if k!='events'},indent=2),flush=True)
    return 0 if result['result']=='network_bank_c_stored_no_activation' else 1

if __name__=='__main__':raise SystemExit(main())
