#!/usr/bin/env python3
"""Review-gated scan payload storage in 54 exact original ISO overlay sectors.

Root alone may execute --run after USB recovery. This is storage only: no task,
RF/USOC, metadata/counter/config write, or automatic boot activation. Original
SetupInstall.exe becomes changed; its full original ISO/EXE remain backed up.
Successful custom storage stays installed. Restore is an explicit mode only.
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
from check_rtl8710bu_stage2_boot import PASS as BOOT_PASS
from install_rtl8710bu_stage2 import baseline,MAPPED,FLASH_SIZE

START=0x100000;END=0x136000;PAGE=4096
PAYLOAD_SHA='eb72249f027aecabb234b368f4168b17fe3b2271af125709ffa6f39dc07a7fbe'
TARGET_SHA='778f8a06351f385eaa09e9c35aa0d1cd76851af4fff4a84bd60cdbcf57a89397'
ORIGINAL_WINDOW_SHA='30a8daf60e9edafa6b2e48a2a3043a58fe12f17231d26de0323332341421e141'
BASE_SHA='6a472766e14fdb837d34e6d21634b096ed2764e94a8d4f84169d2cbed9bef10b'
SCHEMA='RWK_FLASH_SCAN_SAFE1'
SAFE_SCAN_REVIEW_PENDING=False  # Root's offline review only; --run and hardware identity gates still apply.


def sha(data):return hashlib.sha256(data).hexdigest()


def durable_json(path,data):
    """Persist an erase intent before the corresponding USB OUT is issued."""
    temporary=path.with_suffix(path.suffix+'.tmp')
    with temporary.open('w')as stream:
        json.dump(data,stream,indent=2);stream.write('\n');stream.flush();os.fsync(stream.fileno())
    os.replace(temporary,path)
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(directory)
    finally:os.close(directory)


def load_inputs(plan_path,payload_path,stage2_proof):
    plan=json.loads(plan_path.read_text());payload=payload_path.read_bytes();proof=json.loads(stage2_proof.read_text())
    if (plan.get('actual_mutation_range')!=[hex(START),hex(END)] or plan.get('actual_mutation_sectors')!=54 or
        plan.get('sector_size')!=PAGE or plan.get('plugin_payload_sha256')!=PAYLOAD_SHA or sha(payload)!=PAYLOAD_SHA or
        len(payload)!=0x35dc8 or plan.get('config_page4000_approved') is not False or
        plan.get('target_window_sha256')!=TARGET_SHA or plan.get('original_window_sha256')!=ORIGINAL_WINDOW_SHA or
        proof.get('result')!=BOOT_PASS or not proof.get('next_original_boot_verified') or proof.get('cleanup_errors') or
        proof.get('flash_final',{}).get('normal_array_sha256')!=BASE_SHA):
        raise RuntimeError('Exact storage layout/payload/accepted original-boot prerequisite differs')
    base=bytearray(baseline())
    candidate=(ROOT/'research/realtek-usb-wifi/boot-storage/deep-pass/build/oneshot/candidate-sector-00002000.bin').read_bytes()
    if sha(candidate)!='85f1e4b977993bd3fc40572ca6cb2f71c90611018734cd974a16562774b19f32':raise RuntimeError('Known preserved one-shot image differs')
    base[0x2000:0x3000]=candidate;struct.pack_into('<II',base,0x5000,0x08002000,0xfffffffc)
    base=bytes(base);target=payload+b'\xff'*(END-START-len(payload))
    if sha(base)!=BASE_SHA or sha(base[START:END])!=ORIGINAL_WINDOW_SHA or sha(target)!=TARGET_SHA:
        raise RuntimeError('Original full-array baseline or exact padded target differs')
    pages=plan['pages']
    if len(pages)!=54:raise RuntimeError('Page manifest is incomplete')
    for item,offset in zip(pages,range(START,END,PAGE)):
        if (int(item['offset'],0)!=offset or item['bytes']!=PAGE or item['original_sha256']!=sha(base[offset:offset+PAGE]) or
            item['target_sha256']!=sha(target[offset-START:offset-START+PAGE])):
            raise RuntimeError('Per-sector original/target proof differs')
    return plan,base,target


def authorized_resume(path,base,target):
    if path is None:return None
    data=json.loads(path.read_text())
    installed=base[:START]+target+base[END:]
    if (data.get('schema')!=SCHEMA or data.get('payload_sha256')!=PAYLOAD_SHA or data.get('target_window_sha256')!=TARGET_SHA or
        data.get('preserved_base_sha256')!=BASE_SHA or data.get('initial_window_kind')not in('original','plugin') or
        data.get('authorized_initial_array_sha256')!=sha(base if data.get('initial_window_kind')=='original'else installed)):
        raise RuntimeError('Resume journal is not from this exact payload/baseline/window')
    touched=data.get('destructive_sectors')
    if not isinstance(touched,list) or any(not isinstance(x,str)for x in touched):raise RuntimeError('Invalid destructive sector journal')
    addresses={int(x,0)for x in touched}
    if any(x not in range(START,END,PAGE)for x in addresses):raise RuntimeError('Resume journal broadens the exact54sector whitelist')
    return {'kind':data['initial_window_kind'],'touched':addresses,'authorized_sha256':data['authorized_initial_array_sha256']}


def classify_array(data,base,target,resume=None):
    if len(data)!=FLASH_SIZE or data[:START]!=base[:START] or data[END:]!=base[END:]:
        raise RuntimeError('Immutable Boot/OEM/candidate/counters/metadata/CD structures/marker or outside-window bytes differ')
    window=data[START:END]
    if window==base[START:END]:return 'original'
    if window==target:return 'plugin'
    if resume is None:raise RuntimeError('Partial/unknown overlay requires its exact prior destructive-operation journal')
    source=base[START:END]if resume['kind']=='original'else target
    for offset in range(START,END,PAGE):
        if offset not in resume['touched'] and window[offset-START:offset-START+PAGE]!=source[offset-START:offset-START+PAGE]:
            raise RuntimeError('An unjournaled sector differs from the authorized initial image')
    return 'journaled_partial'


class StorageWriter:
    """Only exact sector erase and target word PROGRAM, no general command API."""
    def __init__(self,dev,base,target,repair,journal,approved_overlay):
        if (sha(base)!=BASE_SHA or sha(approved_overlay)!=TARGET_SHA or
            target not in(approved_overlay,base[START:END])):
            raise ValueError('Only this known scan payload or the exact original overlay can be programmed')
        self.dev=dev;self.base=base;self.target=target;self.repair=set(repair);self.journal=journal
        self.approved=approved_overlay
        self.erased=set();self.halted=False
    def transact(self,offset,word=None):
        if self.halted:raise RuntimeError('Previous storage operation failed; stop instead of blind retry')
        if offset&3 or not START<=offset<END:raise ValueError('Outside exact plugin sector range')
        if word is None:
            if offset%PAGE:raise ValueError('Erase must identify one exact4KiB sector')
            page=self.dev.read(MAPPED+offset,PAGE)
            expected=self.target[offset-START:offset-START+PAGE]
            original=self.base[offset:offset+PAGE]
            approved=self.approved[offset-START:offset-START+PAGE]
            if page not in(original,approved,expected) and offset not in self.repair:
                raise RuntimeError('Refusing erase of unknown, unjournaled data')
            self.journal('erase_intent',offset=hex(offset))
            fields=((0x80f8,offset),(0x806c,0x82000000))
        else:
            page=offset&~(PAGE-1)
            if page not in self.erased:raise ValueError('PROGRAM requires this writer to verify exact sector erase first')
            expected=struct.unpack_from('<I',self.target,offset-START)[0]
            if word!=expected:raise ValueError('PROGRAM word differs from exact chosen image')
            old=self.dev.read_flash32(offset)
            if old==word:return False
            if old!=0xffffffff:raise RuntimeError('Nonblank word is not blindly reprogrammed')
            fields=((0x80f8,offset),(0x809c,word),(0x806c,0x81000000))
        try:
            for register,value in fields:
                if self.dev.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:
                    raise RuntimeError('Truncated bounded native storage operation')
                self.dev.controls+=1
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                control=self.dev._read_control32(0x806c)
                if control==0xeaeaeaea:raise RuntimeError('Native bridge returned the failure sentinel; stop without further polling')
                if not control&0x80000000:break
                time.sleep(0.001)
            else:raise TimeoutError('Native storage operation timed out; never retry blindly')
            if word is None:
                if self.dev.read(MAPPED+offset,PAGE)!=b'\xff'*PAGE:raise RuntimeError('Full sector erase readback differs')
                self.erased.add(offset)
            elif self.dev.read_flash32(offset)!=word:raise RuntimeError('PROGRAM word readback differs')
        except BaseException:self.halted=True;raise
        return True
    def apply(self):
        for offset in range(START,END,PAGE):
            expected=self.target[offset-START:offset-START+PAGE]
            if self.dev.read(MAPPED+offset,PAGE)==expected:
                self.journal('sector_identical_skip',offset=hex(offset));continue
            if self.dev.read_mem32(CALLBACK)!=ORIGINAL or self.dev.read_mem32(WDT)>>16&255==0xa5:
                raise RuntimeError('Original maintenance/watchdog ownership changed')
            self.transact(offset)
            programmed=0
            for at in range(0,PAGE,4):
                value=struct.unpack_from('<I',expected,at)[0]
                if value!=0xffffffff:programmed+=int(self.transact(offset+at,value))
            if self.dev.read(MAPPED+offset,PAGE)!=expected:self.halted=True;raise RuntimeError('Whole programmed sector differs')
            self.journal('sector_verified',offset=hex(offset),program_words=programmed)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--storage-plan',type=Path,required=True);p.add_argument('--payload',type=Path,required=True)
    p.add_argument('--stage2-proof',type=Path,required=True);p.add_argument('--mode',choices=('install','restore'),default='install')
    p.add_argument('--resume-log',type=Path);p.add_argument('--run',action='store_true');args=p.parse_args()
    if not args.run:p.error('Explicit --run is required after root review and actual USB recovery')
    if args.mode=='install'and SAFE_SCAN_REVIEW_PENDING:
        p.error('Safe scan storage is offline pending root review of factory-mode and tickless proofs; no USB access is enabled')
    plan,base,plugin=load_inputs(args.storage_plan,args.payload,args.stage2_proof)
    resume=authorized_resume(args.resume_log,base,plugin)
    desired=plugin if args.mode=='install'else base[START:END]
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-scan-storage-'+args.mode);out.mkdir(parents=True)
    result={'schema':SCHEMA,'started_utc':stamp,'result':'in_progress','mode':args.mode,'payload_sha256':PAYLOAD_SHA,
            'target_window_sha256':TARGET_SHA,'preserved_base_sha256':BASE_SHA,'nvm_write_attempted':False,
            'metadata_or_counter_or_config_write':False,'efuse_write_attempted':False,'boot_activation_attempted':False,
            'physical_cold_boot_verified':False,'radio_hardware_verified':False,'destructive_sectors':[],
            'events':[],'cleanup_errors':[],'resume_source':str(args.resume_log)if args.resume_log else None}
    def save():durable_json(out/'result.json',result)
    def journal(action,**fields):
        if action=='erase_intent':
            result['nvm_write_attempted']=True
            if fields['offset']not in result['destructive_sectors']:result['destructive_sectors'].append(fields['offset'])
        result['events'].append({'action':action,**fields});save()
        if action=='sector_verified':print(json.dumps(result['events'][-1]),flush=True)
    def array(dev,label):
        data=dev.read(MAPPED,FLASH_SIZE,progress=lambda count,total:print(json.dumps({'phase':label,'verified_bytes':count,'total':total}),flush=True)if count%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;print('Evidence:',out,flush=True);save()
    try:
        dev=enter_recovered_receiver(time.monotonic()+10,result,save)
        result['identity'],_=original_identity(dev,out);result['heap']=verify_heap(dev)
        if dev.read_mem32(WDT)>>16&255==0xa5 or dev.read_mem32(0x10005eb0)!=0xbf004770:
            raise RuntimeError('Original Idle/watchdog ownership is not available')
        if dev.read_mem32(0x400002d8)&1 or dev.read_mem32(0x400002fc)&8:raise RuntimeError('Raw-array OTF/RDP assumption differs')
        before=array(dev,'full-array-before');kind=classify_array(before,base,plugin,resume)
        partial=kind=='journaled_partial'
        result['initial_window_kind']=resume['kind']if partial else kind
        result['authorized_initial_array_sha256']=resume['authorized_sha256']if partial else sha(before)
        result['destructive_sectors']=[hex(x)for x in sorted(resume['touched'])]if partial else[]
        (out/'window-before.private.bin').write_bytes(before[START:END]);result['current_array_before_sha256']=sha(before);save()
        writer=StorageWriter(dev,base,desired,resume['touched']if partial else(),journal,plugin)
        writer.apply()
        after=array(dev,'full-array-after');expected=base[:START]+desired+base[END:]
        if after!=expected:raise RuntimeError('Final full-array check differs inside or outside the exact54sectors')
        result['final_array_sha256']=sha(after);result['full_array_verified']=True
        result['original_boot_app_candidate_metadata_counters_scratch_marker_preserved']=True
        result['driver_iso_state']='original_restored'if args.mode=='restore'else'volume_structures_preserved_but_SetupInstall_exe_overlay_reclaimed'
        result['result']='scan_payload_stored_no_activation'if args.mode=='install'else'original_iso_window_restored'
    except Exception as error:result['result']='failed';result['error']=str(error)
    finally:
        if dev is not None:dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if result['cleanup_errors']:result['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in result.items()if k!='events'},indent=2),flush=True)
    return 0 if result['result']in('scan_payload_stored_no_activation','original_iso_window_restored') else 1


if __name__=='__main__':raise SystemExit(main())
