#!/usr/bin/env python3
"""Offline-review-gated management-only resident migration: FC -> F8.

Only sector2000 may be erased/rebuilt while FC still selects the original App.
After full-array verification, one final PROGRAM clears selector bit2 (FC->F8).
Original Boot/App, pointer5000, counters3000, scratch4000 and all other bytes
remain exact. No automatic RF/MCE/business launch or restoration is supplied.
This candidate shares30000..32000 with temporary launchers and is exclusive.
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
from install_rtl8710bu_scan_safe_storage import load_inputs as load_scan_inputs,durable_json,MAPPED,FLASH_SIZE

CANDIDATE=0x2000;PAGE=4096;POINTER=0x5000;SELECT=0x5004
FC=0xfffffffc;F8=0xfffffff8;F0=0xfffffff0
TARGET_SHA='d686a116fff8ab7f45d67e8dc440558b29aca49c1af3a254768ec728e79129b5'
OLD_SHA='85f1e4b977993bd3fc40572ca6cb2f71c90611018734cd974a16562774b19f32'
SCHEMA='RWK_RESIDENT_MIGRATION2'
MIGRATION_LIVE_REVIEW_PENDING=True


def sha(data):return hashlib.sha256(data).hexdigest()


def load_artifacts(build,model_path):
    plan=json.loads((build/'install-plan.json').read_text());proof=json.loads(model_path.read_text())
    page=(build/'candidate-sector-00002000.bin').read_bytes();ram=(build/'ram-payload.bin').read_bytes();resident=(build/'resident.bin').read_bytes()
    header=lambda n,d:b'81958711'+struct.pack('<II',n,d)+b'\xff'*16
    expected=header(0,0x08002020)+header(len(ram),0x10005000)+ram
    expected+=b'\xff'*(PAGE-len(expected))
    if(len(page)!=PAGE or page!=expected or sha(page)!=TARGET_SHA or plan.get('candidate_sha256')!=TARGET_SHA or
       plan.get('mode')!='resident'or plan.get('migration_version')!=2 or plan.get('management_version')!='0x00020000'or
       plan.get('libc_sbrk_exclusive_ceiling')!='0x10020000'or plan.get('management_only_no_business_task')is not True or
       sha(ram)!=plan.get('ram_payload_sha256')or sha(resident)!=plan.get('resident_sha256')or ram[-len(resident):]!=resident or
       not proof.get('passed')or proof.get('candidate_sha256')!=TARGET_SHA or proof.get('resident_sha256')!=sha(resident)or
       proof.get('ram_payload_sha256')!=sha(ram)or proof.get('inactive_FC_interruption_states',0)<1593 or proof.get('groups_passed',0)<14 or
       not proof.get('FC_to_F8_activation_confirmed')or not proof.get('F8_to_F0_wrapper_fallback_confirmed')or
       not proof.get('header_rejection_itself_does_not_clear_F8')or not any(
           case.get('case')=='management_op3_F0_ack_and_known_short_WDT'and case.get('watchdog_word')=='0x50a5001f'
           for case in proof.get('cases',[]))):
        raise RuntimeError('Exact cap20000 management-only resident and actual Boot migration proof required')
    return plan,page


def source_bases():
    """Only two exact known arrays, preserving an already stored safe scan."""
    directory=ROOT/'research/realtek-usb-wifi/boot-storage/iso-reclaim/safe-scan'
    _,base,scan=load_scan_inputs(directory/'storage-plan.json',
        ROOT/'firmware/rtl8710bu-wifi-hid/build-plugin-rom2-scan-safe/ACTUAL_ROM2_SCAN_REVIEW_DO_NOT_INSTALL.bin',
        ROOT/'research/realtek-usb-wifi/live/20261210T073253180359Z-stage2-boot/result.json')
    return {'factory_ISO':base,'stored_safe_scan':base[:0x100000]+scan+base[0x136000:]}


def resume_authorization(path,bases):
    if path is None:return None
    record=json.loads(path.read_text());kind=record.get('source_kind')
    if(record.get('schema')!=SCHEMA or record.get('candidate_sha256')!=TARGET_SHA or kind not in bases or
       record.get('authorized_source_sha256')!=sha(bases[kind])or record.get('erase_intent')is not True or
       record.get('erase_sectors')!=['0x2000']):
        raise RuntimeError('Repair requires this exact source/candidate journal with only2000 erase intent')
    return kind


def inspect_image(current,bases,target,resume=None):
    if len(current)!=FLASH_SIZE:raise RuntimeError('Incomplete full-array snapshot')
    page=current[CANDIDATE:CANDIDATE+PAGE];selection=struct.unpack_from('<I',current,SELECT)[0]
    if selection not in(FC,F8,F0):raise RuntimeError('Only known FC/F8/F0 selector states are admitted')
    kinds=[]
    for name,base in bases.items():
        expected=bytearray(base);expected[CANDIDATE:CANDIDATE+PAGE]=page;struct.pack_into('<I',expected,SELECT,selection)
        if current==expected:kinds.append(name)
    if len(kinds)!=1:raise RuntimeError('Original Boot/App/pointer/counters/scratch/ISO-or-approved-scan/marker differs')
    kind=kinds[0]
    if sha(page)==OLD_SHA:
        if selection!=FC:raise RuntimeError('Old one-shot page with a different selector is not the accepted source state')
        state='old_oneshot'
    elif page==target:state='new_staged'if selection==FC else'new_selected'if selection==F8 else'new_fallback'
    elif selection==FC and resume==kind:state='journaled_partial'
    else:raise RuntimeError('Unknown candidate page requires its exact pre-erase journal and FC selection')
    return {'source_kind':kind,'candidate_state':state,'selection':hex(selection),'normal_array_sha256':sha(current)}


class MigrationWriter:
    def __init__(self,dev,base,target,journal,repair=False):
        known=source_bases()
        if base not in known.values()or sha(target)!=TARGET_SHA:raise ValueError('Exact approved source array and resident required')
        self.dev=dev;self.base=base;self.target=target;self.journal=journal;self.repair=repair
        self.erased=False;self.page_verified=False;self.array_verified=False;self.halted=False
    def ownership(self):
        if(self.dev.read_flash32(POINTER)!=0x08002000 or self.dev.read_flash32(SELECT)!=FC or
           self.dev.read_mem32(CALLBACK)!=ORIGINAL or self.dev.read_mem32(WDT)>>16&255==0xa5):
            raise RuntimeError('Migration requires original maintenance ownership and exact inactive FC/pointer')
    def native(self,offset,value=None):
        if self.halted:raise RuntimeError('Previous command failed; no blind retries')
        self.ownership()
        if offset!=SELECT and(self.page_verified or self.array_verified):raise ValueError('Candidate writes close after whole-page verification')
        if value is None:
            if offset!=CANDIDATE:raise ValueError('Only exact candidate2000 sector erase is available')
            current=self.dev.read(MAPPED+CANDIDATE,PAGE)
            if sha(current)!=OLD_SHA and current!=self.target and not self.repair:raise RuntimeError('Unknown page cannot be erased without its prior journal')
            self.journal('erase_intent',offset='0x2000')
            fields=((0x80f8,CANDIDATE),(0x806c,0x82000000))
        elif offset==SELECT:
            if not self.page_verified or not self.array_verified or value!=F8:raise ValueError('FC->F8 is the final full-array-verified commit only')
            if self.dev.read(MAPPED+CANDIDATE,PAGE)!=self.target:raise RuntimeError('Candidate changed before final activation')
            self.journal('activation_intent',offset=hex(SELECT),before=hex(FC),value=hex(F8))
            fields=((0x80f8,SELECT),(0x809c,F8),(0x806c,0x81000000))
        else:
            if not self.erased or offset&3 or not CANDIDATE<=offset<CANDIDATE+PAGE:raise ValueError('Only words in this verified-erased candidate page')
            expected=struct.unpack_from('<I',self.target,offset-CANDIDATE)[0]
            if value!=expected:raise ValueError('Candidate word differs from pinned bytes')
            current=self.dev.read_flash32(offset)
            if current==value:return False
            if current!=0xffffffff:raise RuntimeError('Refuse programming a different nonblank word')
            fields=((0x80f8,offset),(0x809c,value),(0x806c,0x81000000))
        try:
            for register,word in fields:
                if self.dev.dev.ctrl_transfer(0x40,5,register,0,word.to_bytes(4,'little'),timeout=1000)!=4:raise RuntimeError('Short bounded native command')
                self.dev.controls+=1
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                control=self.dev._read_control32(0x806c)
                if control==0xeaeaeaea:raise RuntimeError('Dead native bridge sentinel; stop immediately')
                if not control&0x80000000:break
                time.sleep(0.001)
            else:raise TimeoutError('Native command timeout; stop without retry')
            if value is None:
                if self.dev.read(MAPPED+CANDIDATE,PAGE)!=b'\xff'*PAGE:raise RuntimeError('Erase full-page readback failed')
                self.erased=True
            elif self.dev.read_flash32(offset)!=value:raise RuntimeError('PROGRAM word readback failed')
        except BaseException:self.halted=True;raise
        return True
    def prepare(self):
        self.ownership()
        if self.dev.read(MAPPED+CANDIDATE,PAGE)!=self.target:
            self.native(CANDIDATE)
            for at in range(0,PAGE,4):
                word=struct.unpack_from('<I',self.target,at)[0]
                if word!=0xffffffff:self.native(CANDIDATE+at,word)
        if self.dev.read(MAPPED+CANDIDATE,PAGE)!=self.target:self.halted=True;raise RuntimeError('Whole candidate verification failed')
        self.page_verified=True;self.journal('candidate_verified',sha256=TARGET_SHA)
    def authorize(self,current):
        expected=self.base[:CANDIDATE]+self.target+self.base[CANDIDATE+PAGE:]
        if not self.page_verified or current!=expected:raise RuntimeError('Whole array must match while FC still selects original')
        self.array_verified=True;self.journal('whole_array_before_commit_verified',sha256=sha(current))
    def activate(self):return self.native(SELECT,F8)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--model',type=Path,required=True);parser.add_argument('--resume-log',type=Path)
    parser.add_argument('--activate',action='store_true');parser.add_argument('--verify-only',action='store_true');parser.add_argument('--run',action='store_true')
    args=parser.parse_args()
    if not args.run:parser.error('Explicit --run required')
    if MIGRATION_LIVE_REVIEW_PENDING:parser.error('Resident migration remains offline until root reviews same-build RAM and actual safe RF/MCE evidence; no USB opened')
    _,candidate=load_artifacts(args.build,args.model);bases=source_bases();resume=resume_authorization(args.resume_log,bases)
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-resident-migration');out.mkdir(parents=True)
    result={'schema':SCHEMA,'started_utc':stamp,'result':'in_progress','candidate_sha256':TARGET_SHA,
            'nvm_write_attempted':False,'erase_intent':False,'erase_sectors':[],'events':[],'cleanup_errors':[],
            'business_launch_attempted':False,'physical_cold_boot_verified':False,'boot_verified':False}
    def save():durable_json(out/'result.json',result)
    def journal(action,**fields):
        if action in('erase_intent','activation_intent'):result['nvm_write_attempted']=True
        if action=='erase_intent':result['erase_intent']=True;result['erase_sectors']=['0x2000']
        result['events'].append({'action':action,**fields});save()
    def array(dev,label):
        data=dev.read(MAPPED,FLASH_SIZE);(out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;print('Evidence:',out,flush=True);save()
    try:
        dev=enter_recovered_receiver(time.monotonic()+10,result,save);result['identity'],_=original_identity(dev,out)
        result['heap']=verify_heap(dev)
        if dev.read_mem32(WDT)>>16&255==0xa5 or dev.read_mem32(0x1000106c)!=0x100064c5 or dev.read_mem32(0x10005eb0)!=0xbf004770:
            raise RuntimeError('No other resident/launcher/watchdog owner may be active')
        if dev.read_mem32(0x400002d8)&1 or dev.read_mem32(0x400002fc)&8:
            raise RuntimeError('Raw-array OTF/RDP assumptions differ')
        before=array(dev,'normal-array-before');state=inspect_image(before,bases,candidate,resume);result['before']=state
        kind=state['source_kind'];result['source_kind']=kind;result['authorized_source_sha256']=sha(bases[kind]);save()
        if args.verify_only or state['selection']!=hex(FC):
            result['result']='known_candidate_preserved_without_reactivation';result['activation_skipped']=True
        else:
            writer=MigrationWriter(dev,bases[kind],candidate,journal,state['candidate_state']=='journaled_partial')
            writer.prepare();prepared=array(dev,'normal-array-prepared');writer.authorize(prepared)
            if args.activate:writer.activate()
            final=array(dev,'normal-array-final');expected=bytearray(bases[kind]);expected[CANDIDATE:CANDIDATE+PAGE]=candidate
            struct.pack_into('<I',expected,SELECT,F8 if args.activate else FC)
            if final!=expected:raise RuntimeError('Final full-array verification differs')
            result['final_array_sha256']=sha(final);result['full_array_verified']=True
            result['result']='resident_selected_warm_boot_pending'if args.activate else'resident_staged_original_selection_preserved'
        result['counters_scratch_pointer_original_boot_app_and_other_bytes_preserved']=True
    except Exception as error:result['result']='failed';result['error']=str(error)
    finally:
        if dev is not None:dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if result['cleanup_errors']:result['result']='recovery_required'
        save();print(json.dumps({k:v for k,v in result.items()if k!='events'},indent=2),flush=True)
    return 0 if result['result']in('known_candidate_preserved_without_reactivation','resident_selected_warm_boot_pending','resident_staged_original_selection_preserved')else 1


if __name__=='__main__':raise SystemExit(main())
