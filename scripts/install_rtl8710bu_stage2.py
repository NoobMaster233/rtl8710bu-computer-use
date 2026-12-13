#!/usr/bin/env python3
"""Install only the captured-ROM2 one-shot wrapper, commit selection last.

Root owns actual USB execution. This tool has no ERASE, status/OTP/eFuse-write,
or original Boot/App/ISO program operation. It preserves the successful tail
marker. A whole known candidate is idempotent; unknown partial data is refused.
Activation is only FF->FE, one future trial. The candidate itself disarms FE->FC
before starting its original-App wrapper. This file makes no cold-boot claim.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import time

from check_rtl8710bu_stage2_ram import ROOT, PASS as RAM_PASS, load_artifacts, verify_heap
from check_rtl8710bu_watchdog import CALLBACK, ORIGINAL, WDT, original_identity, enter_recovered_receiver
from test_rtl8710bu_flash import GOLDEN, GOLDEN_SHA, FLASH_SIZE, MARKER, SECTOR

CANDIDATE=0x2000
COUNTERS=0x3000
SECTOR_SIZE=0x1000
POINTER=0x5000
SELECT=0x5004
MAPPED=0x08000000
ACTIVE=0xfffffffe
ORIGINAL_SELECT=0xfffffffc
INSTALLED='one_shot_candidate_installed_and_selected'
PRESERVED='known_candidate_preserved_without_reactivation'


def sha(data):return hashlib.sha256(data).hexdigest()


def load_candidate(build,thunks,emulation,ram_proof):
    plan,symbols,code,manifest,images=load_artifacts(build,thunks)
    candidate=(build/'candidate-sector-00002000.bin').read_bytes()
    ram=(build/'ram-payload.bin').read_bytes()
    def header(length,destination):return b'81958711'+struct.pack('<II',length,destination)+b'\xff'*16
    expected=header(0,MAPPED+CANDIDATE+32)+header(len(ram),0x10005000)+ram
    expected+=b'\xff'*(SECTOR_SIZE-len(expected))
    if (len(candidate)!=SECTOR_SIZE or candidate!=expected or sha(candidate)!=plan['candidate_sha256'] or
        sha(ram)!=plan['ram_payload_sha256'] or ram[-len(code):]!=code or
        (build/'counter-sector-00003000.bin').read_bytes()!=b'\xff'*SECTOR_SIZE):
        raise RuntimeError('One-shot image header/payload/padding identity mismatch')
    proof=json.loads(emulation.read_text())
    binding=proof.get('artifact_sha256',{}).get('oneshot',{})
    if (not proof.get('offline_emulator_only') or proof.get('cases_passed',0)<14 or
        proof.get('compiled_unary_parser_cases',0)<2140 or
        binding.get('candidate-sector-00002000.bin')!=sha(candidate) or
        binding.get('ram-payload.bin')!=sha(ram) or binding.get('resident.bin')!=sha(code)):
        raise RuntimeError('Actual ROM2 boot emulation does not bind the exact candidate')
    live=json.loads(ram_proof.read_text())
    if (live.get('result')!=RAM_PASS or live.get('resident_sha256')!=sha(code) or
        live.get('attach_sha256')!=manifest['attach']['sha256'] or live.get('reset_sha256')!=manifest['reset']['sha256'] or
        not live.get('attach_query_detach_verified') or not live.get('warm_recovery_verified') or
        not live.get('flash_marker_preserved') or live.get('nvm_write_attempted') is not False or live.get('cleanup_errors')):
        raise RuntimeError('Actual same-build RAM attach/detach/warm gate is missing')
    return plan,candidate


def baseline():
    golden=GOLDEN.read_bytes()
    if len(golden)!=FLASH_SIZE or sha(golden)!=GOLDEN_SHA:
        raise RuntimeError('Full original normal-array backup SHA mismatch')
    if golden[CANDIDATE:CANDIDATE+SECTOR_SIZE]!=b'\xff'*SECTOR_SIZE or golden[COUNTERS:COUNTERS+SECTOR_SIZE]!=b'\xff'*SECTOR_SIZE:
        raise RuntimeError('Original candidate/counter sectors were not blank')
    image=bytearray(golden);image[SECTOR:SECTOR+len(MARKER)]=MARKER
    return bytes(image)


def inspect_image(current,base,candidate):
    """Full-array proof: only an entire known candidate and exact metadata vary."""
    if len(current)!=FLASH_SIZE:raise RuntimeError('Incomplete normal-array read')
    page=current[CANDIDATE:CANDIDATE+SECTOR_SIZE]
    if page==b'\xff'*SECTOR_SIZE:kind='blank'
    elif page==candidate:kind='known_candidate'
    else:raise RuntimeError('Unknown or partial candidate sector; no erase/repair is authorized here')
    pointer,select=struct.unpack_from('<II',current,POINTER)
    if pointer not in (0xffffffff,MAPPED+CANDIDATE) or select not in (0xffffffff,ACTIVE,ORIGINAL_SELECT):
        raise RuntimeError('Unknown OTA metadata; refusing activation or automatic repair')
    if (pointer==0xffffffff and select!=0xffffffff) or (kind=='blank' and (pointer,select)!=(0xffffffff,0xffffffff)):
        raise RuntimeError('OTA pointer/selection/candidate combination is not a known install state')
    expected=bytearray(base);expected[CANDIDATE:CANDIDATE+SECTOR_SIZE]=page
    struct.pack_into('<II',expected,POINTER,pointer,select)
    if current!=expected:
        mismatch=next(i for i,(a,b)in enumerate(zip(current,expected))if a!=b)
        raise RuntimeError(f'Original Boot/App/ISO/counters/marker changed at normal-array offset {mismatch:#x}')
    return {'candidate':kind,'pointer':hex(pointer),'selection':hex(select),'normal_array_sha256':sha(current)}


class CandidateProgrammer:
    """Native PROGRAM only, exact candidate words and a two-word commit plan."""
    def __init__(self,dev,candidate,journal):
        self.dev=dev;self.candidate=candidate;self.journal=journal
        self.candidate_verified=False;self.array_verified=False;self.pointer_verified=False;self.halted=False

    def program_word(self,offset,value):
        if self.halted:raise RuntimeError('Previous program failed; never retry blindly')
        if offset&3:raise ValueError('Unaligned normal-array word')
        if CANDIDATE<=offset<CANDIDATE+SECTOR_SIZE:
            if self.candidate_verified:raise ValueError('Candidate programming is closed before metadata commit')
            expected=struct.unpack_from('<I',self.candidate,offset-CANDIDATE)[0]
            if value!=expected:raise ValueError('Word is not the exact reviewed candidate')
        elif offset==POINTER:
            if not self.candidate_verified or not self.array_verified or value!=MAPPED+CANDIDATE:
                raise ValueError('Candidate must be fully verified before its pointer')
        elif offset==SELECT:
            if not self.candidate_verified or not self.array_verified or not self.pointer_verified or value!=ACTIVE:
                raise ValueError('Selection is the final commit after candidate and pointer verification')
        else:raise ValueError('Outside candidate and two exact metadata word whitelist')
        old=self.dev.read_flash32(offset)
        if old==value:return False
        if old!=0xffffffff or old&value!=value:
            raise ValueError('Only an untouched blank word or identical known word is accepted')
        # Both metadata words must remain uncommitted until this exact phase.
        pointer=self.dev.read_flash32(POINTER);select=self.dev.read_flash32(SELECT)
        if select!=0xffffffff or (offset!=SELECT and pointer not in (0xffffffff,MAPPED+CANDIDATE)):
            raise RuntimeError('OTA metadata changed while installing')
        if offset==SELECT and pointer!=MAPPED+CANDIDATE:raise RuntimeError('Candidate pointer was not retained')
        self.journal('program_word',offset=hex(offset),before=hex(old),value=hex(value))
        try:
            for register,word in ((0x80f8,offset),(0x809c,value),(0x806c,0x81000000)):
                if self.dev.dev.ctrl_transfer(0x40,5,register,0,word.to_bytes(4,'little'),timeout=1000)!=4:
                    raise RuntimeError('Truncated native PROGRAM command')
                self.dev.controls+=1
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                if not self.dev._read_control32(0x806c)&0x80000000:break
                time.sleep(0.001)
            else:raise TimeoutError('Native PROGRAM timed out; target primitive may still be running')
            if self.dev.read_flash32(offset)!=value:raise RuntimeError('Native PROGRAM readback mismatch')
        except BaseException:
            self.halted=True;raise
        return True

    def prepare(self):
        for offset in range(0,SECTOR_SIZE,4):
            self.program_word(CANDIDATE+offset,struct.unpack_from('<I',self.candidate,offset)[0])
        if self.dev.read(MAPPED+CANDIDATE,SECTOR_SIZE)!=self.candidate:
            self.halted=True;raise RuntimeError('Whole candidate sector readback mismatch')
        self.candidate_verified=True

    def authorize_commit(self,full_array,base):
        if not self.candidate_verified:raise ValueError('Whole candidate verification is required')
        state=inspect_image(full_array,base,self.candidate)
        if state['candidate']!='known_candidate' or int(state['selection'],0)!=0xffffffff:
            raise RuntimeError('Full array must contain the verified candidate with original selection')
        self.array_verified=True

    def commit(self):
        if not self.candidate_verified or not self.array_verified:
            raise ValueError('Candidate and full original-region verification are required')
        self.program_word(POINTER,MAPPED+CANDIDATE)
        if self.dev.read_flash32(POINTER)!=MAPPED+CANDIDATE:raise RuntimeError('Candidate pointer verification failed')
        self.pointer_verified=True
        self.program_word(SELECT,ACTIVE)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--thunks',type=Path,required=True)
    p.add_argument('--emulation',type=Path,required=True);p.add_argument('--ram-proof',type=Path,required=True)
    p.add_argument('--verify-only',action='store_true');p.add_argument('--run',action='store_true')
    args=p.parse_args()
    if not args.run:p.error('Explicit --run is required')
    plan,candidate=load_candidate(args.build,args.thunks,args.emulation,args.ram_proof)
    base=baseline();os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-stage2-install');out.mkdir(parents=True)
    result={'started_utc':stamp,'result':'in_progress','mode':'oneshot','candidate_sha256':sha(candidate),
            'resident_sha256':plan['resident_sha256'],'nvm_write_attempted':False,'efuse_write_attempted':False,
            'erase_attempted':False,'physical_cold_boot_verified':False,'boot_verified':False,'events':[],
            'cleanup_errors':[],'ram_prerequisite':str(args.ram_proof)}
    def save():(out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    def journal(action,**fields):
        result['nvm_write_attempted']=True;result['events'].append({'action':action,**fields});save()
    def read_array(dev,label):
        data=dev.read(MAPPED,FLASH_SIZE,progress=lambda count,total:print(json.dumps({'phase':label,'verified_bytes':count,'total':total}),flush=True)if count%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;print('Evidence:',out,flush=True);save()
    try:
        dev=enter_recovered_receiver(time.monotonic()+10,result,save)
        result['identity'],_=original_identity(dev,out);result['heap']=verify_heap(dev)
        if dev.read_mem32(WDT)>>16&255==0xa5:raise RuntimeError('Another watchdog owner is active')
        if dev.read_mem32(0x400002d8)&1 or dev.read_mem32(0x400002fc)&8:
            raise RuntimeError('OTF/RDP state invalidates raw-array assumptions')
        before=read_array(dev,'normal-array-before');state=inspect_image(before,base,candidate)
        result['before']=state;save()
        if args.verify_only or int(state['selection'],0)!=0xffffffff:
            result['result']=PRESERVED;result['activation_skipped']=True
        else:
            writer=CandidateProgrammer(dev,candidate,journal);writer.prepare()
            prepared=read_array(dev,'normal-array-candidate-verified')
            result['prepared']=inspect_image(prepared,base,candidate)
            if prepared[SELECT:SELECT+4]!=b'\xff'*4:raise RuntimeError('Candidate became active before the final commit')
            result['candidate_and_all_original_regions_verified_before_commit']=True;save()
            writer.authorize_commit(prepared,base)
            writer.commit()
            final=read_array(dev,'normal-array-after');result['after']=inspect_image(final,base,candidate)
            if struct.unpack_from('<II',final,POINTER)!=(MAPPED+CANDIDATE,ACTIVE):
                raise RuntimeError('Final one-shot commit verification failed')
            result['result']=INSTALLED
        result['original_boot_app_iso_counters_marker_preserved']=True
        result['warm_boot_pending']=True
    except Exception as error:result['result']='failed';result['error']=str(error)
    finally:
        if dev is not None:dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if result['cleanup_errors']:result['result']='cleanup_failed'
        save();print(json.dumps({k:v for k,v in result.items()if k!='events'},indent=2),flush=True)
    return 0 if result['result']in(INSTALLED,PRESERVED)else 1


if __name__=='__main__':raise SystemExit(main())
