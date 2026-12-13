#!/usr/bin/env python3
"""One-shot Flash wrapper warm boot, health proof, and next-boot OEM recovery.

Host commands remain RAM-only. The installed candidate is expected to clear
the one selection bit FE->FC itself. No candidate/Boot/App/ISO Flash is erased
or restored. Physical cold-start acceptance is explicitly outside this test.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import struct
import time

from check_rtl8710bu_stage2_ram import (
    ROOT, BASE, END, SIZE, STATE, VFS, OEM_SBRK, LIMIT, THUNK, THUNK_BASE,
    RESET, RESET_MARKER, PREFIX, STATE_FIELDS, RamManager, load_artifacts,
    thunk_witness, verify_heap, digest,
)
from check_rtl8710bu_watchdog import (
    CALLBACK, ORIGINAL, WDT, STABLE_MASK, TEXT_BYTES, original_identity,
    port_identity, enter_recovered_receiver, recover_after_reset,
)
from install_rtl8710bu_stage2 import (
    load_candidate, baseline, inspect_image, INSTALLED, CANDIDATE, MAPPED,
    POINTER, SELECT, ACTIVE, ORIGINAL_SELECT, FLASH_SIZE,
)

PASS='one_shot_flash_wrapper_warm_health_and_next_original_boot_verified'


def branch_word(site,target):
    delta=((target&~1)-(site+4))&0xffffffff;s=(delta>>24)&1
    j1=((delta>>23)&1)^s^1;j2=((delta>>22)&1)^s^1
    return (0xf000|(s<<10)|((delta>>12)&1023))|((0x9000|(j1<<13)|(j2<<11)|((delta>>1)&2047))<<16)


def expected_runtime(reference,symbols):
    image=bytearray(reference[:TEXT_BYTES])
    for address,value in ((0x10006580,symbols['stage2_bounded_sbrk']|1),
                          (0x1000ae3c,symbols['stage2_irq']|1),
                          (0x10008e56,branch_word(0x10008e56,symbols['stage2_after_dongle_init']))):
        struct.pack_into('<I',image,address-0x10005000,value)
    return bytes(image)


def decode_boot_state(raw):
    if len(raw)!=128:raise ValueError('Boot witness length mismatch')
    state=dict(zip(STATE_FIELDS,struct.unpack_from('<28I',raw)))
    state['build']=raw[112:128].rstrip(b'\0').decode('ascii')
    if (state['magic'],state['version'],state['policy'],state['build'])!=(0x32533752,0x10000,0,'R871S2-ROM2-v001'):
        raise RuntimeError('Unknown one-shot boot version/state')
    return state


def verify_boot_state(raw):
    state=decode_boot_state(raw)
    if (state['phase']!=3 or state['error'] or state['ram_patch_count']!=3 or
        state['selection_before']!=ACTIVE or state['selection_after']!=ORIGINAL_SELECT or
        state['candidate_pointer']!=MAPPED+CANDIDATE or state['oem_crc32']!=0xee1ab768 or
        state['entry_lr']!=0x080009e7 or state['incoming_primask']not in(0,1) or
        not 0x10000000<=state['entry_sp']<0x10040000 or state['entry_sp']&3 or
        state['watchdog_owned'] or state['pending_reset'] or state['starts'] or state['successes']):
        raise RuntimeError('One-shot boot did not reach original dongle initialization and disarm safely')
    return state


def boot_residue(current,before,code,reset_image):
    if len(current)!=SIZE or len(before)!=SIZE:return False
    state_at=STATE-BASE;at=THUNK_BASE-BASE
    if (current[:len(code)]!=code or current[len(code):state_at]!=before[len(code):state_at] or
        current[state_at+128:at]!=before[state_at+128:at] or
        current[at+32:at+len(reset_image)]!=reset_image[32:] or
        current[at+len(reset_image):]!=before[at+len(reset_image):]):return False
    try:
        verify_boot_state(current[state_at:state_at+128])
        w=thunk_witness(current[at:at+32],RESET,RESET_MARKER)
    except(ValueError,UnicodeError,RuntimeError):return False
    return w['callback']==ORIGINAL and w['reset_armed']==1 and w['watchdog']&STABLE_MASK==0x50a5001f


def warm_reset(dev,symbols,reset_image,label,out,result,save):
    if dev.read_mem32(WDT)>>16&255==0xa5:raise RuntimeError('An existing watchdog is active before reset')
    manager=RamManager(dev,symbols)
    if dev.read_mem32(CALLBACK)not in(ORIGINAL,manager.irq):raise RuntimeError('Unknown IRQ owner before reviewed reset')
    initial=port_identity();record={'label':label,'enumeration_events':[],'expected_disconnect_errors':[]}
    result['resets'].append(record);save()
    manager.write(THUNK_BASE,reset_image)
    if dev.read(THUNK_BASE,len(reset_image))!=reset_image:raise RuntimeError('Reset thunk upload readback mismatch')
    manager.write32(CALLBACK,THUNK)
    record['_reset_monotonic']=time.monotonic();record['reset_trigger_attempted']=True;save()
    try:
        value=manager.fire(RESET);raw=dev.read(THUNK_BASE,32)
        (out/(label+'-reset-witness.private.bin')).write_bytes(raw)
        witness=thunk_witness(raw,RESET,value);record['witness']=witness
        if (value!=RESET_MARKER or witness['callback']!=ORIGINAL or witness['reset_armed']!=1 or
            witness['watchdog']&STABLE_MASK!=0x50a5001f):raise RuntimeError('Short reset was not armed')
    except Exception as error:
        record['command_or_witness_error']=str(error)
    # Never write the old device after this reset trigger, including failures.
    deadline=record['_reset_monotonic']+45
    record['recovered_usb']=recover_after_reset(dev,initial,deadline,record,save)
    fresh=enter_recovered_receiver(deadline,record,save)
    save();return fresh


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--thunks',type=Path,required=True)
    p.add_argument('--emulation',type=Path,required=True);p.add_argument('--ram-proof',type=Path,required=True)
    p.add_argument('--install-proof',type=Path,required=True);p.add_argument('--run',action='store_true')
    args=p.parse_args()
    if not args.run:p.error('Explicit --run is required')
    plan,candidate=load_candidate(args.build,args.thunks,args.emulation,args.ram_proof)
    _,symbols,code,_,images=load_artifacts(args.build,args.thunks)
    installation=json.loads(args.install_proof.read_text())
    if (installation.get('result')!=INSTALLED or installation.get('candidate_sha256')!=digest(candidate) or
        not installation.get('original_boot_app_iso_counters_marker_preserved') or installation.get('cleanup_errors')):
        raise RuntimeError('A matching completed one-shot installation is required')
    base=baseline();reference=(ROOT/'research/realtek-usb-wifi/analysis/app_ram.private.bin').read_bytes()
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-stage2-boot');out.mkdir(parents=True)
    result={'started_utc':stamp,'result':'in_progress','candidate_sha256':digest(candidate),
            'resident_sha256':digest(code),'host_nvm_write_attempted':False,'efuse_write_attempted':False,
            'expected_candidate_nvm_change':{'offset':'0x5004','before':hex(ACTIVE),'after':hex(ORIGINAL_SELECT)},
            'physical_cold_boot_verified':False,'firmware_uploaded_after_reset':False,
            'cleanup_errors':[],'resets':[],'install_prerequisite':str(args.install_proof)}
    def clean(value):
        if isinstance(value,dict):return{k:clean(v)for k,v in value.items()if not k.startswith('_')}
        if isinstance(value,list):return[clean(v)for v in value]
        return value
    def save():(out/'result.json').write_text(json.dumps(clean(result),indent=2)+'\n')
    def array(dev,label):
        data=dev.read(MAPPED,FLASH_SIZE,progress=lambda count,total:print(json.dumps({'phase':label,'verified_bytes':count,'total':total}),flush=True)if count%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;before=None;exposed=False;trial=False;print('Evidence:',out,flush=True);save()
    try:
        result['enumeration_events']=[];result['expected_disconnect_errors']=[]
        dev=enter_recovered_receiver(time.monotonic()+10,result,save)
        result['initial'],_=original_identity(dev,out);result['initial_heap']=verify_heap(dev)
        flash_before=array(dev,'normal-array-before');result['flash_before']=inspect_image(flash_before,base,candidate)
        if struct.unpack_from('<II',flash_before,POINTER)!=(MAPPED+CANDIDATE,ACTIVE):
            raise RuntimeError('One-shot candidate is not freshly selected; no automatic reactivation')
        before=dev.read(BASE,SIZE);(out/'resident-before.private.bin').write_bytes(before)
        exposed=True;dev=warm_reset(dev,symbols,images['reset'],'enter-oneshot',out,result,save)
        manager=RamManager(dev,symbols)
        if dev.read_mem32(CALLBACK)!=manager.irq or dev.read_mem32(VFS)!=manager.sbrk:
            raise RuntimeError('Warm boot did not retain the one-shot original-App wrapper')
        if dev.read_mem32(WDT)>>16&255==0xa5:raise RuntimeError('Original dongle health point did not release startup watchdog')
        if dev.read(BASE,len(code))!=code:raise RuntimeError('Flash boot resident code identity mismatch')
        if dev.read(0x10005000,TEXT_BYTES)!=expected_runtime(reference,symbols):
            raise RuntimeError('Original RAM App differs beyond the three planned wrapper patches')
        queries={op:manager.fire(PREFIX|op)for op in(0,1,2)}
        result['queries']={str(k):hex(v)for k,v in queries.items()}
        if queries!={0:0x32533752,1:STATE,2:0x10000}:raise RuntimeError('Boot management version/witness mismatch')
        raw=dev.read(STATE,128);(out/'boot-state.private.bin').write_bytes(raw)
        result['boot_state']=verify_boot_state(raw)
        after=array(dev,'normal-array-after-oneshot');result['flash_after_oneshot']=inspect_image(after,base,candidate)
        expected=bytearray(flash_before);struct.pack_into('<I',expected,SELECT,ORIGINAL_SELECT)
        if after!=expected:raise RuntimeError('Candidate changed more than the single disarm bit at5004')
        result['only_candidate_flash_change_verified']='5004 bit1 cleared FE->FC'
        trial=True;result['one_shot_warm_health_verified']=True;save()
    except Exception as error:result['error']=str(error);result['result']='failed';save()
    finally:
        if exposed and dev is not None:
            try:
                manager=RamManager(dev,symbols);callback=dev.read_mem32(CALLBACK)
                if callback==manager.irq:
                    if dev.read_flash32(SELECT)!=ORIGINAL_SELECT:raise RuntimeError('Candidate not disarmed; refusing an unbounded repeat boot')
                    # Keep VFS resident code intact until the next whole-CPU
                    # reset ends suspended sbrk frames. No live code erasure.
                    dev=warm_reset(dev,symbols,images['reset'],'return-original',out,result,save)
                elif callback!=ORIGINAL:raise RuntimeError('Unknown callback during original-boot recovery')
                result['recovered'],_=original_identity(dev,out,True);result['recovered_heap']=verify_heap(dev)
                final=array(dev,'normal-array-final');result['flash_final']=inspect_image(final,base,candidate)
                if struct.unpack_from('<II',final,POINTER)!=(MAPPED+CANDIDATE,ORIGINAL_SELECT):
                    raise RuntimeError('Original selection was not preserved')
                current=dev.read(BASE,SIZE);(out/'resident-after-original.private.bin').write_bytes(current)
                if before is not None and current==before:result['scratch_restored_verified']=True
                elif before is not None and boot_residue(current,before,code,images['reset']) and dev.read_mem32(WDT)>>16&255!=0xa5:
                    manager=RamManager(dev,symbols);manager.write(BASE,before)
                    if dev.read(BASE,SIZE)!=before:raise RuntimeError('Full8KiB known boot-residue restore mismatch')
                    result['scratch_restored_verified']=True
                else:result['scratch_cleanup']='new_boot_state_preserved_no_overwrite'
                result['next_original_boot_verified']=True
            except Exception as error:result['cleanup_errors'].append(str(error))
        if dev is not None:
            dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if result['cleanup_errors']:result['result']='recovery_required'
        elif trial and result.get('next_original_boot_verified') and not any(x.get('command_or_witness_error')for x in result['resets']):
            result['result']=PASS
        save();print(json.dumps(clean(result),indent=2),flush=True)
    return 0 if result['result']==PASS else 1


if __name__=='__main__':raise SystemExit(main())
