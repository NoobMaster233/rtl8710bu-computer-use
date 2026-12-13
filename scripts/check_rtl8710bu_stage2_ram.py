#!/usr/bin/env python3
"""Reviewed, volatile ROM2 stage2 attach/query/detach and watchdog recovery.

No native Flash/eFuse program or erase command is permitted. Resident code is
kept after detach until a witnessed watchdog reset has ended every old task.
Only exact known probe residue is restored after that new factory boot.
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

from check_rtl8710bu_watchdog import (
    ROOT, WDT, RESET_PASS, STABLE_MASK, CALLBACK, ORIGINAL, APP_SHA, TEXT_BYTES,
    port_identity, original_identity, enter_recovered_receiver, recover_after_reset,
)

BASE=0x10030000
END=0x10032000
SIZE=END-BASE
STATE=0x10031c00
VFS=0x1000106c
OEM_SBRK=0x100064c5
LIMIT=0x1002f000
THUNK=0x10031f01
THUNK_BASE=0x10031ec0
ATTACH=0x5332a001
RESET=0x5332a002
PREFIX=0x53320000
KEY=0x53325752
RESET_MARKER=0x52543253
PASS='stage2_ram_attach_queries_detach_and_warm_recovery_verified'
STATE_FIELDS=('magic version policy phase error incoming_primask entry_sp entry_lr '
              'starts successes selection_before selection_after watchdog_before watchdog_owned '
              'watchdog_after calls last_operation last_result pending_reset oem_crc32 '
              'original_irq original_sbrk sbrk_break max_sbrk candidate_pointer '
              'ram_patch_count healthy_marked reserved').split()


def digest(data):return hashlib.sha256(data).hexdigest()


def load_artifacts(build,thunks):
    plan=json.loads((build/'install-plan.json').read_text())
    symbols={name:int(value,0)for name,value in json.loads((build/'symbols.json').read_text()).items()}
    code=(build/'resident.bin').read_bytes()
    if (plan.get('mode')!='oneshot' or plan.get('factory_app_sha256')!=APP_SHA or
        plan.get('resident_sha256')!=digest(code) or len(code)!=plan.get('resident_bytes') or
        not 0<len(code)<=STATE-BASE or len(code)&3 or symbols.get('stage2_attach_live')!=BASE or
        int(plan.get('live_attach_entry','0'),0)!=BASE|1):
        raise RuntimeError('One-shot resident build/placement identity mismatch')
    for name in ('stage2_irq','stage2_bounded_sbrk'):
        if not BASE<=symbols[name]<BASE+len(code):raise RuntimeError('Resident callback outside reviewed code')
    manifest=json.loads((thunks/'manifest.json').read_text())
    images={}
    for kind,operation in (('attach',ATTACH),('reset',RESET)):
        item=manifest[kind];image=(thunks/item['file']).read_bytes()
        if (int(item['address'],0)!=THUNK_BASE or int(item['entry'],0)!=THUNK or
            int(item['witness'],0)!=THUNK_BASE or item.get('witness_bytes')!=32 or
            int(item['attach_target'],0)!=BASE|1 or int(item['operation'],0)!=operation or
            int(item['original_irq'],0)!=ORIGINAL or item.get('nvm_write') is not False or
            not item.get('restores_original_before_call') or not item.get('return_value_emitted_to_host_data') or
            len(image)!=item['bytes'] or len(image)&3 or not 0<len(image)<=END-THUNK_BASE or
            digest(image)!=item['sha256']):
            raise RuntimeError('Attach/reset thunk identity or placement mismatch')
        images[kind]=image
    proof=json.loads((thunks/'emulation.json').read_text())
    if (not proof.get('actual_oem_isr_and_thunk_executed') or proof.get('cases_passed',0)<5 or
        proof.get('resident_sha256')!=digest(code) or proof.get('attach_sha256')!=digest(images['attach']) or
        proof.get('reset_sha256')!=digest(images['reset']) or proof.get('nvm_write') is not False or
        proof.get('app_immutable_bytes_preserved')!=TEXT_BYTES):
        raise RuntimeError('Actual OEM ISR/thunk combined emulation does not bind these artifacts')
    return plan,symbols,code,manifest,images


def verify_watchdog_proof(path):
    proof=json.loads(path.read_text())
    if (proof.get('result')!=RESET_PASS or not proof.get('reset_enumeration_observed') or
        not proof.get('flash_marker_preserved') or proof.get('nvm_write_attempted') is not False or
        proof.get('cleanup_errors') or proof.get('reset_command_or_witness_error')):
        raise RuntimeError('A successful actual watchdog reset and complete USB recovery is required')
    return proof


class RamManager:
    """8KiB code/state plus two ownership-checked pointer slots, never NVM."""
    def __init__(self,dev,symbols):
        self.dev=dev
        self.irq=symbols['stage2_irq']|1
        self.sbrk=symbols['stage2_bounded_sbrk']|1

    def _out(self,register,value):
        if register not in (0x80f8,0x809c,0x806c):raise ValueError('Not a RAM bridge setup register')
        if register==0x806c and value not in (0x84000000,0x87000000):
            raise ValueError('Only RAM write or reviewed command7 is permitted')
        if self.dev.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:
            raise RuntimeError('Truncated RAM management bridge setup')
        self.dev.controls+=1

    def write32(self,address,value):
        if address&3:raise ValueError('Unaligned RAM word')
        if BASE<=address<END:pass
        elif address==CALLBACK:
            allowed=(ORIGINAL,THUNK,self.irq)
            if value not in allowed or self.dev.read_mem32(address) not in allowed:
                raise ValueError('Unknown IRQ40 callback ownership')
        elif address==VFS:
            allowed=(OEM_SBRK,self.sbrk)
            if value not in allowed or self.dev.read_mem32(address) not in allowed:
                raise ValueError('Unknown libc sbrk callback ownership')
        else:raise ValueError('Outside exact resident RAM/pointer whitelist')
        self._out(0x80f8,address);self._out(0x809c,value);self._out(0x806c,0x84000000)
        self.dev.wait()

    def write(self,address,data):
        if address&3 or len(data)&3 or not BASE<=address<=address+len(data)<=END:
            raise ValueError('Whole write must stay within the reviewed 8KiB RAM range')
        for offset in range(0,len(data),4):self.write32(address+offset,struct.unpack_from('<I',data,offset)[0])

    def fire(self,operation,data=None):
        allowed=(ATTACH,RESET,PREFIX,PREFIX|1,PREFIX|2,PREFIX|4)
        if operation not in allowed:raise ValueError('Unreviewed stage2 operation (NVM operations excluded)')
        if (operation==PREFIX|4 and data!=KEY) or (operation!=PREFIX|4 and data is not None):
            raise ValueError('Detach requires its exact key; other operations take no data')
        self._out(0x80f8,operation)
        if data is not None:self._out(0x809c,data)
        self._out(0x806c,0x87000000)
        return self.dev.wait()


def verify_heap(dev):
    wanted=(0x100027f4,0x280c,0x1000bd50,0xa000,0x1003f000,0x1000,0,0)
    table=struct.unpack('<8I',dev.read(0x1000b05c,32))
    current=dev.read_mem32(0x1000b508)
    if (table!=wanted or dev.read_mem32(0x1000b4e4)!=0x1003fff8 or
        dev.read_mem32(0x1000b4f4)!=0x80000000 or not 0x10016550<=current<LIMIT or
        dev.read_mem32(0x1000b504)!=1 or dev.read_mem32(VFS)!=OEM_SBRK or
        dev.read_mem32(0x100002a0)!=0):
        raise RuntimeError('Actual OEM RTOS heap, libc or IRQ data ownership changed')
    return {'region_words':[hex(x)for x in table],'sbrk':hex(current),'sbrk_limit':hex(LIMIT)}


def decode_state(data):
    if len(data)!=128:raise ValueError('Stage2 state must be 128 bytes')
    values=struct.unpack_from('<28I',data)
    result=dict(zip(STATE_FIELDS,values));result['build']=data[112:128].rstrip(b'\0').decode('ascii')
    if (result['magic'],result['version'],result['policy'],result['build'])!=(0x32533752,0x10000,3,'R871S2-ROM2-v001'):
        raise RuntimeError('Unknown stage2 state/version/policy')
    return result


def thunk_witness(data,operation,value):
    fields='signature operation ipsr result callback vfs watchdog reset_armed'.split()
    witness=dict(zip(fields,struct.unpack('<8I',data)))
    if (witness['signature'],witness['operation'],witness['ipsr'],witness['result'])!=(0x31413253,operation,56,value):
        raise RuntimeError('Actual thunk operation/IPSR/HOST_DATA witness mismatch')
    return witness


def exact_residue(current,original,code,reset_image):
    if len(current)!=SIZE or len(original)!=SIZE:return False
    state_at=STATE-BASE;thunk_at=THUNK_BASE-BASE
    if (current[:len(code)]!=code or current[len(code):state_at]!=original[len(code):state_at] or
        current[state_at+128:thunk_at]!=original[state_at+128:thunk_at] or
        current[thunk_at+32:thunk_at+len(reset_image)]!=reset_image[32:] or
        current[thunk_at+len(reset_image):]!=original[thunk_at+len(reset_image):]):return False
    try:
        state=decode_state(current[state_at:state_at+128])
        witness=thunk_witness(current[thunk_at:thunk_at+32],RESET,RESET_MARKER)
    except (ValueError,UnicodeError,RuntimeError):return False
    return (state['phase'] in (3,5) and state['original_irq']==ORIGINAL and state['original_sbrk']==OEM_SBRK and
            witness['callback']==ORIGINAL and witness['vfs']==OEM_SBRK and witness['reset_armed']==1 and
            witness['watchdog']&STABLE_MASK==0x50a5001f)


def detach_known(manager):
    dev=manager.dev;callback=dev.read_mem32(CALLBACK)
    if callback==manager.irq:
        if manager.fire(PREFIX|4,KEY)!=0:raise RuntimeError('Stage2 detach was refused')
    elif callback not in (ORIGINAL,THUNK):raise RuntimeError('Unknown IRQ owner during cleanup')
    # Aligned pointer restoration does not claim an old main-task sbrk frame
    # has finished. Code remains present until the subsequent whole-CPU reset.
    if dev.read_mem32(VFS)!=OEM_SBRK:manager.write32(VFS,OEM_SBRK)
    if dev.read_mem32(CALLBACK)!=ORIGINAL:manager.write32(CALLBACK,ORIGINAL)
    if dev.read_mem32(VFS)!=OEM_SBRK or dev.read_mem32(CALLBACK)!=ORIGINAL:
        raise RuntimeError('Original IRQ/VFS pointer restore failed')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--thunks',type=Path,required=True)
    parser.add_argument('--watchdog-proof',type=Path,required=True)
    parser.add_argument('--run',action='store_true')
    args=parser.parse_args()
    if not args.run:parser.error('Explicit --run is required for this authorized volatile trial')
    plan,symbols,code,manifest,images=load_artifacts(args.build,args.thunks)
    verify_watchdog_proof(args.watchdog_proof)
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-stage2-ram');out.mkdir(parents=True)
    result={'started_utc':stamp,'result':'in_progress','resident_sha256':digest(code),
            'attach_sha256':digest(images['attach']),'reset_sha256':digest(images['reset']),
            'nvm_write_attempted':False,'efuse_write_attempted':False,'ram_write_attempted':False,
            'cleanup_errors':[],'expected_disconnect_errors':[],'enumeration_events':[],
            'physical_cold_boot_verified':False,'firmware_uploaded_after_reset':False,
            'watchdog_prerequisite':str(args.watchdog_proof)}
    def save():(out/'result.json').write_text(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2)+'\n')
    print('Evidence:',out,flush=True);save()
    dev=None;before=None;marker=None;manager=None;touched=False;exposed=False;tested=False
    try:
        dev=enter_recovered_receiver(time.monotonic()+10,result,save)
        initial=port_identity();result['initial_usb']=initial
        result['initial'],marker=original_identity(dev,out)
        result['heap']=verify_heap(dev)
        if dev.read_mem32(WDT)>>16&255==0xa5:raise RuntimeError('A preexisting watchdog owner is active')
        if (dev.read_mem32(0x08005000),dev.read_mem32(0x08005004))!=(0xffffffff,0xffffffff):
            raise RuntimeError('Warm recovery requires unchanged original OTA metadata')
        before=dev.read(BASE,SIZE);(out/'resident-before.private.bin').write_bytes(before)
        manager=RamManager(dev,symbols);touched=True;result['ram_write_attempted']=True;save()
        manager.write(BASE,code);manager.write(STATE,bytes(128));manager.write(THUNK_BASE,images['attach'])
        if dev.read(BASE,len(code))!=code or dev.read(THUNK_BASE,len(images['attach']))!=images['attach']:
            raise RuntimeError('Resident/thunk upload readback mismatch')
        if dev.read_mem32(0x1000b508)>=LIMIT:raise RuntimeError('libc heap grew beyond guarded limit')
        exposed=True;manager.write32(CALLBACK,THUNK)
        value=manager.fire(ATTACH)
        raw=dev.read(THUNK_BASE,32);(out/'attach-witness.private.bin').write_bytes(raw)
        result['attach_return']=hex(value);result['attach_witness']=thunk_witness(raw,ATTACH,value);save()
        if value!=0 or dev.read_mem32(CALLBACK)!=manager.irq or dev.read_mem32(VFS)!=manager.sbrk:
            raise RuntimeError('Live stage2 attach did not acquire its exact callbacks')
        queries={op:manager.fire(PREFIX|op)for op in (0,1,2)}
        result['queries']={str(k):hex(v)for k,v in queries.items()}
        if queries!={0:0x32533752,1:STATE,2:0x10000}:raise RuntimeError('Management version/state query mismatch')
        raw=dev.read(STATE,128);(out/'state-attached.private.bin').write_bytes(raw)
        result['state_attached']=decode_state(raw)
        if result['state_attached']['phase']!=3 or result['state_attached']['error']:
            raise RuntimeError('Resident did not report healthy live management state')
        detach_known(manager)
        raw=dev.read(STATE,128);(out/'state-detached.private.bin').write_bytes(raw)
        result['state_detached']=decode_state(raw)
        if result['state_detached']['phase']!=5:raise RuntimeError('Live module detach phase mismatch')
        reference=(ROOT/'research/realtek-usb-wifi/analysis/app_ram.private.bin').read_bytes()
        if dev.read(0x10005000,TEXT_BYTES)!=reference[:TEXT_BYTES]:raise RuntimeError('Original immutable App changed')
        tested=True;result['attach_query_detach_verified']=True;save()
    except Exception as error:
        result['error']=str(error);result['result']='failed';save()
    finally:
        if touched and before is not None and manager is not None:
            try:
                if not exposed:
                    manager.write(BASE,before)
                    if dev.read(BASE,SIZE)!=before:raise RuntimeError('Unexposed RAM restore mismatch')
                    result['scratch_restored_verified']=True
                else:
                    detach_known(manager)
                    if dev.read_mem32(WDT)>>16&255==0xa5:raise RuntimeError('Unexpected watchdog owner before recovery')
                    # Keep resident code for any suspended main-thread sbrk.
                    manager.write(THUNK_BASE,images['reset'])
                    if dev.read(THUNK_BASE,len(images['reset']))!=images['reset']:
                        raise RuntimeError('Reset thunk readback failed')
                    manager.write32(CALLBACK,THUNK)
                    result['_reset_monotonic']=time.monotonic();result['reset_trigger_attempted']=True;save()
                    try:
                        value=manager.fire(RESET)
                        raw=dev.read(THUNK_BASE,32);(out/'reset-witness.private.bin').write_bytes(raw)
                        witness=thunk_witness(raw,RESET,value);result['reset_witness']=witness
                        if (value!=RESET_MARKER or witness['callback']!=ORIGINAL or witness['vfs']!=OEM_SBRK or
                            witness['reset_armed']!=1 or witness['watchdog']&STABLE_MASK!=0x50a5001f):
                            raise RuntimeError('Reset thunk did not arm the reviewed watchdog')
                    except Exception as error:
                        # After the trigger never issue old-context RAM writes.
                        result['reset_command_or_witness_error']=str(error)
                    save();deadline=result['_reset_monotonic']+45
                    result['recovered_usb']=recover_after_reset(dev,initial,deadline,result,save)
                    fresh=enter_recovered_receiver(deadline,result,save)
                    try:
                        result['recovered'],after_marker=original_identity(fresh,out,True)
                        result['recovered_heap']=verify_heap(fresh)
                        if after_marker!=marker:raise RuntimeError('Successful Flash marker changed')
                        result['flash_marker_preserved']=True
                        after=fresh.read(BASE,SIZE);(out/'resident-after-reset.private.bin').write_bytes(after)
                        if after==before:result['scratch_cleanup']='already_restored_by_new_boot';result['scratch_restored_verified']=True
                        elif exact_residue(after,before,code,images['reset']) and fresh.read_mem32(WDT)>>16&255!=0xa5:
                            RamManager(fresh,symbols).write(BASE,before)
                            if fresh.read(BASE,SIZE)!=before:raise RuntimeError('Full 8KiB post-reset restore mismatch')
                            result['scratch_cleanup']='exact_probe_residue_restored_after_new_boot';result['scratch_restored_verified']=True
                        else:
                            result['scratch_cleanup']='new_boot_state_preserved_no_overwrite'
                            result['scratch_after_reset_sha256']=digest(after)
                        result['warm_recovery_verified']=True
                    finally:
                        fresh.close();result['cleanup_errors'].extend(fresh.cleanup_errors)
            except Exception as error:result['cleanup_errors'].append(str(error))
        if dev is not None:
            dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
            result['expected_disconnect_errors'].extend(x for x in dev.expected_disconnect_errors if x not in result['expected_disconnect_errors'])
        if result['cleanup_errors']:result['result']='recovery_required'
        elif tested and result.get('warm_recovery_verified') and not result.get('reset_command_or_witness_error'):result['result']=PASS
        driver=Path('/sys/bus/usb/devices/1-5:1.0/driver')
        result['final_driver']=driver.resolve().name if driver.exists() else None
        save();print(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2),flush=True)
    return 0 if result['result']==PASS else 1


if __name__=='__main__':raise SystemExit(main())
