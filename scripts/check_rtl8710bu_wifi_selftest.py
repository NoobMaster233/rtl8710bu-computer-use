#!/usr/bin/env python3
"""Run pinned pure-ROM foundation checks in an OEM task, then watchdog boot.

No RF/USOC/Flash/eFuse write commands. Only plugin2KiB, launcher8KiB and the
known IRQ callback may be written by the host. Dynamic OEM task/stack are never
freed live; watchdog boot ends them and rebuilds the original RTOS heap first.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import struct
import time

from check_rtl8710bu_watchdog import ROOT,WDT,CALLBACK,ORIGINAL,original_identity,port_identity,enter_recovered_receiver,recover_after_reset
from check_rtl8710bu_stage2_ram import verify_heap,digest
from install_rtl8710bu_stage2 import baseline,inspect_image,MAPPED,FLASH_SIZE,SELECT

LOW=0x10020000;LOW_BYTES=0x800;HIGH=0x10030000;HIGH_BYTES=0x2000
ENTRY=HIGH|1;WITNESS=0x10031c00;RECORD=0x100204d4;IDLE=0x10005eb0;IDLE_WORD=0xbf004770
VFS=0x1000106c;OEM_SBRK=0x100064c5;OP=0x574c4601;KEY=0x31504c57
PLUGIN_PIN='41581b8827c0a0ec6dfb9b6bdb028f78deba1175bd089524024c4dc49fce2208'
FIELDS=('magic version phase error irq_ipsr foreground_ipsr entry_result callback vfs_before idle_before idle_after sbrk_before '
        'sbrk_current watchdog_before watchdog_after sbrk_failures plugin_entry plugin_record heap_before heap_after task_handle').split()
RECORD_FIELDS='magic version stage ipsr create_return task_handle progress signature_count signature_matches signature_mismatches calls_finished passed cpuid'.split()
EXPECTED_CASES=((0x15081,2,0,1),(0x15081,4,0,2),(0x15081,11,0,4),(0x15081,22,0,8),(0x15081,12,0,16),
                (0x15081,108,0,2048),(0x18141,0x55aa,0,14),(0x15961,ord('a'),ord('7'),0xa7),(0x13add,2,1,1))
PASS='oem_task_pure_rom_fingerprints_mac_and_watchdog_recovery_verified'
# Actual075217 hardware failure: the original preflight reads MAC MMIO before
# enabling its watchdog, and the pinned worker later reads the same unproven
# peripheral. Retire this whole old CLI; do not merely remove one host read.
# A separately built/reviewed no-MMIO variant is required before another run.
UNVERIFIED_MAC_MMIO_BUILD_RETIRED=True


def load_build(launcher,selftest):
    meta=json.loads((launcher/'manifest.json').read_text());image=(launcher/'launcher.bin').read_bytes()
    plugin_meta=json.loads((selftest/'manifest.json').read_text());plugin=(selftest/'OEM_WIFI_FOUNDATION_RAM_ONLY.bin').read_bytes()
    proof=json.loads((launcher/'emulation.json').read_text())
    if (len(image)!=HIGH_BYTES or digest(image)!=meta['sha256'] or int(meta['base'],0)!=HIGH or int(meta['entry'],0)!=ENTRY or
        int(meta['witness'],0)!=WITNESS or meta['witness_bytes']!=128 or int(meta['operation'],0)!=OP or int(meta['key'],0)!=KEY or
        meta.get('nvm_write') is not False or meta.get('radio_or_usoc_write') is not False or
        digest(plugin)!=PLUGIN_PIN or meta['selftest_sha256']!=PLUGIN_PIN or plugin_meta['sha256']!=PLUGIN_PIN or
        len(plugin)!=1480 or int(plugin_meta['entry'],0)!=0x10020119 or int(plugin_meta['record'],0)!=RECORD or
        plugin_meta['record_bytes']!=244 or int(meta['sbrk_ceiling'],0)!=LOW or
        not proof.get('passed') or proof.get('cases_passed',0)<6 or proof.get('launcher_sha256')!=digest(image) or
        proof.get('selftest_sha256')!=PLUGIN_PIN or not proof.get('original_oem_isr_idle_hook_task_create_executed') or
        not proof.get('no_nvm_or_radio_or_usoc_write')):
        raise RuntimeError('Pinned RAM-only launcher/selftest/actual-code emulation identity mismatch')
    symbols={k:int(v,0)for k,v in meta['symbols'].items()}
    if not HIGH<=symbols['launcher_sbrk']<WITNESS or symbols['launcher_arm']!=HIGH:
        raise RuntimeError('Launcher symbol placement mismatch')
    return meta,symbols,image,plugin


class Manager:
    def __init__(self,dev):self.dev=dev
    def out(self,register,value):
        if register not in(0x80f8,0x809c,0x806c):raise ValueError('Outside RAM bridge registers')
        if register==0x806c and value not in(0x84000000,0x87000000):raise ValueError('No native NVM/USOC operation')
        if self.dev.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:raise RuntimeError('Short RAM bridge setup')
        self.dev.controls+=1
    def write32(self,address,value):
        if address&3 or not(LOW<=address<LOW+LOW_BYTES or HIGH<=address<HIGH+HIGH_BYTES or
                           address==CALLBACK and value in(ORIGINAL,ENTRY)):
            raise ValueError('Outside exact plugin/launcher/IRQ write whitelist')
        if address==CALLBACK and self.dev.read_mem32(CALLBACK)not in(ORIGINAL,ENTRY):raise RuntimeError('Unknown IRQ owner')
        self.out(0x80f8,address);self.out(0x809c,value);self.out(0x806c,0x84000000);self.dev.wait()
    def write(self,address,data):
        if address&3 or len(data)&3 or not any(lo<=address<=address+len(data)<=hi for lo,hi in((LOW,LOW+LOW_BYTES),(HIGH,HIGH+HIGH_BYTES))):
            raise ValueError('Whole transfer must stay within one reviewed RAM reservation')
        for offset in range(0,len(data),4):self.write32(address+offset,struct.unpack_from('<I',data,offset)[0])
    def fire(self):
        self.out(0x80f8,OP);self.out(0x809c,KEY);self.out(0x806c,0x87000000);return self.dev.wait()


def read_mac(dev):
    # Read-only extension is confined to these four aligned MAC words. No
    # global transport ACL or other bridge commands are changed.
    def word(address):
        if address not in(0x40080610,0x40080614,0x40080700,0x40080704):raise ValueError('Outside MAC read whitelist')
        return dev._select(address,dev.READ_MEMORY)
    return b''.join(struct.pack('<II',word(a),word(a+4))[:6]for a in(0x40080610,0x40080700))


def audit_heap(dev):
    verify_heap(dev)
    regions=((0x100027f4,0x10005000),(0x1000bd50,0x10015d50),(0x1003f000,0x10040000))
    for attempt in range(3):
        available=dev.read_mem32(0x1000b4d8);address=dev.read_mem32(0x1000b4e8);seen=set();blocks=[];total=0
        while address:
            if address in seen or address&7 or len(seen)>64 or not any(lo<=address and address+8<=hi for lo,hi in regions):
                raise RuntimeError('Invalid original heap_5 free-list chain')
            seen.add(address);nxt,size=struct.unpack('<II',dev.read(address,8))
            if size&0x80000000 or size&7 or nxt and nxt<=address or size and not any(lo<=address and address+size<=hi for lo,hi in regions):
                raise RuntimeError('Invalid original heap_5 free block')
            blocks.append({'address':hex(address),'bytes':size});total+=size;address=nxt
        if available==dev.read_mem32(0x1000b4d8)==total:
            if available<4096 or max((b['bytes']for b in blocks),default=0)<4096:raise RuntimeError('Insufficient contiguous OEM heap for dynamic selftest task')
            return {'free_bytes':available,'blocks':blocks,'dynamic_requests_expected':[72,2048]}
        time.sleep(0.02)
    raise RuntimeError('Heap allocation changed throughout all snapshot attempts')


def decode_witness(raw):
    if len(raw)!=128:raise ValueError('Launcher witness length')
    witness=dict(zip(FIELDS,struct.unpack_from('<21I',raw)))
    if (witness['magic'],witness['version'],witness['irq_ipsr'],witness['callback'])!=(KEY,1,56,ORIGINAL):
        raise RuntimeError('Unknown launcher witness/IRQ context')
    return witness


def validate_record(raw,mac):
    if len(raw)!=244:raise ValueError('Selftest record length')
    r=dict(zip(RECORD_FIELDS,struct.unpack_from('<13I',raw)))
    cases=[struct.unpack_from('<5I',raw,64+20*i)for i in range(9)]
    if ((r['magic'],r['version'],r['stage'],r['ipsr'],r['create_return'])!=(0x32535752,1,3,0,1) or
        (r['signature_count'],r['signature_matches'],r['signature_mismatches'],r['calls_finished'],r['passed'],r['cpuid'])!=(33,33,0,9,0x1ff,0x410fc241) or
        not r['task_handle'] or raw[52:64]!=mac or
        any(tuple(row[:4])!=expected or row[4]!=expected[3]for row,expected in zip(cases,EXPECTED_CASES))):
        raise RuntimeError('Selftest identity/signatures/call arguments/results/MAC failed')
    r['mac_sha256']=digest(raw[52:64]);r['cases']=[list(row)for row in cases];return r


def known_residue(low,high,before_low,before_high,image,plugin):
    at=RECORD-LOW;wat=WITNESS-HIGH
    if (len(low)!=LOW_BYTES or len(high)!=HIGH_BYTES or low[:at]!=plugin[:at] or
        low[at+244:len(plugin)]!=plugin[at+244:] or low[len(plugin):]!=before_low[len(plugin):] or
        high[:wat]!=image[:wat] or high[wat+128:]!=image[wat+128:]):return False
    try:w=decode_witness(high[wat:wat+128])
    except(RuntimeError,ValueError):return False
    words=struct.unpack_from('<3I',low,at)
    return (w['phase']in(1,2,3,4) and w['error']&~0x77==0 and w['vfs_before']==OEM_SBRK and
            w['idle_before']==IDLE_WORD and w['plugin_entry']==0x10020119 and w['plugin_record']==RECORD and
            words[:2]==(0x32535752,1) and words[2]in(1,2,3,0xe000,0xe001,0xe002,0xe003))


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--launcher',type=Path,required=True);p.add_argument('--selftest',type=Path,required=True)
    p.add_argument('--candidate',type=Path,required=True);p.add_argument('--run',action='store_true');args=p.parse_args()
    if not args.run:p.error('Explicit --run is required')
    if UNVERIFIED_MAC_MMIO_BUILD_RETIRED:
        p.error('This original MAC-MMIO selftest build is retired after an actual bridge stall; a reviewed no-MMIO variant is required')
    meta,symbols,image,plugin=load_build(args.launcher,args.selftest)
    candidate=args.candidate.read_bytes()
    if digest(candidate)!='85f1e4b977993bd3fc40572ca6cb2f71c90611018734cd974a16562774b19f32':raise RuntimeError('Unknown preserved one-shot candidate reference')
    base=baseline();os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-wifi-foundation-selftest');out.mkdir(parents=True)
    result={'started_utc':stamp,'result':'in_progress','launcher_sha256':meta['sha256'],'selftest_sha256':PLUGIN_PIN,
            'nvm_write_attempted':False,'radio_or_usoc_write_attempted':False,'efuse_write_attempted':False,
            'physical_cold_boot_verified':False,'firmware_uploaded_after_reset':False,'cleanup_errors':[],
            'enumeration_events':[],'expected_disconnect_errors':[],
            'task_lifetime':'OEM dynamic72B TCB and2048B stack retained until whole watchdog boot; no live free/delete'}
    def save():(out/'result.json').write_text(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2)+'\n')
    def read_array(dev,label):
        data=dev.read(MAPPED,FLASH_SIZE,progress=lambda count,total:print(json.dumps({'phase':label,'verified_bytes':count,'total':total}),flush=True)if count%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;before_low=None;before_high=None;flash_before=None;touched=False;triggered=False;tested=False
    print('Evidence:',out,flush=True);save()
    try:
        dev=enter_recovered_receiver(time.monotonic()+10,result,save)
        initial=port_identity();result['initial_usb']=initial;result['initial'],_=original_identity(dev,out)
        result['heap']=audit_heap(dev)
        if (dev.read_mem32(IDLE)!=IDLE_WORD or dev.read_mem32(0x1000b5fc)!=1 or dev.read_mem32(0x1000b508)>=LOW or
            dev.read_mem32(WDT)>>16&255==0xa5):raise RuntimeError('Original Idle/scheduler/sbrk/watchdog ownership invalid')
        flash_before=read_array(dev,'normal-array-before');result['flash_before']=inspect_image(flash_before,base,candidate)
        if dev.read_flash32(SELECT)not in(0xffffffff,0xfffffffc):raise RuntimeError('Next watchdog boot must select original, no active trial allowed')
        rom=(ROOT/'research/realtek-usb-wifi/live/20261210T051110647459Z-native-capture/rom-00000000-00080000.private.bin').read_bytes()
        for address,length in ((0xe2c8,0x1b8),(0xc00,0x40),(0x13adc,16),(0x15080,16),(0x15960,16),(0x18140,16)):
            if dev.read(address,length)!=rom[address:address+length]:raise RuntimeError('Actual reviewed ROM service identity differs')
        mac=read_mac(dev);result['initial_mac_sha256']=digest(mac)
        before_low=dev.read(LOW,LOW_BYTES);before_high=dev.read(HIGH,HIGH_BYTES)
        (out/'plugin-before.private.bin').write_bytes(before_low);(out/'launcher-before.private.bin').write_bytes(before_high)
        if dev.read(LOW,LOW_BYTES)!=before_low or dev.read(HIGH,HIGH_BYTES)!=before_high:raise RuntimeError('RAM reservations are changing')
        manager=Manager(dev);touched=True;result['ram_write_attempted']=True;save()
        manager.write(LOW,plugin);manager.write(HIGH,image)
        if dev.read(LOW,len(plugin))!=plugin or dev.read(HIGH,HIGH_BYTES)!=image:raise RuntimeError('Both RAM payload readbacks must match')
        if dev.read_mem32(0x1000b508)>=LOW or dev.read_mem32(CALLBACK)!=ORIGINAL:raise RuntimeError('Heap/IRQ changed before trigger')
        manager.write32(CALLBACK,ENTRY);triggered=True;result['_reset_monotonic']=time.monotonic();save()
        value=manager.fire();result['trigger_reply']=hex(value)
        raw=dev.read(WITNESS,128);(out/'launcher-trigger.private.bin').write_bytes(raw)
        w=decode_witness(raw);result['launcher_trigger']=w
        if value!=KEY or w['error'] or w['watchdog_after']&0x7effffff!=0x56a500a0:
            raise RuntimeError('Launcher did not arm its bounded, independently verified watchdog')
        previous=None;samples=[];deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            raw=dev.read(RECORD,244);(out/'selftest-latest.private.bin').write_bytes(raw)
            header=struct.unpack_from('<3I',raw)
            if header[:2]==(0x32535752,1) and header[2]==3:
                r=validate_record(raw,mac);samples.append(r)
                if previous is not None and r['progress']>previous:break
                previous=r['progress']
            elif header[:2]==(0x32535752,1) and header[2]>=0xe000:raise RuntimeError(f'Selftest error stage {header[2]:#x}')
            time.sleep(0.2)
        else:raise RuntimeError('Selftest did not pass and advance twice before its watchdog deadline')
        w=decode_witness(dev.read(WITNESS,128));result['launcher_running']=w;result['samples']=samples
        if (w['phase']!=3 or w['error'] or w['foreground_ipsr'] or w['entry_result']!=1 or w['task_handle']!=samples[-1]['task_handle'] or
            dev.read_mem32(IDLE)!=IDLE_WORD or dev.read_mem32(CALLBACK)!=ORIGINAL or dev.read_mem32(VFS)!=symbols['launcher_sbrk']|1):
            raise RuntimeError('Foreground launcher did not preserve its callback ownership')
        tested=True;result['pure_selftest_verified']=True;save()
    except Exception as error:result['result']='failed';result['error']=str(error);save()
    finally:
        if touched and dev is not None:
            try:
                if triggered:
                    result['recovered_usb']=recover_after_reset(dev,initial,result['_reset_monotonic']+45,result,save)
                    dev=enter_recovered_receiver(result['_reset_monotonic']+45,result,save)
                    result['recovered'],_=original_identity(dev,out,True);result['recovered_heap']=audit_heap(dev)
                    if dev.read_mem32(IDLE)!=IDLE_WORD:raise RuntimeError('Original Idle hook not restored by new boot')
                    final=read_array(dev,'normal-array-final');inspect_image(final,base,candidate)
                    if final!=flash_before:raise RuntimeError('Normal Flash array changed during RAM-only selftest')
                    result['full_flash_preserved']=True;result['watchdog_recovery_verified']=True
                    low=dev.read(LOW,LOW_BYTES);high=dev.read(HIGH,HIGH_BYTES)
                    (out/'plugin-after-reset.private.bin').write_bytes(low);(out/'launcher-after-reset.private.bin').write_bytes(high)
                    if low==before_low and high==before_high:result['scratch_restored_verified']=True
                    elif known_residue(low,high,before_low,before_high,image,plugin) and dev.read_mem32(WDT)>>16&255!=0xa5:
                        Manager(dev).write(LOW,before_low);Manager(dev).write(HIGH,before_high)
                        if dev.read(LOW,LOW_BYTES)!=before_low or dev.read(HIGH,HIGH_BYTES)!=before_high:raise RuntimeError('Full10KiB known residue restore failed')
                        result['scratch_restored_verified']=True
                    else:result['scratch_cleanup']='new_boot_state_preserved_no_overwrite'
                else:
                    if dev.read_mem32(CALLBACK)==ENTRY:Manager(dev).write32(CALLBACK,ORIGINAL)
                    if dev.read_mem32(CALLBACK)!=ORIGINAL or dev.read_mem32(VFS)!=OEM_SBRK or dev.read_mem32(IDLE)!=IDLE_WORD or dev.read_mem32(WDT)>>16&255==0xa5:
                        raise RuntimeError('Cannot restore RAM while an old hook/watchdog may own it')
                    Manager(dev).write(LOW,before_low);Manager(dev).write(HIGH,before_high)
                    result['scratch_restored_verified']=dev.read(LOW,LOW_BYTES)==before_low and dev.read(HIGH,HIGH_BYTES)==before_high
            except Exception as error:result['cleanup_errors'].append(str(error))
        if dev is not None:
            dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if result['cleanup_errors']:result['result']='recovery_required'
        elif tested and result.get('watchdog_recovery_verified') and result.get('full_flash_preserved'):result['result']=PASS
        save();print(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2),flush=True)
    return 0 if result['result']==PASS else 1


if __name__=='__main__':raise SystemExit(main())
