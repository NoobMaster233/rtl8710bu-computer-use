#!/usr/bin/env python3
"""Review-gated finite guarded XIP scan trial in the original OEM scheduler.

Requires future successful NO_MAC foundation hardware evidence and exact stored
scan payload evidence. Host writes only reserved RAM and the known IRQ slot.
RF/MMIO initialization is permitted only after the independent 20s watchdog is
armed. No Flash/config/metadata/USB mode write is implemented here. Whole-CPU
watchdog boot must finish the plugin task before any RAM cleanup is attempted.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import secrets
import struct
import time

from check_rtl8710bu_watchdog import ROOT,WDT,CALLBACK,ORIGINAL,original_identity,port_identity,enter_recovered_receiver,recover_after_reset
from check_rtl8710bu_stage2_ram import digest
from check_rtl8710bu_wifi_selftest_no_mac import audit_heap,OEM_SBRK,PASS as FOUNDATION_PASS,PLUGIN_PIN as FOUNDATION_PIN
from install_rtl8710bu_scan_safe_storage import load_inputs,MAPPED,FLASH_SIZE,START,END,PAYLOAD_SHA,BASE_SHA,durable_json
from rtl8710bu_transport import Receiver

LOW=0x10020000;LOW_BYTES=0xf000;HIGH=0x10030000;HIGH_BYTES=0x2000
COOKIE=0x1002eff0;ENTRY=HIGH|1;WITNESS=0x10031c00;HEALTH=0x10020018;HEALTH_BYTES=816
IDLE=0x10005eb0;IDLE_WORD=0xbf004770;VFS=0x1000106c;OP=0x57534302;KEY=0x324e4353
FACTORY_RECORD=0x1002034c
FIELDS=('magic version phase error irq_ipsr foreground_ipsr entry_result callback vfs_before idle_before idle_after sbrk_before '
        'sbrk_current watchdog_before watchdog_after sbrk_failures plugin_entry plugin_record heap_before heap_after health_stage').split()
FIELDS+=('guard_create_return guard_handle guard_ipsr guard_iterations guard_delay_ticks guard_stack_words '
         'guard_expected_idle guard_error guard_heap_after').split()
HEALTH_FIELDS='magic version stage error progress count scan_complete denied_nvm h2c_commands h2c_denied last_h2c last_h2c_length'.split()
PASS='finite_guarded_scan_completed_and_original_watchdog_boot_verified'
GUARDED_TICKLESS_REVIEW_PENDING=False  # Root reviewed this finite build; real foundation/storage gates remain mandatory.
# Exact registers used by the SDK LxDMA/interrupt path and public vendor MAC
# driver. Diagnostic USB vendor IN reads only; never extend the CPU MMIO ACL.
RX_DIAGNOSTIC_REGISTERS=(0x80,0x84,0x100,0x10c,0x284,0x338,0x380,0x3b4,0x3e8,0x3ec,0x608,0x6a0,0x6a4)
CPU_MAC_DIAGNOSTIC_ADDRESSES=tuple(0x40080000+x for x in RX_DIAGNOSTIC_REGISTERS)+(0x40080090,)


class ClockedMacSnapshotReader:
    """Borrow the owner's handle for exact SDK MAC loads under live WDG only.

    This object never opens/claims USB and exposes no write or Flash command.
    It deliberately does not change the shared transport's preflight read ACL.
    """
    READ_MEMORY=Receiver.READ_MEMORY;READ_FLASH=Receiver.READ_FLASH;READ_EFUSE=Receiver.READ_EFUSE
    _read_control32=Receiver._read_control32
    def __init__(self,owner,deadline):
        self.owner=owner;self.dev=owner.dev;self.deadline=deadline;self.controls=0;self.reads=0
        self.check_running()
    def check_running(self):
        if time.monotonic()>=self.deadline or self.owner.read_mem32(WDT)&0x7effffff!=0x56a500a0:
            raise RuntimeError('CPU MAC diagnostic requires live independent WDG')
        w=validate_guard(decode_witness(self.owner.read(WITNESS,128)))
        if w['phase']!=3 or w['error'] or w['entry_result']:
            raise RuntimeError('CPU MAC diagnostic requires the proven foreground scan task')
        decode_health(self.owner.read(HEALTH,HEALTH_BYTES),True)
    @staticmethod
    def _memory_allowed(address):return address in CPU_MAC_DIAGNOSTIC_ADDRESSES
    def _select(self,address,command):
        if command!=self.READ_MEMORY or not self._memory_allowed(address):
            raise ValueError('Only exact reviewed running-scan MAC loads are permitted')
        self.check_running()
        return Receiver._select(self,address,command)
    def read32(self,address):return self._select(address,self.READ_MEMORY)


def load_build(launcher):
    meta=json.loads((launcher/'manifest.json').read_text());image=(launcher/'launcher.bin').read_bytes()
    proof=json.loads((launcher/'emulation.json').read_text())
    if(len(image)!=HIGH_BYTES or digest(image)!=meta['sha256'] or meta['base']!=hex(HIGH)or meta['entry']!=hex(ENTRY)or
       meta['witness']!=hex(WITNESS)or meta['witness_bytes']!=128 or int(meta['operation'],0)!=OP or int(meta['key'],0)!=KEY or
       meta['plugin_sha256']!=PAYLOAD_SHA or int(meta['plugin_entry'],0)!=0x08104a29 or int(meta['plugin_health'],0)!=HEALTH or
       meta['plugin_work_reservation']!=[hex(LOW),hex(LOW+LOW_BYTES)]or int(meta['sbrk_ceiling'],0)!=LOW or
       meta.get('host_nvm_write')is not False or meta.get('launcher_nvm_write')is not False or
       meta.get('launcher_radio_or_usoc_write')is not False or meta.get('plugin_radio_initialization')is not True or
       not proof.get('passed')or proof.get('cases_passed',0)<13 or proof.get('launcher_sha256')!=digest(image)or
       proof.get('plugin_sha256')!=PAYLOAD_SHA or not proof.get('original_oem_isr_idle_plugin_constructor_executed')or
       not proof.get('no_nvm_or_radio_or_usoc_access')or proof.get('radio_task_executed')is not False or
       meta.get('launcher_version')!=2 or meta.get('one_tick_guard')is not True or meta.get('guard_priority')!=1 or
       meta.get('guard_stack_words')!=256 or meta.get('guard_delay_ticks')!=1 or meta.get('guard_refreshes_watchdog')is not False or
       proof.get('actual_guard_Delay1_kernel_lists_executed')is not True or proof.get('actual_ready_selection_and_idle_admission_executed')is not True or
       proof.get('guard_extra_heap_bytes_with_headers')!=1112 or proof.get('guard_and_scan_heap_bytes_with_headers')!=7344):
        raise RuntimeError('Pinned scan launcher and actual-code offline proof differ')
    symbols={k:int(v,0)for k,v in meta['symbols'].items()}
    if symbols['launcher_arm']!=HIGH or not HIGH<=symbols['launcher_sbrk']<WITNESS:raise RuntimeError('Launcher symbols outside reservation')
    return meta,symbols,image


def prerequisites(foundation_path,storage_path,expected_array):
    foundation=json.loads(foundation_path.read_text());storage=json.loads(storage_path.read_text())
    if(foundation.get('result')!=FOUNDATION_PASS or foundation.get('selftest_sha256')!=FOUNDATION_PIN or
       foundation.get('cleanup_errors')or foundation.get('mac_mmio_read')is not False or
       not foundation.get('pure_selftest_verified')or not foundation.get('watchdog_recovery_verified')or
       not foundation.get('full_flash_preserved')):
        raise RuntimeError('Actual successful NO_MAC foundation task and watchdog recovery are required before any scan trial')
    if(storage.get('result')!='scan_payload_stored_no_activation'or storage.get('payload_sha256')!=PAYLOAD_SHA or
       storage.get('preserved_base_sha256')!=BASE_SHA or storage.get('cleanup_errors')or
       not storage.get('full_array_verified')or storage.get('final_array_sha256')!=digest(expected_array)or
       storage.get('boot_activation_attempted')is not False or storage.get('metadata_or_counter_or_config_write')is not False):
        raise RuntimeError('Exact successful scan-storage evidence is required; no implicit Flash upload is allowed')


class Manager:
    def __init__(self,dev):self.dev=dev
    def out(self,register,value):
        if register not in(0x80f8,0x809c,0x806c)or register==0x806c and value not in(0x84000000,0x87000000):
            raise ValueError('Only RAM write or bounded launcher operation is available')
        if self.dev.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:raise RuntimeError('Short RAM bridge setup')
        self.dev.controls+=1
    def write32(self,address,value):
        if address&3 or not(LOW<=address<LOW+LOW_BYTES or HIGH<=address<HIGH+HIGH_BYTES or address==CALLBACK and value in(ORIGINAL,ENTRY)):
            raise ValueError('Outside exact work/launcher reservation and known IRQ slot')
        if address==CALLBACK and self.dev.read_mem32(CALLBACK)not in(ORIGINAL,ENTRY):raise RuntimeError('Unknown IRQ callback owner')
        self.out(0x80f8,address);self.out(0x809c,value);self.out(0x806c,0x84000000);self.dev.wait()
    def write(self,address,data):
        if address&3 or len(data)&3 or not any(lo<=address<=address+len(data)<=hi for lo,hi in((LOW,LOW+LOW_BYTES),(HIGH,HIGH+HIGH_BYTES))):
            raise ValueError('Whole transfer must remain within one reviewed RAM reservation')
        for at in range(0,len(data),4):self.write32(address+at,struct.unpack_from('<I',data,at)[0])
    def fire(self):
        self.out(0x80f8,OP);self.out(0x809c,KEY);self.out(0x806c,0x87000000);return self.dev.wait()


def heap_ready(dev):
    report=audit_heap(dev)
    if report['free_bytes']<8192 or max(x['bytes']for x in report['blocks'])<8192:
        raise RuntimeError('Need at least 8KiB contiguous original heap for 6144B dynamic stack plus 72B TCB and allocator headers')
    report['guard_and_primary_requests_expected']=[72,1024,72,6144];report['total_allocator_bytes_with_headers']=7344;return report


def decode_witness(raw):
    if len(raw)!=128:raise ValueError('Launcher witness length')
    data=dict(zip(FIELDS,struct.unpack_from('<30I',raw)))
    if(data['magic'],data['version'],data['irq_ipsr'],data['callback'],data['plugin_entry'],data['plugin_record'])!=(KEY,2,56,ORIGINAL,0x08104a29,HEALTH):
        raise RuntimeError('Unknown scan launcher witness/context')
    return data


def validate_guard(witness):
    handle=witness['guard_handle']
    if(witness['guard_create_return']!=1 or not witness['guard_iterations']or witness['guard_ipsr']or
       witness['guard_delay_ticks']!=1 or witness['guard_stack_words']!=256 or witness['guard_expected_idle']>1 or
       witness['guard_error']or not any(low<=handle and handle+72<=high for low,high in
           ((0x100027f4,0x10005000),(0x1000bd50,0x10015d50),(0x1003f000,0x10040000)))):
        raise RuntimeError('One-tick foreground guard was not created, scheduled, delayed or admitted correctly')
    return witness


def validate_factory_record(raw):
    if len(raw)!=12 or struct.unpack('<3I',raw)!=(0x54434146,1,0):
        raise RuntimeError('Factory-mode safety record is invalid or a dangerous CID was rejected')


def decode_health(raw,complete=False):
    if len(raw)!=HEALTH_BYTES:raise ValueError('Scan health length')
    data=dict(zip(HEALTH_FIELDS,struct.unpack_from('<12I',raw)))
    if(data['magic'],data['version'])!=(0x31535752,1)or data['count']>16:raise RuntimeError('Unknown scan health identity/count')
    if data['error']or data['denied_nvm']or data['h2c_denied']or data['stage']>=0xe000:raise RuntimeError('Scan error or denied NVM/H2C operation')
    if complete and(data['stage']!=6 or data['scan_complete']!=1):raise RuntimeError('Scan has not completed successfully')
    items=[]
    for index in range(data['count']):
        at=48+48*index;length=raw[at+32]
        if length>32:raise RuntimeError('SSID length outside bounded scan item')
        items.append({'ssid_hex':raw[at:at+length].hex(),'bssid':raw[at+33:at+39].hex(':'),'channel':raw[at+39],
                      'rssi':struct.unpack_from('<h',raw,at+40)[0],'security':struct.unpack_from('<I',raw,at+44)[0]})
    data['items']=items;return data


def known_residue(low,high,before_low,image,cookie):
    at=WITNESS-HIGH
    if(len(low)!=LOW_BYTES or len(high)!=HIGH_BYTES or low[COOKIE-LOW:COOKIE-LOW+16]!=cookie or
       high[:at]!=image[:at]or high[at+128:]!=image[at+128:]):return False
    try:w=decode_witness(high[at:at+128])
    except(RuntimeError,ValueError):return False
    if w['phase']not in(0,1,2,3,4)or w['error']&~0x7f7 or w['vfs_before']!=OEM_SBRK or w['idle_before']!=IDLE_WORD:return False
    # A byte-gate/foreground failure may leave all plugin work untouched.
    low_without_cookie=low[:COOKIE-LOW]+before_low[COOKIE-LOW:COOKIE-LOW+16]
    return low_without_cookie==before_low or struct.unpack_from('<2I',low,HEALTH-LOW)==(0x31535752,1)


def capture_receive_diagnostics(dev,out,deadline,result,save,cpu_mac=False):
    """Read bounded live state only after the scan and WDG/guard are proven.

    Vendor MAC reads use the same request5/IN contract as the public driver.
    Optional CPU MAC reads use a separate exact-address reader under the live
    watchdog and completed scan; the shared preflight ACL remains unchanged.
    No register write, IRQ hook or RF command is added. A failure is preserved
    and the existing whole-CPU WDG recovery runs.
    """
    if time.monotonic()>=deadline or dev.read_mem32(WDT)>>16&255!=0xa5:
        raise RuntimeError('Receive diagnostics require the live independent watchdog and time budget')
    validate_guard(decode_witness(dev.read(WITNESS,128)))
    decode_health(dev.read(HEALTH,HEALTH_BYTES),True)
    report={'transport':'USB vendor IN c0/request5/index0; no CPU MAC loads',
            'mac_registers':{},'all_reads_after_proven_scan_and_WDT':True}
    result['receive_diagnostics']=report;save()
    for register in RX_DIAGNOSTIC_REGISTERS:
        if time.monotonic()>=deadline:raise RuntimeError('Receive diagnostic deadline reached')
        report['active_register']=hex(register);save()
        wire_register=register|0x8000 if register<0x100 else register
        report.setdefault('vendor_wire_registers',{})[hex(register)]=hex(wire_register);save()
        raw=bytes(dev.dev.ctrl_transfer(0xc0,5,wire_register,0,4,timeout=500))
        if len(raw)!=4:raise RuntimeError('Truncated diagnostic MAC register read')
        dev.controls+=1;report['mac_registers'][hex(register)]=hex(int.from_bytes(raw,'little'))
    report['active_register']=None;save()
    if cpu_mac:
        reader=ClockedMacSnapshotReader(dev,deadline)
        report['cpu_mac_registers']={}
        for address in CPU_MAC_DIAGNOSTIC_ADDRESSES:
            report['active_cpu_mac_address']=hex(address);save()
            report['cpu_mac_registers'][hex(address)]=hex(reader.read32(address));save()
        report['active_cpu_mac_address']=None;report['cpu_bridge_controls']=reader.controls
    for name,address,length in (('live-irq-tables',0x10000100,0x180),('live-plugin-work',LOW,LOW_BYTES)):
        if time.monotonic()>=deadline:raise RuntimeError('Receive RAM diagnostic deadline reached')
        data=dev.read(address,length);(out/(name+'.private.bin')).write_bytes(data)
        report[name]={'address':hex(address),'bytes':length,'sha256':digest(data)};save()
    report['completed']=True;save()


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--launcher',type=Path,required=True)
    p.add_argument('--storage-plan',type=Path,required=True);p.add_argument('--payload',type=Path,required=True)
    p.add_argument('--stage2-proof',type=Path,required=True);p.add_argument('--storage-proof',type=Path,required=True)
    p.add_argument('--foundation-proof',type=Path,required=True)
    p.add_argument('--capture-receive-diagnostics',action='store_true',help='After proven scan/guard/WDG, bounded vendor-IN MAC reads and private live RAM capture')
    p.add_argument('--capture-cpu-mac',action='store_true',help='Additionally read exact SDK MAC addresses through the CM4 bridge; requires receive diagnostics and proven live WDG/scan/guard')
    p.add_argument('--run',action='store_true');args=p.parse_args()
    if args.capture_cpu_mac and not args.capture_receive_diagnostics:p.error('--capture-cpu-mac requires --capture-receive-diagnostics')
    if not args.run:p.error('Explicit --run is required after root review and USB recovery')
    if GUARDED_TICKLESS_REVIEW_PENDING:
        p.error('This guarded-v2 candidate is offline pending root review of the tickless closure; no USB access is enabled')
    meta,symbols,image=load_build(args.launcher);_,base,plugin=load_inputs(args.storage_plan,args.payload,args.stage2_proof)
    expected=base[:START]+plugin+base[END:];prerequisites(args.foundation_proof,args.storage_proof,expected)
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-finite-safe-guarded-scan-task');out.mkdir(parents=True)
    cookie=b'RWSCAN01'+secrets.token_bytes(8)
    result={'started_utc':stamp,'result':'in_progress','launcher_sha256':meta['sha256'],'plugin_sha256':PAYLOAD_SHA,
            'host_nvm_write_attempted':False,'metadata_or_counter_or_config_write':False,'efuse_write_attempted':False,
            'radio_task_trigger_attempted':False,'pre_watchdog_wlan_mmio_read':False,'physical_cold_boot_verified':False,
            'cleanup_errors':[],'enumeration_events':[],'expected_disconnect_errors':[],'cleanup_cookie_hex':cookie.hex(),
            'task_lifetime':'OEM owns guard72B+1024B and scan72B+6144B; never delete/free live; whole watchdog boot first'}
    def save():durable_json(out/'result.json',{k:v for k,v in result.items()if not k.startswith('_')})
    def array(dev,label):
        data=dev.read(MAPPED,FLASH_SIZE,progress=lambda n,total:print(json.dumps({'phase':label,'verified_bytes':n,'total':total}),flush=True)if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;touched=False;fired=False;rejected=False;tested=False;before_low=None;before_high=None;initial=None
    print('Evidence:',out,flush=True);save()
    try:
        dev=enter_recovered_receiver(time.monotonic()+10,result,save);initial=port_identity()
        result['initial_usb']=initial;result['initial'],_=original_identity(dev,out);result['heap']=heap_ready(dev)
        if(dev.read_mem32(IDLE)!=IDLE_WORD or dev.read_mem32(0x1000b5fc)!=1 or dev.read_mem32(0x1000b508)>=LOW or
           dev.read_mem32(WDT)>>16&255==0xa5):raise RuntimeError('Original Idle/scheduler/sbrk/watchdog ownership invalid')
        before=array(dev,'full-array-before')
        if before!=expected:raise RuntimeError('Exact stored plugin and all preserved Flash bytes must match')
        before_low=dev.read(LOW,LOW_BYTES);before_high=dev.read(HIGH,HIGH_BYTES)
        (out/'work-before.private.bin').write_bytes(before_low);(out/'launcher-before.private.bin').write_bytes(before_high)
        if dev.read(LOW,LOW_BYTES)!=before_low or dev.read(HIGH,HIGH_BYTES)!=before_high:raise RuntimeError('RAM reservations are changing')
        manager=Manager(dev);touched=True;result['ram_write_attempted']=True;save()
        manager.write(HIGH,image);manager.write(COOKIE,cookie)
        if dev.read(HIGH,HIGH_BYTES)!=image or dev.read(COOKIE,16)!=cookie:raise RuntimeError('Launcher/cookie readback differs')
        if dev.read_mem32(0x1000b508)>=LOW or dev.read_mem32(CALLBACK)!=ORIGINAL:raise RuntimeError('Heap/IRQ changed before trigger')
        manager.write32(CALLBACK,ENTRY);fired=True;result['_reset_monotonic']=time.monotonic();result['radio_task_trigger_attempted']=True;save()
        reply=manager.fire();result['trigger_reply']=hex(reply);w=decode_witness(dev.read(WITNESS,128));result['launcher_trigger']=w
        if reply!=KEY or w['error']or w['watchdog_after']&0x7effffff!=0x56a500a0:
            rejected=(w['phase']==0 and dev.read_mem32(WDT)>>16&255!=0xa5 and dev.read_mem32(VFS)==OEM_SBRK and dev.read_mem32(IDLE)==IDLE_WORD)
            raise RuntimeError('Launcher rejected or did not prove independent watchdog ownership')
        previous=None;previous_guard=None;samples=[];deadline=result['_reset_monotonic']+16
        while time.monotonic()<deadline:
            raw=dev.read(HEALTH,HEALTH_BYTES);(out/'scan-latest.private.bin').write_bytes(raw)
            if struct.unpack_from('<2I',raw)==(0x31535752,1):
                data=decode_health(raw)
                if data['stage']==6 and data['scan_complete']==1:
                    decode_health(raw,True);guard=validate_guard(decode_witness(dev.read(WITNESS,128)))
                    validate_factory_record(dev.read(FACTORY_RECORD,12))
                    data['guard_iterations']=guard['guard_iterations'];samples.append(data)
                    if previous is not None and data['progress']>previous and guard['guard_iterations']>previous_guard:break
                    previous=data['progress'];previous_guard=guard['guard_iterations']
            time.sleep(0.2)
        else:raise RuntimeError('Scan/one-tick guard did not complete and advance twice before its independent watchdog deadline')
        w=validate_guard(decode_witness(dev.read(WITNESS,128)));result['launcher_running']=w;result['samples']=samples
        if(w['phase']!=3 or w['error']or w['foreground_ipsr']or w['entry_result']!=0 or dev.read_mem32(IDLE)!=IDLE_WORD or
           dev.read_mem32(CALLBACK)!=ORIGINAL or dev.read_mem32(VFS)!=symbols['launcher_sbrk']|1):raise RuntimeError('Foreground scan launch ownership failed')
        tested=True;result['scan_completed_verified']=True;result['one_tick_guard_progress_verified']=True;save()
        if args.capture_receive_diagnostics:
            capture_receive_diagnostics(dev,out,result['_reset_monotonic']+16,result,save,cpu_mac=args.capture_cpu_mac)
    except Exception as error:result['result']='failed';result['error']=str(error);save()
    finally:
        if touched and dev is not None:
            try:
                if fired and not rejected:
                    deadline=result['_reset_monotonic']+45
                    result['recovered_usb']=recover_after_reset(dev,initial,deadline,result,save)
                    dev=enter_recovered_receiver(deadline,result,save)
                    result['recovered'],_=original_identity(dev,out,True);result['recovered_heap']=heap_ready(dev)
                    if(dev.read_mem32(IDLE)!=IDLE_WORD or dev.read_mem32(VFS)!=OEM_SBRK or dev.read_mem32(CALLBACK)!=ORIGINAL or
                       dev.read_mem32(0x1000b508)>=LOW or dev.read_mem32(WDT)>>16&255==0xa5):raise RuntimeError('Original post-watchdog RAM ownership not restored')
                    if array(dev,'full-array-final')!=expected:raise RuntimeError('Flash bytes changed during RAM-only scan trial')
                    result['full_flash_preserved']=True;result['watchdog_recovery_verified']=True
                    low=dev.read(LOW,LOW_BYTES);high=dev.read(HIGH,HIGH_BYTES)
                    (out/'work-after-reset.private.bin').write_bytes(low);(out/'launcher-after-reset.private.bin').write_bytes(high)
                    if low==before_low and high==before_high:result['scratch_restored_verified']=True
                    elif known_residue(low,high,before_low,image,cookie):
                        Manager(dev).write(LOW,before_low);Manager(dev).write(HIGH,before_high)
                        if dev.read(LOW,LOW_BYTES)!=before_low or dev.read(HIGH,HIGH_BYTES)!=before_high:raise RuntimeError('Known 68KiB residue cleanup differs')
                        result['scratch_restored_verified']=True
                    else:result['scratch_cleanup']='new_boot_state_preserved_no_overwrite'
                else:
                    if dev.read_mem32(CALLBACK)==ENTRY:Manager(dev).write32(CALLBACK,ORIGINAL)
                    if(dev.read_mem32(CALLBACK)!=ORIGINAL or dev.read_mem32(VFS)!=OEM_SBRK or dev.read_mem32(IDLE)!=IDLE_WORD or
                       dev.read_mem32(0x1000b508)>=LOW or dev.read_mem32(WDT)>>16&255==0xa5):raise RuntimeError('Refuse cleanup while an old hook/heap/task may own RAM')
                    # Before firing, only this16B cookie and launcher could change.
                    low=dev.read(LOW,LOW_BYTES);wanted=before_low[:COOKIE-LOW]+cookie
                    if low not in(before_low,wanted):raise RuntimeError('Unexpected low work RAM changes before task launch')
                    Manager(dev).write(LOW,before_low);Manager(dev).write(HIGH,before_high)
                    result['scratch_restored_verified']=dev.read(LOW,LOW_BYTES)==before_low and dev.read(HIGH,HIGH_BYTES)==before_high
            except Exception as error:result['cleanup_errors'].append(str(error))
        if dev is not None:dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if result['cleanup_errors']:result['result']='recovery_required'
        elif tested and result.get('watchdog_recovery_verified')and result.get('full_flash_preserved'):result['result']=PASS
        save();print(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2),flush=True)
    return 0 if result['result']==PASS else 1


if __name__=='__main__':raise SystemExit(main())
