#!/usr/bin/env python3
"""Run one root-authorized volatile MCE transport trial, then verify OEM recovery.

Host writes are32KiB scratch and one exact IRQ callback. The separately gated
v5 scan variant additionally backs up and restores60KiB private plugin work.
There are no Flash/eFUSE writes. Reviewed payload owns temporary Idle/sbrk/USB/
WDG changes; hardware watchdog ends it before host restores static stack RAM.
"""
from __future__ import annotations
import argparse
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import sys
import time
from types import SimpleNamespace

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
import usb.core
import usb.util
from check_rtl8710bu_watchdog import WatchdogReceiver,port_identity,usb_transport_ready,eject_cd_once
from inspect_realtek_cdrom import DriverCD
from rtl8710bu_usb_context import FreshUsbContext
import check_bulk_trial
from usb_geometry import validate_wire_configuration

BASE=0x10032000
SIZE=0x8000
CALLBACK=0x100001a0
OEM=0x1000aced
ENTRY=BASE|1
PIN='0349d1d3d6d8a9bd0d03363f1a06cf9dc080d5295f0ee52e200bd0a4f0a02715'
PIN_V2='1d850a094f9c8c42362998ac314052a13b017e6c8a7184daa9c93cbf131b5842'
PIN_V3='36fccbc11084c69b7ca334f687c466ef8751d1297e6f1ddff4849dcf5aa6835f'
PIN_V4='737dc0d458177797ada7e3b4adb1a13383a7c1870b2ca020b947ea8a09809e66'
PIN_V5='3a4186fcbc1b3b71d76719f90cf804aadfefec8c1dd6406fe19ff5f6c0282908'
PIN_V7='6dfb3e975eb84f16314209a807b7746708172fdfe829c7ad421ac36f7feb0654'
PIN_V8='3850ee385696e9a865652d35942792161abd42baa3ed3affaf0bd4976e797f3c'
PIN_V9='270105817ed49e49ac87e47f19b9dfee1d2739603b28b495760071ac18478eeb'
PIN_V10='11b2587c33c2cc8aad4451aaacbacf8579f9d220e179303514d60d4ef25cb2c9'
PIN_V11='4ad18a5f410edf9b1ec486dc646770da1f751793f16edc6b9bcd9f08c3c5d225'
SCAN_WORK=0x10020000;SCAN_WORK_BYTES=0xf000;SCAN_COOKIE=0x1002eff0
KNOWN_ZERO_MPS_CONFIG=bytes.fromhex('0902200001010080fa0904000002ffffff020705820200000007050302000000')
APP_SHA='e63ffe9c29a8fdce6d3dcaa12b3642878527137dcdff5d2e1786a776ac941253'
FIELDS=('magic version phase error irq_ipsr foreground_ipsr task_ipsr task_handle '
        'create_result loops host_packets device_packets host_bytes device_bytes bad_packets busy_queues '
        'irq_after idle_before idle_after sbrk_before heap_before heap_current watchdog_before watchdog_after '
        'usoc_before usoc_after dma_interrupt_status dma_errors engine_commands engine_unknown '
        'stop_requested sbrk_failures tx_ring rx_ring stack_begin stack_end tx_index rx_index '
        'tx_bd0 tx_bd1 rx_bd0 rx_bd1 last_length last_copied rerun_before rerun_after').split()
HOT_FIELDS=('hot_version tick_assumed_us phy_off_cr mode_phy_off_cr clock_reset_before clock_reset_after '
            'tx_hw_before tx_sw_before rx_hw_before rx_sw_before '
            'tx_hw_after_reset tx_sw_after_reset rx_hw_after_reset rx_sw_after_reset '
            'tx_hw_after_init tx_sw_after_init rx_hw_after_init rx_sw_after_init '
            'hot_delay_ticks phy_enabled_cr idle_after_switch').split()
CAP=ROOT/'research/realtek-usb-wifi/live/20261210T051110647459Z-native-capture'

def digest(data):return hashlib.sha256(data).hexdigest()

class TrialReceiver(WatchdogReceiver):
    def __init__(self,*args,scan_work=False,**kwargs):
        super().__init__(*args,**kwargs);self.scan_work=scan_work
    def setup(self,register,value):
        if register not in (0x80f8,0x809c,0x806c):raise ValueError('Not a native bridge setup register')
        if register==0x80f8 and not (BASE<=value<BASE+SIZE or value in (CALLBACK,0x4d434501) or
                                      self.scan_work and SCAN_WORK<=value<SCAN_WORK+SCAN_WORK_BYTES):
            raise ValueError('Outside exact trial RAM/callback/trigger whitelist')
        if register==0x806c and value not in (0x84000000,0x87000000):
            raise ValueError('Only RAM write or reviewed cmd7 trigger permitted')
        if self.dev.ctrl_transfer(0x40,5,register,0,value.to_bytes(4,'little'),timeout=1000)!=4:
            raise RuntimeError('Short RAM trial bridge setup')
        self.controls+=1

    def write_ram32(self,address,value):
        if address&3:raise ValueError('Unaligned RAM write')
        if not (BASE<=address<BASE+SIZE or address==CALLBACK and value in (OEM,ENTRY) or
                self.scan_work and SCAN_WORK<=address<SCAN_WORK+SCAN_WORK_BYTES):
            raise ValueError('RAM write escapes reviewed reservation/callback values')
        self.setup(0x80f8,address);self.setup(0x809c,value);self.setup(0x806c,0x84000000);self.wait()

    def fire_trial(self):
        self.setup(0x80f8,0x4d434501);self.setup(0x809c,0x3145434d)
        self.setup(0x806c,0x87000000)
        return self.wait()
    def write_ram(self,address,data):
        ranges=[(BASE,BASE+SIZE)]
        if self.scan_work:ranges.append((SCAN_WORK,SCAN_WORK+SCAN_WORK_BYTES))
        if address&3 or len(data)&3 or not any(lo<=address<=address+len(data)<=hi for lo,hi in ranges):
            raise ValueError('Whole write must remain inside one exact trial reservation')
        return super().write_ram(address,data)

def scan_dependencies(args):
    import check_rtl8710bu_scan_safe_task as scan
    if not all((args.scan_foundation_proof,args.scan_storage_proof,args.scan_stage2_proof)):
        raise RuntimeError('Combined scan requires actual foundation/storage/stage2 proofs')
    plan=ROOT/'research/realtek-usb-wifi/boot-storage/iso-reclaim/safe-scan/storage-plan.json'
    binary=ROOT/'firmware/rtl8710bu-wifi-hid/build-plugin-rom2-scan-safe/ACTUAL_ROM2_SCAN_REVIEW_DO_NOT_INSTALL.bin'
    _,base,window=scan.load_inputs(plan,binary,args.scan_stage2_proof)
    expected=base[:scan.START]+window+base[scan.END:]
    scan.prerequisites(args.scan_foundation_proof,args.scan_storage_proof,expected)
    return expected

def network_dependencies(args):
    import install_rtl8710bu_network_bank_b as storage
    from network_trial import load_provision
    if not args.network_storage_proof or not args.provision_file:
        raise RuntimeError('Network trial needs actual bankB storage proof and private RWC2')
    plan,base,target=storage.load_inputs();expected=base[:storage.START]+target+base[storage.END:]
    proof=json.loads(args.network_storage_proof.read_text())
    if (proof.get('result')!='network_bank_b_stored_no_activation' or proof.get('payload_sha256')!=storage.PAYLOAD_SHA or
        not proof.get('full_array_verified') or not proof.get('scan_bank_preserved') or proof.get('cleanup_errors') or
        proof.get('final_array_sha256')!=plan['target_full_array_sha256']):
        raise RuntimeError('Actual exact bankB storage/complete recovery proof missing')
    return expected,load_provision(args.provision_file)

def restore_scan_work(dev,before,cookie,after_reset,network_work=False):
    if not isinstance(dev,TrialReceiver) or not dev.scan_work or len(before)!=SCAN_WORK_BYTES or len(cookie)!=16:
        raise RuntimeError('Exact scan work backup/receiver/cookie required')
    if dev.read_mem32(0x1000b508)>=SCAN_WORK:raise RuntimeError('New boot libc heap owns scan work reservation')
    if (dev.read_mem32(0x40002800)>>16&255==0xa5 or dev.read_mem32(CALLBACK)!=OEM or
        dev.read_mem32(0x10005eb0)!=0xbf004770 or dev.read_mem32(0x1000106c)!=0x100064c5):
        raise RuntimeError('Cannot restore scan RAM while an old task/hook/watchdog may still own it')
    current=dev.read(SCAN_WORK,SCAN_WORK_BYTES)
    if current==before:return
    at=SCAN_COOKIE-SCAN_WORK
    if current[at:at+16]!=cookie:raise RuntimeError('Scan work provenance cookie differs; preserving new-boot RAM')
    without_cookie=current[:at]+before[at:at+16]+current[at+16:]
    record_at,record=(0x2c,(0x32485752,2)) if network_work else (0x18,(0x31535752,1))
    if without_cookie!=before and (not after_reset or struct.unpack_from('<2I',current,record_at)!=record):
        raise RuntimeError('Scan work is not known plugin residue; preserving RAM')
    dev.write_ram(SCAN_WORK,before)
    if dev.read(SCAN_WORK,SCAN_WORK_BYTES)!=before:raise RuntimeError('Complete scan work restore differs')

def open_receiver(scan_work=False):
    context=FreshUsbContext();context.__enter__()
    dev=TrialReceiver(backend=context.backend,owned_context=context,scan_work=scan_work)
    try:dev.__enter__();return dev
    except Exception:
        dev.close();raise

def verify_heap(dev):
    region_bytes=dev.read(0x1000b05c,32)
    expected=bytes((CAP/'sram-10000000-10040000.private.bin').read_bytes()[0xb05c:0xb07c])
    if region_bytes!=expected:raise RuntimeError('OEM heap_5 region descriptors changed')
    regions=[]
    for i in range(0,32,8):
        start,size=struct.unpack_from('<II',region_bytes,i)
        if not size:break
        if max(start,BASE)<min(start+size,BASE+SIZE):raise RuntimeError('RTOS region overlaps probe')
        regions.append((start,start+size))
    for _ in range(3):
        available=dev.read_mem32(0x1000b4d8)
        address=dev.read_mem32(0x1000b4e8);seen=set();blocks=[];total=0
        while address:
            if address in seen or address&7 or len(seen)>64:raise RuntimeError('Invalid heap_5 free-list chain')
            if not any(lo<=address and address+8<=hi for lo,hi in regions):raise RuntimeError('Free-list node outside OEM regions')
            seen.add(address);nxt,size=struct.unpack('<II',dev.read(address,8))
            if size&0x80000000 or size&7 or nxt and nxt<=address:raise RuntimeError('Invalid free-list order/size')
            if size and not any(lo<=address and address+size<=hi for lo,hi in regions):raise RuntimeError('Free block escapes OEM region')
            blocks.append({'address':hex(address),'next':hex(nxt),'bytes':size});total+=size;address=nxt
        if available==dev.read_mem32(0x1000b4d8)==total:
            if available<512:raise RuntimeError('Insufficient OEM heap for72-byteTCB')
            return {'regions':[[hex(a),hex(b)]for a,b in regions],'free_bytes':available,'blocks':blocks}
        time.sleep(0.02)
    raise RuntimeError('Heap snapshot changed during all consistency checks')

def original_state(dev,out,label):
    reference=(ROOT/'research/realtek-usb-wifi/analysis/app_ram.private.bin').read_bytes()
    if digest(reference)!=APP_SHA:raise RuntimeError('Wrong local OEM app reference')
    addresses=(CALLBACK,0x100000e0,0xe000ed08,0x10005eb0,0x1000106c,0x1000b504,
               0x1000b508,0x1000b5fc,0x40002800)
    values={hex(a):dev.read_mem32(a) for a in addresses}
    expected={CALLBACK:OEM,0x100000e0:0xde4d,0xe000ed08:0x10000000,
              0x10005eb0:0xbf004770,0x1000106c:0x100064c5,0x1000b504:1,0x1000b5fc:1}
    if any(values[hex(a)]!=v for a,v in expected.items()):raise RuntimeError('Original IRQ/Idle/VFS/allocator/scheduler mismatch')
    if not 0x10016550<=values['0x1000b508']<0x10030000:raise RuntimeError('libc heap reaches reserved RAM')
    if values['0x40002800']>>16&255==0xa5:raise RuntimeError('Watchdog already active')
    vfs=dev.read(0x10001050,32)
    captured=(CAP/'sram-10000000-10040000.private.bin').read_bytes()[0x1050:0x1070]
    if vfs!=captured:raise RuntimeError('OEM VFS callback table changed')
    ram=dev.read(0x10005000,0x605c)
    if ram!=reference[:0x605c]:raise RuntimeError('OEM immutable RAM text/rodata differs')
    (out/(label+'-app-text.private.bin')).write_bytes(ram)
    flash=dev.read(0x08008040,len(reference))
    if flash!=reference:raise RuntimeError('Original Flash app changed')
    marker=dev.read(0x081ff000,32)
    if digest(marker)!='497942d7c78402360616eaca51a09081941b27a8547d61c027d174cb0f094778':
        raise RuntimeError('Known successful Flash marker differs')
    rom=(CAP/'rom-00000000-00080000.private.bin').read_bytes()
    samples=[]
    #5250..54BC includes real PHY_Cmd52EC and SW_RST5474 as well as mode/BD APIs.
    for address,length in ((0x5250,0x26c),(0xe3e4,0x7c),(0xc00,0x40),(0xde4c,0x40)):
        data=dev.read(address,length)
        if data!=rom[address:address+length]:raise RuntimeError('Actual ROM API identity differs')
        samples.append({'address':hex(address),'bytes':length,'sha256':digest(data)})
    return {'registers':{k:hex(v)for k,v in values.items()},'vfs_sha256':digest(vfs),
            'app_text_sha256':digest(ram),'flash_app_sha256':digest(flash),
            'flash_marker_sha256':digest(marker),'heap':verify_heap(dev),'rom_samples':samples,
            'usoc_snapshot':{hex(0x400c2000+off):hex(dev.read_mem32(0x400c2000+off))
                             for off in (0,4,8,12,16,20,24,32,36,40,44,48,56)}},marker

def wait_recovered(initial,deadline,result,save):
    ejected=False;last=initial
    while time.monotonic()<deadline:
        now=port_identity()
        if now!=last:
            result['enumeration_events'].append({'seconds':round(time.monotonic()-result['_trigger'],3),'identity':now})
            last=now;save()
        if now is None:time.sleep(0.05);continue
        if (now['vid'],now['pid'])==('1784','0008'):
            time.sleep(0.05);continue
        if now['vid']!='0bda' or now['pid'] not in ('1a2b','b711'):
            raise RuntimeError('Unexpected identity on pinned port; no further access')
        if now==initial:
            time.sleep(0.05);continue
        ready,reason=usb_transport_ready(now)
        if not ready:
            time.sleep(0.05);continue
        if now['pid']=='b711':return now
        if not ejected:
            with FreshUsbContext() as context:
                cd=DriverCD('1-5',backend=context.backend);context.own_device(cd.dev)
                try:
                    cd.claim()
                    result['standard_cd_eject_attempted']=True
                    eject_cd_once(cd,now,deadline,result,save)
                    # EIO is accepted by the shared helper ONLY after a fresh
                    # native identity proves the switch. Close the removed CD
                    # without attempting to rebind its stale driver handle.
                    cd.switched=True
                    result['standard_cd_eject_sent']=True
                    ejected=True
                finally:
                    errors=cd.close()
                    if errors:raise RuntimeError('CD cleanup:'+repr(errors))
            save()
        time.sleep(0.05)
    raise TimeoutError('Known OEM mode did not return within45s after trial trigger')

def close_old(dev,result):
    # Root forbids reattaching an MCE reader to private ECHO samples. The old
    # Wi-Fi handle also must not start its driver while a mode switch is pending.
    if dev.dev is not None:
        current=port_identity()
        if current!=result['initial_usb']:dev.reset_disappearance_observed=True
        if dev.detached:result['old_wifi_reattach_deferred_to_new_boot']=True
        dev.detached=False
    dev.close()
    result['expected_disconnect_errors'].extend(dev.expected_disconnect_errors)
    result['cleanup_errors'].extend(dev.cleanup_errors)

def check_wire_and_reset_once(dev,initial,result,save,allow_reset=True,allow_known_zero_mps=False):
    if port_identity()!=initial:raise RuntimeError('Old node changed before wire identity check')
    descriptor=bytes(dev.dev.ctrl_transfer(0x80,6,0x0100,0,18,timeout=500))
    result['wire_device_descriptor']={'hex':descriptor.hex(),'sysfs_identity':port_identity()};save()
    if len(descriptor)!=18 or descriptor[:2]!=b'\x12\x01':raise RuntimeError('Invalid on-wire Device descriptor')
    vid,pid=struct.unpack_from('<HH',descriptor,8)
    result['wire_device_descriptor'].update({'vid':hex(vid),'pid':hex(pid)})
    save()
    # A reset is allowed only once, on the exact old pinned node, after actual
    # Device and Config descriptors already prove our new iNIC profile. No
    # heuristic VID change or unrelated device can enter this branch.
    if (vid,pid)!=(0x1784,0x0008):return
    if port_identity()!=initial:raise RuntimeError('Old node changed before wire config check')
    header=bytes(dev.dev.ctrl_transfer(0x80,6,0x0200,0,9,timeout=500))
    result['wire_configuration_header']={'hex':header.hex()};save()
    if len(header)!=9 or header[:2]!=b'\x09\x02':raise RuntimeError('Invalid wire config header')
    length=int.from_bytes(header[2:4],'little')
    if not 9<=length<=256:raise RuntimeError('Wire configuration length outside reviewed bound')
    config=bytes(dev.dev.ctrl_transfer(0x80,6,0x0200,0,length,timeout=500))
    # Preserve the actual unexpected shape before the strict reset guard can
    # reject it. Evidence capture must not depend on the hypothesis succeeding.
    result['wire_configuration']={'hex':config.hex()};save()
    if not allow_reset:
        result['wire_capture_only_completed']=True;save();return
    try:geometry=validate_wire_configuration(config)
    except ValueError:
        # A diagnostic exception for the exact32-byte shape captured on this
        # v3 build. It does not permit bulk, change the default validator, or
        # accept another invalid packet size/configuration.
        if not allow_known_zero_mps or config!=KNOWN_ZERO_MPS_CONFIG:raise
        geometry={'interface':[0,0,2,0xff,0xff,0xff],
                  'endpoints':[[0x82,2,0],[0x03,2,0]]}
        result['known_zero_mps_diagnostic_exception']=True
    result['wire_configuration'].update(geometry)
    save()
    if port_identity()!=initial:raise RuntimeError('Old node changed before one allowed USB reset')
    if result.get('host_usb_reset_attempted'):raise RuntimeError('Refusing second host USB reset')
    result['host_usb_reset_attempted']=True;save()
    try:dev.dev.reset();result['host_usb_reset_returned']=True
    except usb.core.USBError as error:
        # Linux intentionally disconnects when descriptors changed during reset.
        result['host_usb_reset_error']={'errno':error.errno,'message':str(error)}
        if error.errno!=19:result['host_usb_reset_unexpected_error']=True
    save()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,default=HERE/'runtime-offline')
    p.add_argument('--wire-capture-only',action='store_true',help='Only standard Device/Config reads; never reset or bulk')
    p.add_argument('--reset-known-zero-mps',action='store_true',help='reviewed v3/v4: one diagnostic reset for the exact captured zero-MPS Config')
    p.add_argument('--scan-foundation-proof',type=Path)
    p.add_argument('--scan-storage-proof',type=Path)
    p.add_argument('--scan-stage2-proof',type=Path)
    p.add_argument('--network-storage-proof',type=Path)
    p.add_argument('--provision-file',type=Path)
    p.add_argument('--run',action='store_true')
    args=p.parse_args()
    if not args.run:p.error('--run required for the already-authorized RAM trial')
    meta=json.loads((args.build/'manifest.json').read_text())
    if args.wire_capture_only and not meta.get('dma_reset'):p.error('Capture-only is reviewed only for v3 DMA-reset payload')
    if args.reset_known_zero_mps and (args.wire_capture_only or not meta.get('dma_reset')):
        p.error('Known-zero-MPS reset requires v3 and excludes capture-only')
    emu=json.loads((args.build/'emulation-result.json').read_text())
    payload=(args.build/'runtime_probe.bin').read_bytes()
    scan_after_inic=meta.get('scan_after_inic',False)
    vendor_power_prep=meta.get('vendor_power_prep',False)
    large_out_buffer=meta.get('large_out_buffer',False)
    late_reset_probe=meta.get('late_reset_probe',False)
    local_mac_owner=meta.get('local_mac_owner',False)
    network_bank_b=meta.get('network_bank_b',False)
    if network_bank_b and not local_mac_owner:raise RuntimeError('Network candidate requires the actual local MAC gate fix')
    if local_mac_owner and (late_reset_probe or not large_out_buffer):raise RuntimeError('MAC route experiment must use the v8 base without late reset')
    if late_reset_probe and not large_out_buffer:raise RuntimeError('Late reset diagnostic requires the pinned v8 path')
    if large_out_buffer and not vendor_power_prep:raise RuntimeError('Large OUT candidate requires the reviewed v7 scan/power path')
    if meta.get('clear_mac_isolation') and not vendor_power_prep:
        raise RuntimeError('v6 isolation-only candidate remains offline; baseline ISO is already clear')
    if vendor_power_prep and (not meta.get('clear_mac_isolation') or not scan_after_inic):
        raise RuntimeError('Vendor power preparation requires the exact combined scan variant')
    if meta.get('clear_no_tx_bd') and (not meta.get('dma_reset') or meta.get('variant')!=(11 if network_bank_b else 10 if local_mac_owner else 9 if late_reset_probe else 8 if large_out_buffer else 7 if vendor_power_prep else 5 if scan_after_inic else 4)):
        raise RuntimeError('v4 NO_TX_BD acknowledgement requires the reviewed DMA-reset variant')
    if scan_after_inic and (not meta.get('clear_no_tx_bd') or args.wire_capture_only):
        raise RuntimeError('Combined scan requires the pinned v4 transport handling and excludes capture-only')
    pin=PIN_V11 if network_bank_b else PIN_V10 if local_mac_owner else PIN_V9 if late_reset_probe else PIN_V8 if large_out_buffer else PIN_V7 if vendor_power_prep else PIN_V5 if scan_after_inic else PIN_V4 if meta.get('clear_no_tx_bd') else PIN_V3 if meta.get('dma_reset') else PIN_V2 if meta.get('hot_reset') else PIN
    if digest(payload)!=pin or meta['sha256']!=pin or emu['payload_sha256']!=pin or not emu['passed'] or len(emu['cases'])<9 or len(payload)!=SIZE:
        raise RuntimeError('Reviewed runtime pin/emulation changed')
    if scan_after_inic and len(emu['cases'])<14:raise RuntimeError('Actual combined constructor and bounded query models required')
    if not network_bank_b and vendor_power_prep and len(emu['cases'])<23:raise RuntimeError('Vendor power byte-width/order and unavailable-bus models required')
    if not network_bank_b and large_out_buffer and len(emu['cases'])<29:raise RuntimeError('Large OUT buffer and bounded SYS snapshot models required')
    if late_reset_probe and len(emu['cases'])<36:raise RuntimeError('Actual50us ROM reset sequence, poll limit and prerequisite models required')
    if not network_bank_b and local_mac_owner and len(emu['cases'])<34:raise RuntimeError('MAC gate byte-width, preservation and original constructor models required')
    if network_bank_b and len(emu['cases'])<19:raise RuntimeError('BankB constructor, one-shot magic-last provisioning and refusal models required')
    private_provision=None
    if network_bank_b:scan_array,private_provision=network_dependencies(args)
    else:scan_array=scan_dependencies(args) if scan_after_inic else None
    os.umask(0o077)
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-mce-ram-transport');out.mkdir(parents=True)
    result={'started_utc':stamp,'result':'in_progress','payload_sha256':pin,'hot_reset':meta.get('hot_reset',False),
            'dma_reset':meta.get('dma_reset',False),
            'clear_no_tx_bd':meta.get('clear_no_tx_bd',False),
            'scan_after_inic':scan_after_inic,
            'vendor_power_prep':vendor_power_prep,
            'large_out_buffer':large_out_buffer,
            'late_reset_probe':late_reset_probe,
            'local_mac_owner':local_mac_owner,
            'network_bank_b':network_bank_b,
            'private_configuration_provided':network_bank_b,
            'wire_capture_only':args.wire_capture_only,
            'reset_known_zero_mps':args.reset_known_zero_mps,
            'nvm_write_attempted':False,'efuse_write_attempted':False,'input_samples_sent':False,
            'firmware_uploaded_after_reset':False,'ram_write_attempted':False,
            'cleanup_errors':[],'expected_disconnect_errors':[],'enumeration_events':[]}
    def save():(out/'result.json').write_text(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2)+'\n')
    def phase(value):result['phase']=value;save();print(value,flush=True)
    print('Evidence:',out,flush=True);save()
    dev=None;before=None;marker=None;touched=False;triggered=False;recovered=False;scan_before=None
    scan_cookie=b'MCSCAN01'+secrets.token_bytes(8)
    try:
        phase('preflight')
        dev=open_receiver(scan_work=scan_after_inic);result['initial_usb']=port_identity()
        result['initial'],marker=original_state(dev,out,'initial');save()
        if scan_after_inic:
            if dev.read_mem32(0x1000b508)>=SCAN_WORK:raise RuntimeError('libc heap reaches scan reservation')
            phase('verify_full_stored_scan_array')
            actual=dev.read(0x08000000,len(scan_array),progress=lambda n,total:print(json.dumps({'phase':'scan-full-array-before','bytes':n,'total':total}),flush=True)if n%0x20000==0 else None)
            if actual!=scan_array:raise RuntimeError('Complete stored scan Flash and preserved bytes differ')
            (out/'full-array-before.private.bin').write_bytes(actual);result['full_array_before_verified']=True
            scan_before=dev.read(SCAN_WORK,SCAN_WORK_BYTES)
            (out/'scan-work-before.private.bin').write_bytes(scan_before)
            if dev.read(SCAN_WORK,SCAN_WORK_BYTES)!=scan_before:raise RuntimeError('Scan reservation changes during double backup')
            result['scan_work_backup_sha256']=digest(scan_before);result['scan_cookie_hex']=scan_cookie.hex();save()
        phase('backup_32k')
        before=dev.read(BASE,SIZE);(out/'scratch-before.private.bin').write_bytes(before)
        second=dev.read(BASE,SIZE)
        if second!=before:raise RuntimeError('Reserved32KiB changed during double backup; not safe scratch')
        result['scratch_backup_sha256']=digest(before);result['double_backup_equal']=True
        phase('upload_32k')
        touched=True;result['ram_write_attempted']=True;save()
        dev.write_ram(BASE,payload)
        if scan_after_inic:
            dev.write_ram(SCAN_COOKIE,scan_cookie)
            if dev.read(SCAN_COOKIE,16)!=scan_cookie:raise RuntimeError('Combined scan cookie readback differs')
        uploaded=dev.read(BASE,SIZE)
        if uploaded!=payload:raise RuntimeError('Full32KiB RAM readback differs')
        result['upload_readback_sha256']=digest(uploaded)
        if (dev.read_mem32(CALLBACK)!=OEM or dev.read_mem32(0x10005eb0)!=0xbf004770 or
            dev.read_mem32(0x1000106c)!=0x100064c5 or dev.read_mem32(0x1000b508)>=(SCAN_WORK if scan_after_inic else 0x10030000) or
            dev.read_mem32(0x40002800)>>16&255==0xa5):raise RuntimeError('Guard changed before arm')
        phase('arm_once')
        dev.write_ram32(CALLBACK,ENTRY)
        if dev.read_mem32(CALLBACK)!=ENTRY:raise RuntimeError('Callback arm readback differs')
        triggered=True;result['_trigger']=time.monotonic();result['trigger_attempted']=True;save()
        try:result['arm_return']=hex(dev.fire_trial())
        except Exception as error:result['arm_return_error']=type(error).__name__+': '+str(error)
        save()
        # No more native polling while the Idle task changes the controller.
        phase('observe_mce_identity')
        end=result['_trigger']+7
        mce=None;last=result['initial_usb'];wire_checked=False
        while time.monotonic()<end:
            ident=port_identity()
            if ident!=last:
                result['enumeration_events'].append({'seconds':round(time.monotonic()-result['_trigger'],3),'identity':ident})
                last=ident;save()
            if ident and (ident['vid'],ident['pid'])==('1784','0008'):
                mce=ident;break
            if meta.get('dma_reset') and ident==result['initial_usb'] and not wire_checked and time.monotonic()-result['_trigger']>0.2:
                wire_checked=True
                try:check_wire_and_reset_once(dev,result['initial_usb'],result,save,
                    allow_reset=not args.wire_capture_only,allow_known_zero_mps=args.reset_known_zero_mps)
                except Exception as error:result['wire_check_error']=type(error).__name__+': '+str(error);save()
                continue
            if ident and ident!=result['initial_usb'] and ident['vid']=='0bda':break
            if ident and (ident['vid'],ident['pid']) not in (('0bda','b711'),('0bda','1a2b')):
                raise RuntimeError('Unexpected identity during reviewed mode change')
            time.sleep(0.05)
        close_old(dev,result);dev=None;save()
        if mce and not args.wire_capture_only:
            result['mce_usb']=mce
            phase('mce_bulk_transport')
            bulk={'passed':False,'input_samples_sent':False,'port':'1-5','frames':[]}
            # Wait only for this exact new USB node to appear. Each enumeration
            # attempt owns a fresh context; no cached backend polling.
            for _ in range(20):
                node=Path('/dev/bus/usb')/f"{mce['busnum']:03d}"/f"{mce['devnum']:03d}"
                if node.exists():break
                time.sleep(0.05)
            def save_bulk():(out/'bulk-result.json').write_text(json.dumps(bulk,indent=2)+'\n')
            try:check_bulk_trial.run(SimpleNamespace(port='1-5',devnum=mce['devnum'],deadline=12. if network_bank_b else 10.,finish=True,scan_after_inic=scan_after_inic,power_snapshot=vendor_power_prep,large_out_buffer=large_out_buffer,late_reset_probe=late_reset_probe,network_bank_b=network_bank_b,private_provision=private_provision),bulk,save=save_bulk)
            except Exception as error:bulk['error']=type(error).__name__+': '+str(error)
            (out/'bulk-result.json').write_text(json.dumps(bulk,indent=2)+'\n')
            result['bulk']=bulk;save()
        elif args.wire_capture_only:
            result['bulk']={'passed':False,'skipped':True,'reason':'Explicit standard-descriptor capture-only trial'}
        else:
            result['bulk']={'passed':False,'error':'MCE identity not observed within7s'}
        phase('wait_watchdog_oem_recovery')
        result['recovered_usb']=wait_recovered(result['initial_usb'],result['_trigger']+45,result,save)
        recovered=True;save()
        # Open with another independent context; sysfs→usbfs constructor races
        # can be retried only before a successful native receiver is opened.
        for _ in range(20):
            try:dev=open_receiver(scan_work=scan_after_inic);break
            except (RuntimeError,usb.core.USBError):time.sleep(0.05)
        if dev is None:raise RuntimeError('Cannot open recovered OEM after readiness')
        phase('verify_new_boot_before_restore')
        result['recovered'],after_marker=original_state(dev,out,'recovered')
        if after_marker!=marker:raise RuntimeError('Successful Flash marker changed')
        result['flash_marker_preserved']=True
        residue=dev.read(BASE,SIZE)
        if not network_bank_b:(out/'scratch-after-reset.private.bin').write_bytes(residue)
        else:result['post_trial_secret_RAM_dump_omitted']=True
        state=struct.unpack_from('<%dI'%len(FIELDS),residue,0x7c00)
        result['runtime_witness']=dict(zip(FIELDS,(hex(v)for v in state)))
        if meta.get('hot_reset') or meta.get('dma_reset'):
            hot=struct.unpack_from('<%dI'%len(HOT_FIELDS),residue,0x7c00+4*len(FIELDS)+32)
            result['hot_reset_witness']=dict(zip(HOT_FIELDS,(hex(v)for v in hot)))
            if scan_after_inic:
                fields=struct.unpack_from('<3I',residue,0x7c00+4*len(FIELDS)+32+4*len(HOT_FIELDS))
                result['combined_scan_witness']=dict(zip(('entry','result','started'),(hex(v) for v in fields)))
                if vendor_power_prep:
                    offset=0x7c00+4*len(FIELDS)+32+4*len(HOT_FIELDS)+12
                    words=struct.unpack_from('<14I',residue,offset)
                    result['vendor_power_witness']={'isolation_before':hex(words[0]),'isolation_after':hex(words[1]),
                        'isolation_changed':words[2],'before':[hex(v) for v in words[3:8]],
                        'after':[hex(v) for v in words[8:13]],'prepared':words[13]}
                    if late_reset_probe:
                        fields=struct.unpack_from('<4I',residue,offset+56)
                        result['late_reset_witness']=dict(zip(('probe_used','FW_before','FW_after','wait_ticks'),(hex(v) for v in fields)))
                    if local_mac_owner:
                        fields=struct.unpack_from('<4I',residue,offset+56)
                        result['local_mac_owner_witness']=dict(zip(('F0_before','F0_after','write_performed','readback_error'),(hex(v) for v in fields)))
        prefix_end=int(meta['symbols']['__bss_start__'],0)-BASE
        if residue[:prefix_end]!=payload[:prefix_end]:raise RuntimeError('New-boot scratch text provenance differs; refusing overwrite')
        if scan_after_inic:
            # Capture retained diagnostics promptly; do not overwrite anything
            # until the new boot and complete Flash comparison both succeed.
            scan_residue=dev.read(SCAN_WORK,SCAN_WORK_BYTES)
            if not network_bank_b:(out/'scan-work-after-reset.private.bin').write_bytes(scan_residue)
            else:
                from network_trial import decode_network
                try:result['post_reset_network_health']=decode_network(b'NETS'+scan_residue[0x2c:0x68])
                except RuntimeError as error:result['post_reset_network_health_error']=str(error)
                result['post_reset_factory_record']=[hex(v) for v in struct.unpack_from('<3I',scan_residue,0x1c)]
                result['post_reset_network_scalars']={
                    'wifi_error_enum':hex(struct.unpack_from('<I',scan_residue,0)[0]),
                    'join_status':hex(struct.unpack_from('<I',scan_residue,0xca4)[0]),
                    'private_heap_free':struct.unpack_from('<I',scan_residue,0x41c)[0]}
                # Only typed scalar diagnostics are retained; never dump the
                # work window, provision blob or packet buffers with secrets.
                save()
            actual=dev.read(0x08000000,len(scan_array),progress=lambda n,total:print(json.dumps({'phase':'scan-full-array-after','bytes':n,'total':total}),flush=True)if n%0x20000==0 else None)
            (out/'full-array-after.private.bin').write_bytes(actual)
            if actual!=scan_array:raise RuntimeError('Flash changed during the RAM-only combined scan trial')
            result['full_flash_preserved']=True
            restore_scan_work(dev,scan_before,scan_cookie,True,network_work=network_bank_b);result['scan_work_restored_verified']=True
            result['radio_reception_verified']=bool(result.get('bulk',{}).get('network',{}).get('association_verified') if network_bank_b else result.get('bulk',{}).get('wifi',{}).get('RF_reception_verified'))
        phase('restore_32k_after_verified_reset')
        dev.write_ram(BASE,before)
        if dev.read(BASE,SIZE)!=before:raise RuntimeError('Full32KiB restore mismatch')
        result['scratch_restored_verified']=True
        result['final_callback']=hex(dev.read_mem32(CALLBACK))
        result['result']=('wire_geometry_captured_and_oem_recovered' if args.wire_capture_only and result.get('wire_capture_only_completed')
                          else 'mce_ram_transport_and_watchdog_recovery_verified' if result.get('bulk',{}).get('passed')
                          else 'mce_transport_failed_oem_recovered')
    except Exception as error:
        result['result']='failed';result['error']=type(error).__name__+': '+str(error);save()
    finally:
        if dev is not None:
            if touched and not triggered and before is not None:
                try:
                    cb=dev.read_mem32(CALLBACK)
                    if cb==ENTRY:dev.write_ram32(CALLBACK,OEM)
                    elif cb!=OEM:raise RuntimeError('Unknown callback during pre-trigger cleanup')
                    if scan_after_inic and scan_before is not None:restore_scan_work(dev,scan_before,scan_cookie,False,network_work=network_bank_b)
                    dev.write_ram(BASE,before)
                    if dev.read(BASE,SIZE)!=before:raise RuntimeError('Pre-trigger scratch restore mismatch')
                    result['scratch_restored_verified']=True
                except Exception as error:result['cleanup_errors'].append(str(error))
            dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if triggered and not recovered:result['cleanup_errors'].append('OEM reset recovery not completed; RAM not overwritten')
        if result['cleanup_errors']:result['result']='recovery_required'
        driver=Path('/sys/bus/usb/devices/1-5:1.0/driver')
        result['final_driver']=driver.resolve().name if driver.exists() else None
        save();print(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2),flush=True)
    return 0 if result['result'] in ('mce_ram_transport_and_watchdog_recovery_verified','wire_geometry_captured_and_oem_recovered') else 1

if __name__=='__main__':raise SystemExit(main())
