#!/usr/bin/env python3
"""Finite real stored-config/boot-page/LAN to USB-capture acceptance trial.

No erase/config/activation writes. Exactly one fresh boot-page PP by the device.
USB input samples go to an exclusive libusb capture, with the OS driver detached.
"""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import secrets
import struct
import sys
import time
from types import SimpleNamespace
import zlib
from elftools.elf.elffile import ELFFile
import run_ram_trial as old
from run_config_provision import config_image,PASS as CONFIG_PASS
from network_trial import load_provision,decode_network
import owner_lan_trial
import owner_private_diagnostics
sys.path.insert(0,str(old.ROOT/'scripts'))
import prepare_rtl8710bu_device_config_pages as prepare

ROOT=old.ROOT;HERE=Path(__file__).resolve().parent;BUILD=HERE/'runtime-v12-owner-offline'
PIN='ad926debfdb3447e698387685b1ccd4bccfcd001dca37f21fffa1cb55991642b'
CONTINUOUS_PIN='f30b286b925c464e46776c0c0fe287fe1cdf28c30c80832e1680b6b188708165'
CHILD='3f5b057bce2bd5e22004f4ee2e22d60b565d91cb5c2ade2c125a7899e856b06e'
PASS='stored_config_durable_boot_LAN_to_USB_capture_and_recovery_verified'
RECOVERED_FAILURE='owner_trial_failed_original_firmware_and_RAM_recovered'
def record(boot,tag):
    head=b'BPJ1'+struct.pack('<I',boot)
    return head+struct.pack('<I',zlib.crc32(head+tag+struct.pack('<I',496)))
def inputs(build,config_proof,private_file,prior=None):
    meta=json.loads((build/'manifest.json').read_text());proof=json.loads((build/'owner-emulation-result.json').read_text())
    payload=(build/'runtime_probe.bin').read_bytes();blob=load_provision(private_file)
    continuous=meta.get('continuous_owner') is True;pin=CONTINUOUS_PIN if continuous else PIN
    if (old.digest(payload)!=pin or meta.get('sha256')!=pin or not meta.get('owner_rpc') or meta.get('variant')!=(14 if continuous else 12) or
        not meta.get('local_mac_owner') or not meta.get('large_out_buffer') or len(payload)!=old.SIZE or
        proof.get('payload_sha256')!=pin or not proof.get('passed') or proof.get('case_count')!=9 or proof.get('child_sha256')!=CHILD or
        not proof.get('independent_full_HMAC_oracles_passed') or not proof.get('original_Linux_decoder_verified_on_actual_modeled_DMA_bytes')):
        raise RuntimeError('Exact actual owner/queue/crypto/decoder model proof required')
    if continuous:
        life=json.loads((build/'lifetime-emulation-result.json').read_text())
        if not life.get('passed') or life.get('case_count')!=7 or life.get('payload_sha256')!=pin or not life.get('actual_owner_and_ROM_instructions'):
            raise RuntimeError('Exact continuous owner/watchdog fail-stop model proof required')
    _,_,fresh=prepare.inputs();expected=fresh[:0x1dd000]+config_image(blob)+fresh[0x1de000:]
    cfg=json.loads(config_proof.read_text());cfg_array=(config_proof.parent/'full-array-after.private.bin').read_bytes()
    if (cfg.get('result')!=CONFIG_PASS or not cfg.get('private_config_stored') or not cfg.get('all_boot_pages_still_FF') or
        not cfg.get('full_array_verified') or not cfg.get('scratch_restored_verified') or cfg.get('cleanup_errors') or
        cfg.get('final_array_sha256')!=old.digest(expected) or cfg_array!=expected):
        raise RuntimeError('Actual committed same-key config, complete-array and recovery proof required')
    before=expected;previous=0
    if prior is not None:
        p=json.loads(prior.read_text())
        if (p.get('result')not in(PASS,RECOVERED_FAILURE) or p.get('payload_sha256')not in(PIN,CONTINUOUS_PIN) or not p.get('full_array_verified') or
            not p.get('scratch_restored_verified') or not p.get('scan_work_restored_verified') or p.get('cleanup_errors') or
            p.get('configuration_array_sha256')!=cfg['final_array_sha256']):
            raise RuntimeError('Prior owner boot is not a matching fully recovered acceptance')
        if p.get('result')==PASS and p.get('payload_sha256')==CONTINUOUS_PIN and not p.get('bulk',{}).get('continuous_runtime_verified'):
            raise RuntimeError('Prior continuous owner lacks sustained hardware acceptance')
        previous=p.get('boot_number')
        if not isinstance(previous,int)or not 1<=previous<496:raise RuntimeError('Counter exhausted or malformed prior boot')
        b=bytearray(expected)
        for boot in range(1,previous+1):b[0x1e0000+(boot-1)*256:0x1e0000+(boot-1)*256+12]=record(boot,blob[48:64])
        before=bytes(b)
        if p.get('final_array_sha256')!=old.digest(before) or (prior.parent/'full-array-after.private.bin').read_bytes()!=before:
            raise RuntimeError('Prior boot journal differs from exact device lineage')
    boot_number=previous+1;after=bytearray(before);at=0x1e0000+previous*256
    if after[at:at+256]!=b'\xff'*256:raise RuntimeError('Target boot page is not fresh')
    after[at:at+12]=record(boot_number,blob[48:64])
    with (build/'runtime_probe.elf').open('rb')as f:text=ELFFile(f).get_section_by_name('.text').data()
    if not payload.startswith(text):raise RuntimeError('Immutable owner code image differs')
    return meta,payload,blob,before,bytes(after),boot_number,len(text),cfg['final_array_sha256']
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true');p.add_argument('--build',type=Path,default=BUILD)
    p.add_argument('--config-proof',required=True,type=Path);p.add_argument('--provision-file',required=True,type=Path)
    p.add_argument('--sustain-seconds',type=float,default=0,help='For fixed v14 only: finite60..120second LAN/USB/watchdog acceptance')
    p.add_argument('--renew-interval',type=float,default=20,help='Continuous trial HELLO renewal interval2..20s')
    p.add_argument('--prior-owner-proof',type=Path);a=p.parse_args()
    if not a.run:p.error('Explicit --run required for this fixed LAN/USB sample capture')
    meta,payload,blob,before_flash,after_flash,boot,text_bytes,cfg_sha=inputs(a.build,a.config_proof,a.provision_file,a.prior_owner_proof)
    continuous=meta.get('continuous_owner') is True
    if (continuous and not 60<=a.sustain_seconds<=120) or (not continuous and a.sustain_seconds):
        p.error('Continuous payload requires60..120second sustain; finite v12 requires zero')
    if not 2<=a.renew_interval<=20:p.error('Renew interval must be2..20s')
    private_diag_layout=owner_private_diagnostics.layout(meta)
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-owner-LAN-USB-capture');out.mkdir(parents=True)
    j={'started_utc':stamp,'result':'in_progress','payload_sha256':meta['sha256'],'child_sha256':CHILD,'boot_number':boot,
        'configuration_array_sha256':cfg_sha,'nvm_boot_page_PP_expected':1,'erase_attempted':False,'private_config_written':False,
        'boot_activation_attempted':False,'OS_input_sent':False,'USB_samples_to_exclusive_capture':True,
        'cleanup_errors':[],'expected_disconnect_errors':[],'enumeration_events':[],'firmware_uploaded_after_reset':False,
        'post_trial_secret_RAM_dump_omitted':True,'continuous_owner':continuous,'sustain_seconds_requested':a.sustain_seconds}
    def save():(out/'result.json').write_text(json.dumps({k:v for k,v in j.items()if not k.startswith('_')},indent=2)+'\n')
    def phase(name):j['phase']=name;save();print(name,flush=True)
    def array(dev,label):
        data=dev.read(0x08000000,0x200000,progress=lambda n,total:print(json.dumps({'phase':label,'bytes':n}),flush=True)if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;backup=None;work=None;touched=False;triggered=False;recovered=False;cookie=b'MCSCAN01'+secrets.token_bytes(8)
    print('Evidence:',out,flush=True);save()
    try:
        phase('preflight_stored_config_and_full_array');dev=old.open_receiver(scan_work=True);j['initial_usb']=old.port_identity();j['initial'],marker=old.original_state(dev,out,'initial')
        if dev.read_mem32(0x1000b508)>=old.SCAN_WORK:raise RuntimeError('libc owns the child work reservation')
        if array(dev,'full-array-before')!=before_flash:raise RuntimeError('Stored config/counter lineage differs; no owner boot')
        work=dev.read(old.SCAN_WORK,old.SCAN_WORK_BYTES)
        if dev.read(old.SCAN_WORK,old.SCAN_WORK_BYTES)!=work:raise RuntimeError('Private child work changes during double backup')
        (out/'scan-work-before.private.bin').write_bytes(work)
        backup=dev.read(old.BASE,old.SIZE)
        if dev.read(old.BASE,old.SIZE)!=backup:raise RuntimeError('Owner scratch changes during double backup')
        (out/'scratch-before.private.bin').write_bytes(backup);j['scratch_backup_sha256']=old.digest(backup)
        phase('upload_frozen_owner');touched=True;dev.write_ram(old.BASE,payload);dev.write_ram(old.SCAN_COOKIE,cookie)
        if dev.read(old.BASE,old.SIZE)!=payload or dev.read(old.SCAN_COOKIE,16)!=cookie:raise RuntimeError('Complete owner upload/cookie mismatch')
        if (dev.read_mem32(old.CALLBACK)!=old.OEM or dev.read_mem32(0x10005eb0)!=0xbf004770 or
            dev.read_mem32(0x1000106c)!=0x100064c5 or dev.read_mem32(0x40002800)!=1 or dev.read_mem32(0x1000b508)>=old.SCAN_WORK):
            raise RuntimeError('Original firmware owner changed before arm')
        phase('device_boot_page_once_then_LAN');dev.write_ram32(old.CALLBACK,old.ENTRY)
        if dev.read_mem32(old.CALLBACK)!=old.ENTRY:raise RuntimeError('Owner IRQ arm readback differs')
        j['_trigger']=time.monotonic();triggered=True;j['trigger_attempted']=True;save()
        try:j['arm_return']=hex(dev.fire_trial())
        except Exception as e:j['arm_return_error']=type(e).__name__
        deadline=j['_trigger']+7;last=j['initial_usb'];reset_checked=False;mce=None
        while time.monotonic()<deadline:
            ident=old.port_identity()
            if ident!=last:j['enumeration_events'].append({'seconds':round(time.monotonic()-j['_trigger'],3),'identity':ident});last=ident;save()
            if ident and (ident['vid'],ident['pid'])==('1784','0008'):mce=ident;break
            if ident==j['initial_usb']and not reset_checked and time.monotonic()-j['_trigger']>.2:
                reset_checked=True
                try:old.check_wire_and_reset_once(dev,ident,j,save,allow_reset=True,allow_known_zero_mps=True)
                except Exception as e:j['wire_check_error']=type(e).__name__+': '+str(e);save()
            if ident and ident!=j['initial_usb']and ident['vid']=='0bda':break
            time.sleep(.05)
        old.close_old(dev,j);dev=None
        phase('authenticated_LAN_commands_and_USB_capture');bulk={'passed':False};j['bulk']=bulk;save()
        def save_bulk():(out/'bulk-result.json').write_text(json.dumps(bulk,indent=2)+'\n');save()
        if mce is not None:
            for _ in range(20):
                if (Path('/dev/bus/usb')/f"{mce['busnum']:03d}"/f"{mce['devnum']:03d}").exists():break
                time.sleep(.05)
            try:owner_lan_trial.run(SimpleNamespace(port='1-5',devnum=mce['devnum'],boot_number=boot,private_blob=blob,
                deadline=a.sustain_seconds+20 if continuous else 14.,sustain_seconds=a.sustain_seconds,
                renew_interval=a.renew_interval),bulk,save_bulk)
            except Exception as e:bulk['error']=type(e).__name__+': '+str(e)
            save_bulk()
        else:bulk['error']='No reviewed MCE identity before finite deadline';save_bulk()
        # After any failed continuous host check request a safe stop on the
        # same, known MCE profile before waiting. Otherwise a healthy owner
        # would deliberately keep running indefinitely after the host exits.
        if continuous and not bulk.get('short_watchdog_requested') and mce is not None and bulk.get('capture_thread_joined',True):
            j['emergency_stop']=owner_lan_trial.request_stop(mce);save()
        phase('wait_original_firmware_reset');j['recovered_usb']=old.wait_recovered(j['initial_usb'],time.monotonic()+45,j,save)
        dev=old.open_receiver(scan_work=True);j['recovered'],newmarker=old.original_state(dev,out,'recovered');recovered=True
        if newmarker!=marker:raise RuntimeError('Existing success marker changed')
        residue=dev.read(old.BASE,old.SIZE)
        if residue[:text_bytes]!=payload[:text_bytes]:raise RuntimeError('Owner immutable code provenance differs; no scratch overwrite')
        owner_at=int(meta['symbols']['mce_owner_status'],0)-old.BASE
        j['post_reset_owner_status']=dict(zip(owner_lan_trial.BOOT_NAMES,struct.unpack_from('<14I',residue,owner_at)))
        j['post_reset_scalar_diagnostics']=owner_private_diagnostics.decode(residue,meta,private_diag_layout,blob)
        work_now=dev.read(old.SCAN_WORK,old.SCAN_WORK_BYTES)
        try:j['post_reset_network_health']=decode_network(b'NETS'+work_now[0x2c:0x68])
        except Exception as e:j['post_reset_network_health_error']=type(e).__name__
        save();actual=array(dev,'full-array-after');j['final_array_sha256']=old.digest(actual)
        old.restore_scan_work(dev,work,cookie,True,network_work=True);j['scan_work_restored_verified']=True
        dev.write_ram(old.BASE,backup)
        if dev.read(old.BASE,old.SIZE)!=backup:raise RuntimeError('Full32KiB owner scratch restore differs')
        j['scratch_restored_verified']=True
        if actual!=after_flash:raise RuntimeError('Expected one fresh boot-page PP or preserved bytes differ')
        j['full_array_verified']=True
        status=j['post_reset_owner_status']
        if (status['phase'],status['error'],status['boot_slot'],status['nonce_ready'],status['published'])!=(3,0,boot-1,1,1):
            raise RuntimeError('Stored-config durable owner did not complete initialization')
        j['result']=PASS if bulk.get('passed')and bulk.get('network_to_USB_capture_verified')else RECOVERED_FAILURE
    except Exception as e:j.update(result='failed',error=type(e).__name__+': '+str(e));save()
    finally:
        if dev is not None:
            if touched and not triggered and backup is not None:
                try:
                    cb=dev.read_mem32(old.CALLBACK)
                    if cb==old.ENTRY:dev.write_ram32(old.CALLBACK,old.OEM)
                    elif cb!=old.OEM:raise RuntimeError('Unknown IRQ owner; preserve RAM')
                    if work is not None:old.restore_scan_work(dev,work,cookie,False,network_work=True)
                    dev.write_ram(old.BASE,backup)
                    if dev.read(old.BASE,old.SIZE)!=backup:raise RuntimeError('Pretrigger owner RAM restore differs')
                    j['scratch_restored_verified']=True
                except Exception as e:j['cleanup_errors'].append(str(e))
            dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        if triggered and not recovered:j['cleanup_errors'].append('Original reset recovery not verified; no active RAM overwritten')
        if j['cleanup_errors']:j['result']='recovery_required'
        driver=Path('/sys/bus/usb/devices/1-5:1.0/driver');j['final_driver']=driver.resolve().name if driver.exists()else None
        save();print(json.dumps({k:v for k,v in j.items()if not k.startswith('_')},indent=2),flush=True)
    return 0 if j['result']==PASS else 1
if __name__=='__main__':raise SystemExit(main())
