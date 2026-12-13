#!/usr/bin/env python3
"""Autonomous NVM boot/LAN/USB acceptance with optional same-image retry.

One normal-array selector bit is programmed, without erasing metadata. The
already-tested376B RAM probe only triggers a watchdog reset. The business
program is loaded by the device's own Boot from its Flash. No host USB reset.
An admitted retry verifies the existing selector without programming it again.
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
import run_ram_trial as old
import run_owner_trial as owner
import owner_lan_trial as wire
import owner_private_diagnostics as diagnostics
from network_trial import load_provision
from run_config_provision import config_image
sys.path.insert(0,str(old.ROOT/'scripts'))
import install_rtl8710bu_owner_guard_storage as storage
import check_rtl8710bu_watchdog as watchdog
from rtl8710bu_usb_context import FreshUsbContext
from install_rtl8710bu_scan_safe_storage import durable_json
ROOT=old.ROOT;BUILD=storage.PARENT;PIN=storage.PARENT_SHA
PASS='autonomous_Flash_boot_LAN_USB_capture_maintenance_and_full_recovery_verified'
WDG_BUILD=ROOT/'research/realtek-usb-wifi/boot-storage/deep-pass/wdt-probe'
ABI_PROOF=ROOT/'research/realtek-usb-wifi/live/20261210T063934448499Z-watchdog-abi/result.json'
class Receiver(old.TrialReceiver):
    def setup(self,register,value):
        if register==0x80f8 and (value==watchdog.RESET or watchdog.SCRATCH<=value<watchdog.SCRATCH+watchdog.SCRATCH_BYTES):
            return watchdog.WatchdogReceiver.setup(self,register,value)
        return super().setup(register,value)
    def write_ram32(self,address,value):
        if watchdog.SCRATCH<=address<watchdog.SCRATCH+watchdog.SCRATCH_BYTES or address==old.CALLBACK and value==watchdog.SCRATCH|1:
            return watchdog.WatchdogReceiver.write_ram32(self,address,value)
        return super().write_ram32(address,value)
    def write_ram(self,address,data):
        if watchdog.SCRATCH<=address<=address+len(data)<=watchdog.SCRATCH+watchdog.SCRATCH_BYTES:
            return watchdog.WatchdogReceiver.write_ram(self,address,data)
        return super().write_ram(address,data)
def open_native():
    context=FreshUsbContext('1-5');context.__enter__()
    dev=Receiver(backend=context.backend,owned_context=context,scan_work=True)
    try:dev.__enter__();return dev
    except Exception:dev.close();raise
def inputs(proof_file,private_file,release=storage,prior_trial=None):
    _,expected,plan=release.inputs();proof=json.loads(proof_file.read_text());array=(proof_file.parent/'full-array-after.private.bin').read_bytes()
    cold=getattr(release,'BOOT_STATE_VERSION',1)>=2
    expected_result=getattr(release,'STORAGE_PASS','owner_cold_heap_stored_selector_F0'if cold else 'owner_enumeration_guard_stored_selector_FC')
    if (proof.get('schema')!=release.SCHEMA or proof.get('result')!=expected_result or
        not proof.get('full_array_verified') or proof.get('cleanup_errors') or proof.get('final_array_sha256')!=old.digest(expected) or array!=expected):
        raise RuntimeError('Actual complete guarded NVM parent/wrapper storage proof required')
    blob=load_provision(private_file);meta=json.loads((release.PARENT/'manifest.json').read_text());payload=(release.PARENT/'runtime_probe.bin').read_bytes()
    if old.digest(payload)!=release.PARENT_SHA or not meta.get('enumeration_guard')or meta.get('variant')!=getattr(release,'VARIANT',17 if cold else 16):raise RuntimeError('Exact guarded autonomous parent required')
    if expected[0x1dd000:0x1de000]!=config_image(blob):raise RuntimeError('Private config does not match committed device config')
    storage_boot=getattr(release,'STORAGE_BOOT',4)
    for boot in range(1,storage_boot+1):
        at=0x1e0000+(boot-1)*256
        if expected[at:at+256]!=owner.record(boot,blob[48:64])+b'\xff'*244:raise RuntimeError('Device boot4 lineage differs')
    unused=0x1e0000+storage_boot*256
    if expected[unused:0x1ff000]!=b'\xff'*(0x1ff000-unused):raise RuntimeError('Unexpected extra consumed boot pages')
    if prior_trial is not None:
        prior=json.loads(prior_trial.read_text());previous=prior.get('durable_boot_number')
        restored=(prior.get('result')in(PASS,'autonomous_trial_failed_original_and_all_reserved_RAM_recovered')and
                  all(prior.get(k)for k in('scan_work_restored_verified','high_and_reset_scratch_restored_verified')))
        fresh=(getattr(release,'VARIANT',None)==21 and prior.get('result')=='v21_fresh_active_readonly_full_baseline_verified'and
               prior.get('schema')=='RWK_OWNER_ACTIVE_BASELINE_1'and prior.get('original_boot_verified')is True and
               prior.get('authenticated_STATUS_passed')is True and prior.get('authenticated_boot')==previous and
               prior.get('authenticated_stability_seconds',0)>=12 and prior.get('active_selector')==release.ACTIVE_SELECTOR and
               prior.get('source_full_array_sha256')==old.digest(expected)and
               prior.get('no_old_RAM_restoration_after_replug')is True and
               all(prior.get(k)is False for k in('RAM_written','borrowed_RAM','Flash_written','eFuse_written','firmware_uploaded','USB_reset_sent','input_sent')))
        if (not(restored or fresh) or
            prior.get('parent_sha256')!=release.PARENT_SHA or prior.get('candidate_sha256')!=release.CANDIDATE_SHA or
            prior.get('cleanup_errors') or not prior.get('full_array_verified') or
            prior.get('retained_state',{}).get('failures')!=0 or prior.get('retained_state',{}).get('maintenance') or
            not isinstance(previous,int)or not storage_boot<=previous<496):
            raise RuntimeError('Same-image retry requires fully recovered original state and clear crash guard')
        active=getattr(release,'ACTIVE_SELECTOR',0xfffffff8)
        candidate=reconstruct_admitted_array(expected,blob,previous,active,base_boot=storage_boot)
        if prior.get('final_array_sha256')!=old.digest(candidate)or(prior_trial.parent/'full-array-after.private.bin').read_bytes()!=candidate:
            raise RuntimeError('Retry durable boot lineage differs; never rewind')
        expected=candidate
    wdmeta,wdpayload,witness=watchdog.load_build(WDG_BUILD)
    watchdog.verify_abi_prerequisite(ABI_PROOF,wdmeta['sha256'])
    if wdmeta['sha256']!='80cd7b174fd50d8e2e3493de8d242f16214440089cc33b99f9b31fe0a37616ee':raise RuntimeError('Different reboot trigger')
    return expected,blob,meta,payload,wdpayload,witness,diagnostics.layout(meta)
def committed_array(before,blob,boot,selector=0xfffffff8,*,base_boot=4):
    if not 0<=base_boot<=boot<=min(base_boot+3,496):raise ValueError('Outside the three admitted autonomous attempts')
    if selector not in(0xfffffff8,0xffffffe0,0xffffff80,0xfffffe00,0xfffff800,0xffffe000,0xffff8000):raise ValueError('Unknown activation selector')
    target=bytearray(before);struct.pack_into('<I',target,0x5004,selector)
    for count in range(base_boot+1,boot+1):
        at=0x1e0000+(count-1)*256;target[at:at+12]=owner.record(count,blob[48:64])
    return bytes(target)
def reconstruct_admitted_array(before,blob,boot,selector,*,base_boot=4):
    if not 4<=base_boot<=boot<=496:raise ValueError('Outside durable journal capacity')
    candidate=committed_array(before,blob,base_boot,selector,base_boot=base_boot);cursor=base_boot
    while cursor<boot:
        next_count=min(cursor+3,boot)
        candidate=committed_array(candidate,blob,next_count,selector,base_boot=cursor);cursor=next_count
    return candidate
def durable_count(image,blob):
    count=0;ended=False
    for slot in range(496):
        at=0x1e0000+slot*256;page=image[at:at+256]
        if page==b'\xff'*256:ended=True
        elif ended or page!=owner.record(slot+1,blob[48:64])+b'\xff'*244:raise RuntimeError('Noncanonical admitted durable journal')
        else:count+=1
    return count
def activate_once(dev,journal,before=0xfffffffc,after=0xfffffff8):
    from rtl8710bu_selector import program_once
    return program_once(dev,before,after,journal)
def activate_or_verify(dev,journal,before,after,*,retry=False):
    if not retry:
        activate_once(dev,journal,before,after);return True
    if dev.read_flash32(0x5000)!=0x08002000 or dev.read_flash32(0x5004)!=after:
        raise RuntimeError('Previously active selector changed')
    journal('existing_activation_verified_no_repeat_PP',selector=hex(after));return False
def resume_inputs(source_file,expected,pin,candidate):
    source=json.loads(source_file.read_text());root=source_file.parent
    if (source.get('result')!='recovery_required' or source.get('schema')!='RWK_OWNER_AUTONOMOUS_BOOT_1' or
        source.get('parent_sha256')!=pin or source.get('candidate_sha256')!=candidate or
        source.get('before_array_sha256')!=old.digest(expected)or source.get('business_firmware_uploaded')or
        source.get('host_USB_reset_attempted')or source.get('cleanup_errors')!=['Original boot not verified; preserve all possibly active RAM']or
        (root/'full-array-before.private.bin').read_bytes()!=expected):
        raise RuntimeError('Exact previous interrupted autonomous trial and preserved baseline required')
    buffers=[]
    for name,length in(('work-before.private.bin',old.SCAN_WORK_BYTES),('high-before.private.bin',old.SIZE),('reset-trigger-scratch-before.private.bin',watchdog.SCRATCH_BYTES)):
        data=(root/name).read_bytes()
        if len(data)!=length:raise RuntimeError('Previous reserved RAM backup incomplete')
        buffers.append(data)
    return source,buffers
def decode_boot_state(data,expected_version=1):
    if expected_version not in(1,2,3):raise ValueError('Unknown retained state schema')
    if len(data)!=32:raise RuntimeError('Invalid retained state length')
    s=dict(zip('magic version failures maintenance healthy serial crc crc_inverse'.split(),struct.unpack('<8I',data)))
    if s['magic']!=0x30425441+expected_version*0x1000000 or s['version']!=expected_version or s['crc']!=zlib.crc32(data[4:24])or s['crc_inverse']!=s['crc']^0xffffffff or s['failures']>3 or s['maintenance']>1:
        raise RuntimeError('Retained boot state CRC/fields differ')
    return s
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true');p.add_argument('--storage-proof',type=Path,required=True)
    p.add_argument('--provision-file',type=Path,required=True);p.add_argument('--sustain-seconds',type=float,default=60)
    p.add_argument('--negative-count',type=int,default=1);p.add_argument('--duplicate-count',type=int,default=1)
    p.add_argument('--release',choices=('guard16','cold17','vfs18','wake19','neutral20','retry21','channel22'),default='guard16');p.add_argument('--prior-trial',type=Path);p.add_argument('--resume-trial',type=Path)
    p.add_argument('--recover-only',action='store_true',help='Stop the exact preserved trial and verify/recover reserved RAM, without another runtime check or trigger')
    a=p.parse_args()
    if a.recover_only and not a.resume_trial:p.error('--recover-only requires --resume-trial')
    if not a.run:p.error('Explicit --run required for fixed one-bit activation')
    if not 60<=a.sustain_seconds<=900:p.error('Finite sustained acceptance requires60..900seconds')
    if not 1<=a.negative_count<=256 or not 1<=a.duplicate_count<=128:p.error('Finite negative/duplicate counts exceeded')
    release=storage
    if a.release=='cold17':
        import install_rtl8710bu_owner_cold_storage as release
    elif a.release=='vfs18':
        import install_rtl8710bu_owner_vfs_storage as release
    elif a.release=='wake19':
        import install_rtl8710bu_owner_wake_storage as release
    elif a.release=='neutral20':
        import install_rtl8710bu_owner_neutral_storage as release
    elif a.release=='retry21':
        import install_rtl8710bu_owner_retry_storage as release
    elif a.release=='channel22':
        import install_rtl8710bu_owner_channel_storage as release
    build=release.PARENT;pin=release.PARENT_SHA
    before_selector=getattr(release,'STORED_SELECTOR',0xfffffffc);active_selector=getattr(release,'ACTIVE_SELECTOR',0xfffffff8)
    state_version=getattr(release,'BOOT_STATE_VERSION',1)
    expected,blob,meta,payload,wdpayload,wdwitness,diag_layout=inputs(a.storage_proof,a.provision_file,release,a.prior_trial)
    if a.resume_trial is not None and a.prior_trial is None and not a.recover_only:p.error('Resume needs the last complete baseline proof')
    resumed=resume_inputs(a.resume_trial,expected,pin,release.CANDIDATE_SHA)if a.resume_trial else None
    base_boot=durable_count(expected,blob)
    if a.prior_trial is not None:before_selector=active_selector
    if not 4<=base_boot<496:p.error('Unusable admitted boot lineage')
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ');out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-owner-autonomous-boot');out.mkdir(parents=True)
    j={'schema':'RWK_OWNER_AUTONOMOUS_BOOT_1','started_utc':stamp,'result':'in_progress','parent_sha256':pin,'release':a.release,'selector_before':hex(before_selector),'selector_after':hex(active_selector),
        'candidate_sha256':release.CANDIDATE_SHA,'before_array_sha256':old.digest(expected),'cleanup_errors':[],'expected_disconnect_errors':[],
        'enumeration_events':[],'events':[],'base_durable_boot':base_boot,'same_image_retry':a.prior_trial is not None,
        'prior_trial':str(a.prior_trial)if a.prior_trial else None,'host_USB_reset_attempted':False,'business_firmware_uploaded':False,
        'RAM376B_watchdog_reset_trigger_only':True,'metadata_sector_erased':False,'OS_input_sent':False,'post_trial_private_RAM_dump_omitted':True}
    def save():durable_json(out/'result.json',{k:v for k,v in j.items()if not k.startswith('_')})
    def phase(name):j['phase']=name;save();print(name,flush=True)
    def journal(action,**fields):j['events'].append({'action':action,**fields});save()
    def array(dev,label):
        data=dev.read(0x08000000,0x200000,progress=lambda n,total:print(json.dumps({'phase':label,'bytes':n}),flush=True)if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;work=None;high=None;scratch=None;triggered=False;mutated=False;recovered=False;cookie=b'MCSCAN01'+secrets.token_bytes(8)
    save();print('Evidence:',out,flush=True)
    try:
        if resumed is not None:
            source,(work,high,scratch)=resumed;mce=old.port_identity()
            last=next((e['identity']for e in reversed(source['enumeration_events'])if e.get('identity')),None)
            native_recovery=bool(a.recover_only and mce and(mce['vid'],mce['pid'])==('0bda','b711'))
            if not native_recovery and(not mce or mce!=last or(mce['vid'],mce['pid'])!=('1784','0008')):raise RuntimeError('Preserved active MCE identity changed before resume')
            j.update(initial_usb=source['initial_usb'],initial=source['initial'],resumed_existing_autonomous_trial=str(a.resume_trial),
                activation_programmed_this_run=False,selector_activation_verified=True,RAM376B_watchdog_reset_trigger_only=False)
            marker=expected[0x1ff000:0x1ff020];cookie=None;triggered=True;j['_trigger']=time.monotonic()
            phase('recover_preserved_trial_no_upload_reset_or_activation'if a.recover_only else'resume_existing_autonomous_USB_no_upload_or_reset')
        else:
            phase('full_NVM_and_original_owner_preflight');dev=open_native();j['initial_usb']=old.port_identity();j['initial'],marker=old.original_state(dev,out,'initial')
        if resumed is None:
            if dev.read_mem32(0x1000b508)>=old.SCAN_WORK:raise RuntimeError('Original libc overlaps private work')
            if array(dev,'full-array-before')!=expected:raise RuntimeError('Full guarded storage differs before activation')
            work=dev.read(old.SCAN_WORK,old.SCAN_WORK_BYTES);high=dev.read(old.BASE,old.SIZE);scratch=dev.read(watchdog.SCRATCH,watchdog.SCRATCH_BYTES)
            if (dev.read(old.SCAN_WORK,old.SCAN_WORK_BYTES),dev.read(old.BASE,old.SIZE),dev.read(watchdog.SCRATCH,watchdog.SCRATCH_BYTES))!=(work,high,scratch):
                raise RuntimeError('Reserved RAM changes during double backup')
            for name,data in (('work-before.private.bin',work),('high-before.private.bin',high),('reset-trigger-scratch-before.private.bin',scratch)):(out/name).write_bytes(data)
            phase('backup_complete_verify_default_activation')
            j['activation_programmed_this_run']=activate_or_verify(dev,journal,before_selector,active_selector,retry=a.prior_trial is not None)
            j['selector_activation_verified']=True;save()
            phase('existing_watchdog_trigger_then_device_self_boot');mutated=True
            (out/'work-cookie.private.bin').write_bytes(cookie)
            dev.write_ram(old.SCAN_COOKIE,cookie);dev.write_ram(watchdog.SCRATCH,wdpayload)
            if dev.read(watchdog.SCRATCH,len(wdpayload))!=wdpayload:raise RuntimeError('Exact reboot trigger readback differs')
            dev.write_ram32(old.CALLBACK,watchdog.SCRATCH|1);j['_trigger']=time.monotonic();triggered=True;j['reset_trigger_attempted']=True;save()
            try:j['reset_return']=hex(dev.fire(watchdog.RESET))
            except Exception as error:j['reset_return_error']=type(error).__name__
            last=j['initial_usb'];mce=None;until=j['_trigger']+75
            while time.monotonic()<until:
                now=old.port_identity()
                if now!=last:j['enumeration_events'].append({'seconds':round(time.monotonic()-j['_trigger'],3),'identity':now});last=now;save()
                if now and(now['vid'],now['pid'])==('1784','0008')and now!=j['initial_usb']:mce=now;break
                time.sleep(.05)
            old.close_old(dev,j);dev=None
        phase('autonomous_USB_profile_LAN_and_capture'if not a.recover_only else'recover_only_existing_trial')
        bulk=source.get('bulk',{'passed':False}).copy()if a.recover_only else{'passed':False};j['bulk']=bulk;save()
        def save_bulk():(out/'bulk-result.json').write_text(json.dumps(bulk,indent=2)+'\n');save()
        if a.recover_only:
            j['recovery_only']=True
            if not native_recovery:j['emergency_stop']=wire.request_stop(mce)
            save()
        elif mce is not None:
            time.sleep(.1)
            try:wire.run(SimpleNamespace(port='1-5',devnum=mce['devnum'],boot_number=base_boot+1,expected_boot_range=(base_boot+1,min(base_boot+3,496)),private_blob=blob,
                autostart=True,deadline=a.sustain_seconds+20,sustain_seconds=a.sustain_seconds,renew_interval=20,
                negative_count=a.negative_count,duplicate_count=a.duplicate_count,verify_remote_wake=meta.get('sie64_wake_probe',False),initial_session_range=(1,64)if resumed else(1,1)),bulk,save_bulk)
            except Exception as error:bulk['error']=type(error).__name__+': '+str(error)
            save_bulk()
            if not bulk.get('short_watchdog_requested')and bulk.get('capture_thread_joined',True):j['emergency_stop']=wire.request_stop(mce);save()
        else:bulk['error']='No autonomous MCE identity during three bounded attempts';save_bulk()
        phase('maintenance_original_boot_then_full_NVM_verification');j['recovered_usb']=old.wait_recovered(j['initial_usb'],time.monotonic()+95,j,save)
        dev=open_native();j['recovered'],newmarker=old.original_state(dev,out,'recovered');recovered=True
        if marker!=newmarker:raise RuntimeError('Successful Flash marker changed')
        j['retained_state']=decode_boot_state(dev.read(0x10031f80,32),state_version)
        j['boot_wrapper_witness']=dict(zip('magic version phase error primask sp lr attempt_allowed app_crc parent_crc watchdog_before watchdog_after ram_hooks'.split(),struct.unpack('<13I',dev.read(0x10031c00,52))))
        residue=dev.read(old.BASE,old.SIZE)
        # Whole immutable parent prefix was loaded by Boot, never by this host.
        from elftools.elf.elffile import ELFFile
        with (build/'runtime_probe.elf').open('rb')as file:text=ELFFile(file).get_section_by_name('.text').data()
        j['parent_immutable_code_provenance_verified']=residue[:len(text)]==text
        if j['parent_immutable_code_provenance_verified']:
            j['post_reset_scalar_diagnostics']=diagnostics.decode(residue,meta,diag_layout,blob)
            at=int(meta['symbols']['mce_probe_witness'],0)-old.BASE
            j['post_reset_owner_task_witness']=dict(zip(old.FIELDS,struct.unpack_from('<'+str(len(old.FIELDS))+'I',residue,at)))
            if meta.get('sie64_wake_probe'):
                fields=diagnostics.sie_layout(meta)
                j['SIE64_witness']={name:struct.unpack_from('<I',residue,offset)[0]for name,offset in fields.items()}
        save()
        actual=array(dev,'full-array-after');matches=[boot for boot in range(base_boot,min(base_boot+3,496)+1)if actual==committed_array(expected,blob,boot,active_selector,base_boot=base_boot)]
        if len(matches)!=1:raise RuntimeError('NVM differs outside one-bit selector and up to three fresh boot records')
        j['durable_boot_number']=matches[0];j['final_array_sha256']=old.digest(actual);j['full_array_verified']=True;save()
        if cookie is None:
            d=j.get('post_reset_scalar_diagnostics',{})
            if not(j['parent_immutable_code_provenance_verified']and d.get('master_key_matches_committed_config')and
                d.get('generator_key_matches_committed_config')and d.get('generator_boot')==matches[0]and
                dev.read(old.SCAN_WORK+0x2c,8)==struct.pack('<II',0x32485752,2)):
                raise RuntimeError('Recovered reserved RAM owner provenance differs')
            cookie=dev.read(old.SCAN_COOKIE,16)
            if cookie[:8]!=b'MCSCAN01':raise RuntimeError('Preserved work marker differs; keep RAM')
            if a.recover_only and(a.resume_trial.parent/'work-cookie.private.bin').is_file():
                if cookie!=(a.resume_trial.parent/'work-cookie.private.bin').read_bytes():raise RuntimeError('Exact original trial cookie differs; preserve RAM')
            j['recovered_cookie_bound_to_full_NVM_parent_private_boot_and_native_guards']=True
        old.restore_scan_work(dev,work,cookie,True,network_work=True);j['scan_work_restored_verified']=True
        dev.write_ram(old.BASE,high);dev.write_ram(watchdog.SCRATCH,scratch)
        if dev.read(old.BASE,old.SIZE)!=high or dev.read(watchdog.SCRATCH,watchdog.SCRATCH_BYTES)!=scratch:raise RuntimeError('Exact32KiB+1KiB recovery differs')
        j['high_and_reset_scratch_restored_verified']=True
        passed=(bulk.get('passed')and bulk.get('continuous_runtime_verified')and bulk.get('boot_number')==matches[0]and
            j['parent_immutable_code_provenance_verified']and j['retained_state']['failures']==0 and not j['retained_state']['maintenance'])
        if meta.get('sie64_wake_probe'):
            s=j.get('SIE64_witness',{})
            passed=passed and bulk.get('standard_remote_wake_feature_verified')and bulk.get('remote_wake_feature_original_restored')and 0<=s.get('sie64_before',256)<=255 and s.get('sie64_after')==(s['sie64_before']|2)and s.get('sie64_after')==s.get('sie64_after_rerun')
        j['result']=PASS if passed else 'autonomous_trial_failed_original_and_all_reserved_RAM_recovered'
    except Exception as error:j.update(result='failed',error=type(error).__name__+': '+str(error));save()
    finally:
        if dev is not None:
            if mutated and not triggered and scratch is not None:
                try:
                    if dev.read_mem32(old.CALLBACK)==watchdog.SCRATCH|1:dev.write_ram32(old.CALLBACK,old.OEM)
                    if work is not None:old.restore_scan_work(dev,work,cookie,False,network_work=True)
                    dev.write_ram(watchdog.SCRATCH,scratch)
                except Exception as error:j['cleanup_errors'].append(str(error))
            dev.close();j['cleanup_errors'].extend(dev.cleanup_errors)
        if triggered and not recovered:j['cleanup_errors'].append('Original boot not verified; preserve all possibly active RAM')
        if j['cleanup_errors']:j['result']='recovery_required'
        j['successful_Flash_images_and_selector_retained']=bool(j.get('selector_activation_verified'))
        save();print(json.dumps({k:v for k,v in j.items()if not k.startswith('_')},indent=2),flush=True)
    return 0 if j['result']==PASS else 1
if __name__=='__main__':raise SystemExit(main())
