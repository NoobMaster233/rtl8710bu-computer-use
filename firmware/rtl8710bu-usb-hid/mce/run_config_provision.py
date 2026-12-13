#!/usr/bin/env python3
"""One finite, private config commit after exact fresh32sector preparation.

No erase/activation/journal PROGRAM. Credentials are only RAM/Flash data and
never printed or dumped in RAM diagnostics. All hardware access is exclusive.
"""
import argparse
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import zlib
from elftools.elf.elffile import ELFFile
import run_ram_trial as trial
from network_trial import load_provision
sys.path.insert(0,str(trial.ROOT/'scripts'))
import prepare_rtl8710bu_device_config_pages as prepare

HERE=Path(__file__).resolve().parent;ROOT=trial.ROOT;BUILD=HERE/'runtime-v13-config-offline'
PIN='eae902ed910524a4125783f60ddda08ba79b61aad9bd29b39815169916a655d2'
PASS='device_private_config_commit_and_recovery_verified'
def config_image(blob):
    image=bytearray(b'\xff'*4096)
    for n,b in enumerate(blob):image[n//12*256+n%12]=b
    image[15*256:15*256+12]=b'RPC3'+struct.pack('<II',164,zlib.crc32(blob));return bytes(image)
def dependencies(build,fresh_proof,provision_file):
    meta=json.loads((build/'manifest.json').read_text());proof=json.loads((build/'emulation-result.json').read_text())
    payload=(build/'runtime_probe.bin').read_bytes()
    if (trial.digest(payload)!=PIN or meta.get('sha256')!=PIN or not meta.get('config_provisioner') or
        meta.get('variant')!=13 or meta.get('owner_rpc') or meta.get('scan_after_inic') or
        len(payload)!=trial.SIZE or proof.get('payload_sha256')!=PIN or not proof.get('passed') or proof.get('case_count')!=8 or
        not proof.get('one_PP_per_config_page') or not proof.get('config_commit_page15_written_last') or
        not proof.get('private_source_and_image_wiped_before_reset') or proof.get('USB_profile_changed') is not False):
        raise RuntimeError('Exact config-only payload/ROM/OEM model proof required')
    if proof.get('child_sha256')!='3f5b057bce2bd5e22004f4ee2e22d60b565d91cb5c2ade2c125a7899e856b06e':
        raise RuntimeError('Immutable bankC ABI differs')
    _,_,fresh=prepare.inputs();live=json.loads(fresh_proof.read_text())
    if (live.get('schema')!=prepare.SCHEMA or live.get('result')!='device_config_and_boot_pages_fresh_verified' or
        not live.get('full_array_verified') or live.get('final_array_sha256')!=trial.digest(fresh) or live.get('cleanup_errors') or
        live.get('private_config_written') is not False or live.get('counter_programmed') is not False):
        raise RuntimeError('Actual fresh config/journal complete-array proof required before opening USB')
    address=int(meta['private_RAM_envelope'],0);status=int(meta['config_status'],0)
    if address&3 or not trial.BASE<=address<=address+164<=trial.BASE+trial.SIZE or not trial.BASE<=status<=status+32<=trial.BASE+trial.SIZE:
        raise RuntimeError('Private source/status escapes exact32KiB RAM reservation')
    with (build/'runtime_probe.elf').open('rb')as f:
        section=ELFFile(f).get_section_by_name('.text');text_at=section['sh_addr']-trial.BASE;text=section.data()
    if text_at!=0 or not 0<len(text)<address-trial.BASE:raise RuntimeError('Unexpected immutable code layout')
    return meta,payload,fresh,load_provision(provision_file),len(text)
def decode_status(data):
    if len(data)!=32:raise RuntimeError('Invalid config status size')
    return dict(zip('magic version phase error PP_started PP_verified last_page commit_verified'.split(),struct.unpack('<8I',data)))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',action='store_true')
    p.add_argument('--build',type=Path,default=BUILD);p.add_argument('--fresh-proof',required=True,type=Path)
    p.add_argument('--provision-file',required=True,type=Path);a=p.parse_args()
    if not a.run:p.error('Explicit --run required for the reviewed private config commit')
    meta,payload,fresh,blob,text_bytes=dependencies(a.build,a.fresh_proof,a.provision_file)
    image=config_image(blob);expected=fresh[:0x1dd000]+image+fresh[0x1de000:]
    os.umask(0o077);stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out=ROOT/'research/realtek-usb-wifi/live'/(stamp+'-private-device-config-commit');out.mkdir(parents=True)
    result={'started_utc':stamp,'result':'in_progress','payload_sha256':PIN,'cleanup_errors':[],
        'expected_disconnect_errors':[],'enumeration_events':[],'input_samples_sent':False,'boot_activation_attempted':False,
        'journal_programmed':False,'erase_attempted':False,'private_config_commit_attempted':False,
        'post_trial_secret_RAM_dump_omitted':True,'firmware_uploaded_after_reset':False}
    def save():
        (out/'result.json').write_text(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2)+'\n')
    def phase(name):result['phase']=name;save();print(name,flush=True)
    def array(dev,label):
        data=dev.read(0x08000000,0x200000,progress=lambda n,total:print(json.dumps({'phase':label,'bytes':n}),flush=True)if n%0x20000==0 else None)
        (out/(label+'.private.bin')).write_bytes(data);return data
    dev=None;before=None;touched=False;triggered=False;recovered=False
    print('Evidence:',out,flush=True);save()
    try:
        phase('preflight');dev=trial.open_receiver();result['initial_usb']=trial.port_identity()
        result['initial'],marker=trial.original_state(dev,out,'initial')
        if array(dev,'full-array-before')!=fresh:raise RuntimeError('Exact fresh storage differs; no config write')
        before=dev.read(trial.BASE,trial.SIZE)
        if dev.read(trial.BASE,trial.SIZE)!=before:raise RuntimeError('Private RAM scratch changes during double backup')
        (out/'scratch-before.private.bin').write_bytes(before);result['scratch_backup_sha256']=trial.digest(before)
        phase('upload_reviewed_RAM');touched=True;dev.write_ram(trial.BASE,payload)
        if dev.read(trial.BASE,trial.SIZE)!=payload:raise RuntimeError('Payload full readback mismatch')
        address=int(meta['private_RAM_envelope'],0);dev.write_ram(address,blob)
        if dev.read(address,164)!=blob:raise RuntimeError('Private RAM provision readback mismatch; content redacted')
        if (dev.read_mem32(trial.CALLBACK)!=trial.OEM or dev.read_mem32(0x10005eb0)!=0xbf004770 or
            dev.read_mem32(0x1000106c)!=0x100064c5 or dev.read_mem32(0x40002800)!=1 or dev.read_mem32(0x1000b508)>=0x10030000):
            raise RuntimeError('Original ownership changed before trigger')
        phase('commit_config_once');dev.write_ram32(trial.CALLBACK,trial.ENTRY)
        if dev.read_mem32(trial.CALLBACK)!=trial.ENTRY:raise RuntimeError('Callback arm readback differs')
        result['_trigger']=time.monotonic();triggered=True;result['private_config_commit_attempted']=True;save()
        try:result['arm_return']=hex(dev.fire_trial())
        except Exception as e:result['arm_return_error']=type(e).__name__ # never include arbitrary returned private bytes
        trial.close_old(dev,result);dev=None;save()
        phase('wait_verified_new_boot');result['recovered_usb']=trial.wait_recovered(result['initial_usb'],result['_trigger']+45,result,save)
        dev=trial.open_receiver();result['recovered'],newmarker=trial.original_state(dev,out,'recovered');recovered=True
        if newmarker!=marker:raise RuntimeError('Existing success marker changed')
        residue=dev.read(trial.BASE,trial.SIZE)
        if residue[:text_bytes]!=payload[:text_bytes]:raise RuntimeError('Immutable config programmer provenance differs; no scratch overwrite')
        offset=int(meta['config_status'],0)-trial.BASE;status=decode_status(residue[offset:offset+32]);result['config_status']=status;save()
        actual=array(dev,'full-array-after');result['final_array_sha256']=trial.digest(actual)
        # The old task has ended, ownership is original, and exact code proves
        # this residue. Restore private scratch even if a bounded PP failed;
        # preserve all failed Flash evidence and never erase/retry it here.
        dev.write_ram(trial.BASE,before)
        if dev.read(trial.BASE,trial.SIZE)!=before:raise RuntimeError('Complete32KiB scratch restore mismatch')
        result['scratch_restored_verified']=True
        if actual!=expected:raise RuntimeError('Config commit or preserved full-array bytes differ')
        if (status['magic'],status['version'],status['phase'],status['error'],status['PP_started'],status['PP_verified'],status['last_page'],status['commit_verified'])!=(0x33474643,1,3,0,15,15,15,1):
            raise RuntimeError('Actual fixed15PP/commit-last status did not pass')
        result.update(result=PASS,private_config_stored=True,full_array_verified=True,
            all_boot_pages_still_FF=True,original_boot_app_all_banks_metadata_marker_preserved=True)
    except Exception as e:result.update(result='failed',error=type(e).__name__+': '+str(e));save()
    finally:
        if dev is not None:
            if touched and not triggered and before is not None:
                try:
                    cb=dev.read_mem32(trial.CALLBACK)
                    if cb==trial.ENTRY:dev.write_ram32(trial.CALLBACK,trial.OEM)
                    elif cb!=trial.OEM:raise RuntimeError('Unknown callback; preserve RAM')
                    dev.write_ram(trial.BASE,before)
                    if dev.read(trial.BASE,trial.SIZE)!=before:raise RuntimeError('Pretrigger private scratch restore mismatch')
                    result['scratch_restored_verified']=True
                except Exception as e:result['cleanup_errors'].append(str(e))
            dev.close();result['cleanup_errors'].extend(dev.cleanup_errors)
        if triggered and not recovered:result['cleanup_errors'].append('New OEM boot not verified; RAM preserved without overwrite')
        if result['cleanup_errors']:result['result']='recovery_required'
        driver=Path('/sys/bus/usb/devices/1-5:1.0/driver');result['final_driver']=driver.resolve().name if driver.exists()else None
        save();print(json.dumps({k:v for k,v in result.items()if not k.startswith('_')},indent=2),flush=True)
    return 0 if result['result']==PASS else 1
if __name__=='__main__':raise SystemExit(main())
