#!/usr/bin/env python3
"""Audit nonce boot-ID assumptions against compiled resident + actual ROM2.

Offline only. Erase below is an intentional emulator counterexample, never a
target operation or an accepted same-key recovery policy.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('nonce_actual_stage2',ROOT/'firmware/rtl8710bu-boot/stage2/emulate_stage2.py')
emu=importlib.util.module_from_spec(spec);spec.loader.exec_module(emu)
CAP=ROOT/'research/realtek-usb-wifi/live/20261210T051110647459Z-native-capture'
ART=ROOT/'research/realtek-usb-wifi/boot-storage/deep-pass/build/resident'


def main():
    original=(ROOT/'research/realtek-usb-wifi/live/20261210T051358070028Z-native-capture/mapped-flash-prefix-00200000-pass1.private.bin').read_bytes()
    rom=(CAP/'rom-00000000-00080000.private.bin').read_bytes();ram=(CAP/'sram-10000000-10040000.private.bin').read_bytes()
    report={'offline_only':True,'hardware_or_sdk_access':False,'resident_candidate_sha256':hashlib.sha256((ART/'candidate-sector-00002000.bin').read_bytes()).hexdigest(),
            'rom_sha256':hashlib.sha256(rom).hexdigest(),'steps':[],'issued_boot_ids':[]}
    flash=emu.active_flash(original,ART)
    # A failed initialization consumes an ID. A later healthy boot catches S
    # up but uses its own incremented A, never the failed boot's ID.
    for name,healthy in [('healthy_first',True),('power_cut_before_health',False),('healthy_after_cut',True),
                         ('failed_start_1',False),('failed_start_2',False),('failed_start_3',False),('threshold_fallback',False)]:
        m=emu.Machine(flash,rom,ram,ART,watchdog=1);state=m.boot()
        if healthy:state=m.oem_handoff()
        accepted=(state['policy']==2 and state['phase']==3 and not state['error'] and
                  0<state['starts']<16384 and state['successes']==state['starts'])
        if accepted:report['issued_boot_ids'].append(state['starts'])
        report['steps'].append({'name':name,'starts':state['starts'],'successes':state['successes'],
                                'phase':state['phase'],'error':state['error'],'eligible_boot_id':accepted})
        flash=m.flash()
    assert report['issued_boot_ids']==[1,3]
    assert report['steps'][-1]['phase']==4 and report['steps'][-1]['starts']==6
    assert struct.unpack_from('<I',flash,0x5004)[0]==0xfffffffc
    # Saturation may reach bootstrap READY, but the nonce policy closes before
    # that final16384 ID and rejects the source permanently without a new key.
    m=emu.Machine(emu.active_flash(original,ART,16383,16383),rom,ram,ART,watchdog=1)
    m.boot();state=m.oem_handoff();assert state['starts']==state['successes']==16384
    report['saturation']={'bootstrap_phase':state['phase'],'starts':16384,'nonce_accepts':False}
    for a,s,name in [(0,1,'success_ahead'),(16384,16384,'counter_full')]:
        m=emu.Machine(emu.active_flash(original,ART,a,s),rom,ram,ART,watchdog=1)
        state=m.boot();assert state['phase']==4 and state['error']&2
        report[name]={'phase':state['phase'],'error':state['error'],'nonce_accepts':False}
    bad=bytearray(emu.active_flash(original,ART));struct.pack_into('<I',bad,0x3000,0xfffffffa)
    m=emu.Machine(bytes(bad),rom,ram,ART,watchdog=1);state=m.boot()
    assert state['phase']==4 and state['error']&2
    report['bad_unary_shape']={'phase':state['phase'],'error':state['error'],'nonce_accepts':False}
    m=emu.Machine(emu.active_flash(original,ART),rom,ram,ART,watchdog=1,ignore_program_offsets=[0x3000])
    state=m.boot();assert state['phase']==4 and state['error']&4
    report['ignored_program_readback']={'phase':state['phase'],'error':state['error'],'nonce_accepts':False}
    # This negative example proves why canonical shape alone is insufficient:
    # an externally erased/restored counter can be canonical and repeat A1.
    erased=bytearray(emu.active_flash(original,ART,3,3));erased[0x3000:0x4000]=b'\xff'*4096
    m=emu.Machine(bytes(erased),rom,ram,ART,watchdog=1);m.boot();state=m.oem_handoff();assert state['starts']==1
    report['same_key_erase_counterexample']={'canonical_new_starts':state['starts'],'repeats_old_boot_id':True,
        'accepted_policy':False,'required_action':'Never erase/rollback A under same key+generation tag; new generation needs fresh persisted key and tag before enabling service'}
    report['passed']=True
    report['limitations']=['No final resident/config hardware integration exists','Trusted receipt flags are a contract, not cryptographic attestation',
        'RAM module reload without a newly committed boot increment is forbidden','Physical Flash rollback cannot be detected by this ordinary-array counter alone']
    out=ROOT/'firmware/rtl8710bu-wifi-hid/build-nonce-offline/boot-counter-audit.json';out.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k!='steps'},indent=2))


if __name__=='__main__':main()
