#!/usr/bin/env python3
"""Actual captured Boot/ROM/new wrapper and retained-state instructions.

SPI electrical timing, watchdog oscillator and SRAM retention across reset are
explicit assumptions here. No USB access or NVM programming occurs.
"""
import importlib.util
import argparse
import json
from pathlib import Path
import struct
import sys
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
spec=importlib.util.spec_from_file_location('real_boot',HERE.parent/'stage2/emulate_stage2.py')
base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
CAP=ROOT/'research/realtek-usb-wifi/live/20261210T051110647459Z-native-capture'
p=argparse.ArgumentParser();p.add_argument('--build',type=Path,default=HERE/'build-offline');p.add_argument('--parent',type=Path,default=ROOT/'firmware/rtl8710bu-usb-hid/mce/runtime-v15-owner-autostart');args=p.parse_args()
BUILD=args.build;PARENT=args.parent
meta=json.loads((PARENT/'manifest.json').read_text());manifest=json.loads((BUILD/'review-manifest.json').read_text())
original=(ROOT/'research/realtek-usb-wifi/live/20261210T051358070028Z-native-capture/mapped-flash-prefix-00200000-pass1.private.bin').read_bytes()
rom=(CAP/'rom-00000000-00080000.private.bin').read_bytes();sram=(CAP/'sram-10000000-10040000.private.bin').read_bytes()
parent=(PARENT/'runtime_probe.bin').read_bytes();app=original[0x8040:0xe510]
def image(selector=0xfffffff8,bad_parent=False,bad_app=False):
    f=bytearray(original);f[0x2000:0x3000]=(BUILD/'candidate-sector-00002000.bin').read_bytes()
    struct.pack_into('<II',f,0x5000,0x08002000,selector);f[0x1c0000:0x1c8000]=parent
    if bad_parent:f[0x1c1000]^=1
    if bad_app:f[0x8140]^=1
    return bytes(f)
class Machine(base.Machine):
    def __init__(self,flash=None,watchdog=1):
        super().__init__(flash or image(),rom,sram,BUILD,watchdog=watchdog)
        self.put32(0xe000ed00,0x410fc241)
        self.uc.mem_write(0x10031f80,bytes(32))
    def witness(self):
        return dict(zip('magic version phase error primask sp lr attempt_allowed app_crc parent_crc watchdog_before watchdog_after ram_hooks'.split(),
            struct.unpack('<13I',self.uc.mem_read(0x10031c00,52))))
    def state(self):
        return dict(zip('magic version failures maintenance healthy serial crc crc_inverse'.split(),struct.unpack('<8I',self.uc.mem_read(0x10031f80,32))))
    def boot(self):
        sp=0x1003edfc;self.uc.mem_write(sp,bytes(0x80));self.put32(sp+0x18,self.get32(base.FLASH+0x5000))
        for reg,value in ((UC_ARM_REG_SP,sp),(UC_ARM_REG_R4,0x10000318),(UC_ARM_REG_R7,0x10000318),
            (UC_ARM_REG_R9,0),(UC_ARM_REG_R11,sp+0x38),(UC_ARM_REG_PRIMASK,0)):
            self.uc.reg_write(reg,value)
        self.put32(0x10000318,0);self.reached_oem=False;self.stop_at_oem=True
        self.uc.ctl_flush_tb();self.uc.emu_start(0x0800058f,0,count=20_000_000);self.stop_at_oem=False
        assert self.reached_oem,hex(self.uc.reg_read(UC_ARM_REG_PC))
        assert self.uc.reg_read(UC_ARM_REG_SP)==sp and self.uc.reg_read(UC_ARM_REG_PRIMASK)==0
        assert not self.programs and self.flash()==self.flash_initial
        return self.witness()
    def parent_call(self,name):return self.call(int(meta['symbols'][name],0))
    def reset_watchdog(self):self.regs[0x40002800]=1
cases=[]
m=Machine();w=m.boot()
assert (w['phase'],w['error'],w['ram_hooks'],w['lr'])==(2,0,2,0x080009e7),w
assert m.regs[0x40002800]==0x56a500a0 and m.state()['failures']==1
expected=bytearray(app);struct.pack_into('<I',expected,0x90,int(meta['autostart']['entry'],0))
struct.pack_into('<I',expected,0x1580,int(meta['symbols']['mce_probe_sbrk'],0)|1)
assert bytes(m.uc.mem_read(0x10005000,len(app)))==expected
assert bytes(m.uc.mem_read(0x10032000,0x8000))==parent
cases.append({'case':'actual_factory_selector_F8_candidate_copy_long_watchdog_parent_CRC_two_RAM_literals_original_handoff','witness':w})
for expected_failures in (2,3):
    m.reset_watchdog();assert m.boot()['phase']==2 and m.state()['failures']==expected_failures
m.reset_watchdog();w=m.boot();assert w['phase']==3 and w['error']==2 and m.state()['failures']==3
assert bytes(m.uc.mem_read(0x10005000,len(app)))==app and m.regs[0x40002800]==1
cases.append({'case':'three_unhealthy_SRAM_retained_starts_then_original_same_boot_no_NVM_mutation'})
m=Machine();m.boot();assert m.parent_call('mce_boot_mark_healthy')==1 and m.state()['failures']==0 and m.state()['healthy']==1
m.reset_watchdog();assert m.boot()['phase']==2 and m.state()['failures']==1
cases.append({'case':'parent_real_healthy_marker_resets_crash_streak_before_next_start'})
assert m.parent_call('mce_boot_request_maintenance')==1 and m.state()['maintenance']==1
m.reset_watchdog();assert m.boot()['phase']==3 and not m.state()['maintenance']
m.reset_watchdog();assert m.boot()['phase']==2 and m.state()['failures']==1
cases.append({'case':'parent_DONE_maintenance_flag_one_original_boot_then_autostart_rearm'})
for field in range(8):
    m=Machine();m.boot();m.put32(0x10031f80+field*4,m.get32(0x10031f80+field*4)^0x400)
    m.reset_watchdog();assert m.boot()['phase']==2 and m.state()['failures']==1
cases.append({'case':'all8_corrupt_retained_state_words_treated_as_fresh_SRAM','variants':8})
for label,kwargs,bit in [('parent_CRC',{'bad_parent':True},16),('original_CRC',{'bad_app':True},8)]:
    m=Machine(image(**kwargs));w=m.boot();assert w['phase']==3 and w['error']&bit and not w['ram_hooks']
    assert m.regs[0x40002800]==1 and m.get32(0x10005090)==0x1000afc9
    cases.append({'case':label+'_fallback_without_parent_or_NVM_write'})
m=Machine(watchdog=0x50a5001f);w=m.boot();assert w['phase']==3 and w['error']&4
assert m.regs[0x40002800]==0x50a5001f
cases.append({'case':'unexpected_watchdog_owner_preserved_original_handoff'})
m=Machine(image(selector=0xfffffffc));m.boot()
assert bytes(m.uc.mem_read(0x10005000,len(app)))==app and m.regs[0x40002800]==1
assert m.state()['magic']==0
cases.append({'case':'FC_factory_selector_still_bypasses_candidate_entirely'})
if meta.get('cold_heap_owner'):
    m=Machine(image(selector=0xffffffe0));w=m.boot();assert w['phase']==2 and not w['error'] and m.state()['version']==meta.get('boot_state_version',2)
    cases.append({'case':'actual_factory_E0_selection_canonical_odd_wrapper_and_schema2'})
    m=Machine(image(selector=0xfffffff0));m.boot();assert bytes(m.uc.mem_read(0x10005000,len(app)))==app
    cases.append({'case':'actual_factory_F0_selection_bypasses_candidate_for_safe_migration'})
    m=Machine();body=struct.pack('<5I',1,3,0,0,3);crc=__import__('zlib').crc32(body)
    m.uc.mem_write(0x10031f80,struct.pack('<I',0x31425441)+body+struct.pack('<II',crc,crc^0xffffffff))
    assert m.boot()['phase']==2 and m.state()['failures']==1 and m.state()['version']==meta.get('boot_state_version',2)
    cases.append({'case':'old_schema1_three_failure_record_does_not_block_new_schema2'})
    m=Machine();m.boot();m.call(0xc10,(0x1000b4d0,0,0x880));m.call(0x10006538)
    assert m.get32(0x1000b504)==m.get32(0x1000b508)==0 and m.get32(0x1000106c)==int(meta['symbols']['mce_probe_sbrk'],0)|1
    cases.append({'case':'actual_OEM_BSS_and_VFS_initialization_proves_cold_libc_flag_and_break_are_zero'})
if meta.get('cold_vfs_owner'):
    m=Machine(image(selector=0xffffff80));w=m.boot();assert w['phase']==2 and not w['error']and m.state()['version']==3
    cases.append({'case':'actual_factory80_candidate_selection_and_new_schema3'})
    m=Machine(image(selector=0xffffffc0));m.boot();assert bytes(m.uc.mem_read(0x10005000,len(app)))==app
    cases.append({'case':'actual_factoryC0_original_selection_for_safe_migration'})
    m=Machine();body=struct.pack('<5I',2,3,0,0,3);crc=__import__('zlib').crc32(body)
    m.uc.mem_write(0x10031f80,struct.pack('<I',0x32425441)+body+struct.pack('<II',crc,crc^0xffffffff))
    assert m.boot()['phase']==2 and m.state()['failures']==1 and m.state()['version']==3
    cases.append({'case':'previous_actual_schema2_failure_streak_does_not_block_schema3'})
if meta.get('sie64_wake_probe'):
    m=Machine(image(selector=0xfffffe00));w=m.boot()
    assert w['phase']==2 and not w['error'] and m.state()['version']==3
    assert bytes(m.uc.mem_read(0x10032000,0x8000))==parent
    cases.append({'case':'actual_factoryFE00_candidate_selection_with_new_parent_and_schema3'})
    m=Machine(image(selector=0xffffff00));m.boot()
    assert bytes(m.uc.mem_read(0x10005000,len(app)))==app and m.regs[0x40002800]==1 and m.state()['magic']==0
    cases.append({'case':'actual_factory00_original_selection_for_safe_wake_migration'})
if meta.get('neutral_delivery_retries'):
    m=Machine(image(selector=0xffffe000));w=m.boot()
    assert w['phase']==2 and not w['error'] and m.state()['version']==3
    assert bytes(m.uc.mem_read(0x10032000,0x8000))==parent
    cases.append({'case':'actual_factoryE000_candidate_selection_for_v21_neutral_retry'})
    m=Machine(image(selector=0xfffff000));m.boot()
    assert bytes(m.uc.mem_read(0x10005000,len(app)))==app and m.regs[0x40002800]==1 and m.state()['magic']==0
    cases.append({'case':'actual_factoryF000_original_selection_for_v21_safe_migration'})
if meta.get('neutral_retry_per_channel'):
    m=Machine(image(selector=0xffff8000));w=m.boot()
    assert w['phase']==2 and not w['error'] and m.state()['version']==3
    assert bytes(m.uc.mem_read(0x10032000,0x8000))==parent
    cases.append({'case':'actual_factory8000_candidate_selection_for_v22_channel_retry'})
    m=Machine(image(selector=0xffffc000));m.boot()
    assert bytes(m.uc.mem_read(0x10005000,len(app)))==app and m.regs[0x40002800]==1 and m.state()['magic']==0
    cases.append({'case':'actual_factoryC000_original_selection_for_v22_safe_migration'})
result={'passed':True,'case_count':len(cases),'cases':cases,'candidate_sha256':manifest['candidate_sha256'],
    'parent_sha256':meta['sha256'],'actual_factory_Boot_ROM_and_compiled_wrapper_instructions':True,
    'NVM_program_or_erase_calls':0,'physical_SRAM_retention_and_WDG_oscillator_verified':False,'physical_USB_tested':False}
(BUILD/'boot-emulation-result.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items()if k!='cases'},indent=2))
