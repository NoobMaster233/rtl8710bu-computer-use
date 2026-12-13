#!/usr/bin/env python3
"""Actual new first-task/ROM power/IRQ/create/owner instructions, offline.

Initial RTOS heaps/tasks are from the captured OEM reference. Task deletion,
clock/PHY electrical operation, scheduling and USB DMA remain explicit models.
"""
import json
import importlib.util
from pathlib import Path
import struct
import sys
import zlib
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent
if len(sys.argv)==1:sys.argv.append(str(HERE/'runtime-v15-owner-autostart'))
# Load the shared model declarations. The independent9-case owner acceptance
# already exists for this exact parent; avoid rerunning it on each power-path
# harness iteration. Its proof/hash remain an admission condition below.
spec=importlib.util.spec_from_file_location('bootstrap_owner_model',HERE/'test_runtime_owner_emulated.py')
owner=importlib.util.module_from_spec(spec)
source=(HERE/'test_runtime_owner_emulated.py').read_text().split('\ncases=[]\n',1)[0]
exec(compile(source,str(HERE/'test_runtime_owner_emulated.py'),'exec'),owner.__dict__)
meta=json.loads((owner.BUILD/'manifest.json').read_text());proof=json.loads((owner.BUILD/'owner-emulation-result.json').read_text())
assert meta.get('autostart_owner') and (meta['variant']in(15,16,17,18)or(meta['variant']==19 and meta.get('sie64_wake_probe'))or(meta['variant']in(20,21,22) and meta.get('sie64_wake_probe')and meta.get('neutral_release_marker')and(meta['variant']<21 or meta.get('neutral_delivery_retries'))and(meta['variant']!=22 or meta.get('neutral_retry_per_channel')))) and proof['passed'] and proof['case_count']==9 and proof['payload_sha256']==meta['sha256']
def state_image():
    version=meta.get('boot_state_version',1);body=struct.pack('<5I',version,1,0,0,1);crc=zlib.crc32(body)
    return struct.pack('<I',0x30425441+version*0x1000000)+body+struct.pack('<II',crc,crc^0xffffffff)
class Bootstrap(owner.Model):
    def __init__(self,valid=True,ipsr=0,heap=None,cold_vfs=False,unowned_vfs=False):
        super().__init__(cold=True);self.deleted=False;self.failed=False;self.power_entries=[];self.libc_entries=[]
        self.put(0x40002800,0x56a500a0);self.put(0x400c2004,0xff00003e)
        self.put(0x1000106c,self.symbols['mce_probe_sbrk']|1)
        self.put(0x10006580,self.symbols['mce_probe_sbrk']|1)
        self.put(0x1000b86c,self.get(0x1000b86c)&~0x1000)
        if heap is not None:self.put(0x1000b504,heap[0]);self.put(0x1000b508,heap[1])
        if cold_vfs:
            self.put(0x1000b504,0);self.put(0x1000b508,0);self.put(0x10000338,0)
            self.u.mem_write(0x10001050,bytes(32))
        if unowned_vfs:self.put(0x1000b504,0);self.put(0x1000106c,0x100064c5)
        self.u.mem_write(0x10031f80,state_image()if valid else bytes(32))
        self.u.hook_add(UC_HOOK_CODE,self.bootstrap_hook)
        self.u.reg_write(UC_ARM_REG_SP,0x1003e800);self.u.reg_write(UC_ARM_REG_LR,owner.parent.STOP|1)
        self.u.reg_write(UC_ARM_REG_XPSR,0x1000000|ipsr)
        self.u.emu_start(self.symbols['mce_probe_bootstrap']|1,0,count=2_000_000)
        assert self.deleted or self.failed,hex(self.u.reg_read(UC_ARM_REG_PC))
        self.owner=self.witness()['task_handle'];self.put(owner.CURRENT,self.owner)
    def code(self,uc,pc,size,user):
        if pc==0x10007f90 and self.witness()['error']:
            self.failed=True;uc.emu_stop();return
        super().code(uc,pc,size,user)
    def write(self,uc,access,at,size,value,user):
        pc=uc.reg_read(UC_ARM_REG_PC)
        # These exact stores are in captured ROM5504/A718 or the verified
        # OEM8BB4 bit2 prefix. No generalized peripheral-write allowance.
        pairs={(0x40000244,0xa7de),(0x40000240,0xa7de),(0x40000210,0xa7b4),(0x40000214,0xa7b4),(0x40000064,0x5510),
            (0x40000200,0x551a),(0x40000200,0x5526),(0x40000204,0x5534),
            (0x40000204,0x553c),(0x40000214,0x5560)}
        if (at,pc)in pairs:
            assert size==4;self.writes.append((at,size,value,pc));return
        if at==0x40000210 and self.symbols['mce_probe_bootstrap']<=pc<self.symbols['mce_probe_bootstrap']+0x300:
            assert size==4 and value==self.get(at)|4;self.writes.append((at,size,value,pc));return
        super().write(uc,access,at,size,value,user)
    def bootstrap_hook(self,uc,pc,size,user):
        if pc in(0x10006648,0xa718,0x5504,0x3b20,0xe2d8,0xe318):self.power_entries.append(hex(pc))
        if pc in(0x100063e8,0x302ac,0x10006538):self.libc_entries.append(hex(pc))
        if pc==0x10007c24:
            assert not uc.reg_read(UC_ARM_REG_IPSR) and uc.reg_read(UC_ARM_REG_R0)==0
            self.deleted=True;uc.emu_stop() # transient original-task deletion modeled
cases=[]
m=Bootstrap();w=m.witness()
assert not w['error'] and w['create_result']==1 and w['phase']==2 and m.deleted
assert m.get(0x100001a0)==0x1000aced and m.get(0x10005eb0)==0xbf004770
expected=(['0x10006648']if meta.get('cold_heap_owner')else[])+['0xa718','0x5504','0xa718','0x3b20','0xe2d8']
assert m.power_entries[:len(expected)]==expected,m.power_entries
assert '0xe318'in m.power_entries
cases.append({'case':'actual_known_OEM_power_ROM_IRQ_registration_static_stack_owner_create_then_delete_signal','ROM_entries':m.power_entries})
m.startup();assert m.status()['phase']==3 and m.status()['published'] and len(m.programs)==1
assert m.witness()['irq_ipsr']==0 and not m.witness()['error']
assert m.get(0x40002800)==0x56a500a0
cases.append({'case':'new_first_task_created_owner_runs_real_config_boot_PP_queues_constructor_interface_and_WDG_refresh'})
messages=[b'LIFE',b'DONE']
def boundary(model):
    if messages:model.inject(messages.pop(0))
m.delay_handler=boundary;m.stop_after_delays=m.delay_calls+8
m.u.reg_write(UC_ARM_REG_PC,m.u.reg_read(UC_ARM_REG_LR))
m.u.emu_start(m.u.reg_read(UC_ARM_REG_PC)|1,0,count=1_000_000)
assert m.sent[-1]==b'DONE' and m.witness()['stop_requested']==2 and m.get(0x40002800)==0x50a5001f
assert m.get(0x10031f80+12)==1 and m.get(0x10031f80)==0x30425441+meta.get('boot_state_version',1)*0x1000000
cases.append({'case':'actual_USB_DONE_commits_SRAM_one_boot_maintenance_releases_and_stops_WDG_refresh'})
for label,kwargs in [('invalid_SRAM',{'valid':False}),('IRQ_context',{'ipsr':56})]:
    m=Bootstrap(**kwargs);assert m.failed and not m.deleted and not m.power_entries and not m.programs
    assert m.witness()['error']&0x4000
    cases.append({'case':label+'_refuses_power_task_create_and_nonce_use'})
if meta.get('enumeration_guard'):
    m=Bootstrap();m.run_task([b'BOOT'],extra_delays=8)
    at=m.symbols['mce_lifetime_status'];assert m.get(at+8)==0 and m.get(0x10031f80+8)==1
    assert m.witness()['host_packets']==1 and m.witness()['engine_commands']==0
    cases.append({'case':'private_diagnostics_without_actual_MCE_command_never_refresh_or_clear_crash_streak'})
if meta.get('cold_heap_owner'):
    m=Bootstrap(heap=(0,0));assert m.deleted and not m.witness()['error'] and m.get(0x1000b86c)&0x1000
    assert m.call(m.symbols['mce_probe_sbrk'],(4,))==0x10016550 and m.get(0x1000b508)==0x10016554
    assert m.get(0x1000b504)==(1 if meta.get('cold_vfs_owner')else 0)
    cases.append({'case':'cold_lazy_heap_zero_fields_admitted_actual_first_sbrk_bounded_and_OEM_USB_bit12_set'})
    for heap in((2,0),(0,0x10001000),(1,0x10020000)):
        m=Bootstrap(heap=heap);assert m.failed and not m.deleted and not m.power_entries
    cases.append({'case':'invalid_heap_flag_or_nonzero_out_of_range_break_rejected','variants':3})
if meta.get('cold_vfs_owner'):
    m=Bootstrap(cold_vfs=True);assert m.deleted and not m.witness()['error']
    assert m.get(0x1000b504)==1 and m.get(0x10000338)==0x1000b080 and not m.get(0x1000b508)
    assert m.get(0x1000106c)==m.symbols['mce_probe_sbrk']|1
    assert m.libc_entries==['0x100063e8','0x302ac','0x10006538'],m.libc_entries
    cases.append({'case':'actual_full_OEM_libc_impure_ptr_ROM_reent_and_all_VFS_callbacks_before_owner_create','entries':m.libc_entries})
    m=Bootstrap(unowned_vfs=True);assert m.failed and not m.deleted and not m.libc_entries and not m.power_entries
    assert (m.witness()['error']>>16)&32
    cases.append({'case':'unowned_nonzero_VFS_not_overwritten_and_detailed_sbrk_admission_reason_preserved'})
result={'passed':True,'case_count':len(cases),'cases':cases,'payload_sha256':m.meta['sha256'],
    'actual_ROM_power_IRQ_and_OEM_create_instructions':True,'task_delete_and_RTOS_initial_state_modeled':True,
    'physical_USB_power_or_cold_boot_tested':False}
(owner.BUILD/'bootstrap-emulation-result.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items()if k!='cases'},indent=2))
