#!/usr/bin/env python3
"""Actual finite config programmer/OEM/ROM instructions; synthetic Flash only."""
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import zlib
from unicorn import UC_HOOK_MEM_READ
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE));import test_runtime_emulated as parent
spec=importlib.util.spec_from_file_location('config_spi',ROOT/'firmware/rtl8710bu-boot/stage2/emulate_stage2.py')
spi=importlib.util.module_from_spec(spec);spec.loader.exec_module(spi)
BUILD=HERE/'runtime-v13-config-offline';CHILD=ROOT/'firmware/rtl8710bu-wifi-hid/build-plugin-rom2-network-owner'
BLOB=struct.pack('<4sIIBBH32s16s32s64s',b'RWC2',2,164,12,16,49152,bytes(range(1,33)),bytes(range(16,32)),b'offline-test',b'example-password')
BLOB+=struct.pack('<I',zlib.crc32(BLOB))
IMAGE=bytearray(b'\xff'*4096)
for n,b in enumerate(BLOB):IMAGE[n//12*256+n%12]=b
IMAGE[15*256:15*256+12]=b'RPC3'+struct.pack('<II',164,zlib.crc32(BLOB))

class Model(parent.Model):
    def __init__(self,blob=BLOB,existing=None,dirty_journal=False,ignore_page=None,torn_page=None):
        super().__init__(BUILD);self.uc=self.u
        self.regs=collections.defaultdict(int);self.regs[0x40003c04]=2
        self.tx=bytearray();self.rx=bytearray();self.wel=False;self.spi_transactions=[];self.programs=[]
        self.ignore_program_offsets=set();self.ignore_page=ignore_page;self.torn_page=torn_page
        flash=(ROOT/'research/realtek-usb-wifi/live/20261210T134943577102Z-mce-ram-transport/full-array-before.private.bin').read_bytes()
        self.u.mem_map(0x08000000,0x200000);self.u.mem_write(0x08000000,flash)
        child=(CHILD/'ACTUAL_ROM2_NETWORK_REVIEW_DO_NOT_INSTALL.bin').read_bytes()
        assert hashlib.sha256(child).hexdigest()==self.meta['immutable_XIP_dependency']['child_sha256']
        self.u.mem_write(0x08180000,child);self.u.mem_write(0x081dd000,bytes(existing) if existing is not None else b'\xff'*4096)
        self.u.mem_write(0x081e0000,b'\xff'*0x1f000)
        if dirty_journal:self.u.mem_write(0x081e0000,b'\0')
        self.initial_flash=bytes(self.u.mem_read(0x08000000,0x200000))
        self.u.mem_write(int(self.meta['private_RAM_envelope'],0),blob)
        self.put(0xe000ed00,0x410fc241)
        self.u.hook_add(UC_HOOK_MEM_READ,self.read_mmio,begin=0x40020000,end=0x40020fff)
        self.u.hook_add(UC_HOOK_MEM_READ,self.read_mmio,begin=0x40003c00,end=0x40003cff)
        self.arm();self.create_task_from_actual_idle()
    def read_mmio(self,*args):spi.Machine.memory_read(self,*args)
    def write(self,uc,access,at,size,value,user):
        if 0x40020000<=at<0x40021000 or 0x40003c00<=at<0x40003d00:
            if at==spi.SPIC+8 and value==1 and self.tx and self.tx[0]==2:
                tx=bytes(self.tx);self.tx.clear();offset=int.from_bytes(tx[1:4],'big');page=(offset-0x1dd000)//256
                assert self.wel and len(tx)==16 and offset==0x1dd000+256*page and (0<=page<14 or page==15)
                assert bytes(uc.mem_read(0x08000000+offset,256))==b'\xff'*256
                assert tx[4:]==bytes(IMAGE[256*page:256*page+12])
                self.programs.append(page);self.spi_transactions.append({'opcode':2,'data_bytes':12,'page':page})
                if page!=self.ignore_page:uc.mem_write(0x08000000+offset,tx[4:9] if page==self.torn_page else tx[4:])
                self.wel=False;self.regs[at]=value;return
            spi.Machine.memory_write(self,uc,access,at,size,value,user);return
        super().write(uc,access,at,size,value,user)
    def status(self):
        return dict(zip('magic version phase error PP_started PP_verified last_page commit_verified'.split(),
          struct.unpack('<8I',self.u.mem_read(int(self.meta['config_status'],0),32))))
    def run(self):
        self.run_task([],extra_delays=4)
        assert self.rerun_requests==0 and not self.sent and self.get(0x40002800)==0x50a5001f
        assert self.get(0x100001a0)==0x1000aced and self.witness()['task_ipsr']==0
        assert not any(self.u.mem_read(int(self.meta['private_RAM_envelope'],0),164))
        assert not any(self.u.mem_read(self.symbols['config_image'],4096))
        assert bytes(self.u.mem_read(0x08000000,0x1dd000))==self.initial_flash[:0x1dd000]
        assert bytes(self.u.mem_read(0x081de000,0x22000))==self.initial_flash[0x1de000:]
        return self.status()

cases=[];m=Model();s=m.run()
assert s['phase']==3 and s['error']==0 and s['commit_verified']==1
assert m.programs==list(range(14))+[15] and bytes(m.u.mem_read(0x081dd000,4096))==bytes(IMAGE)
cases.append({'case':'actual_task_15_single12B_PP_commit_last_wipe_short_WDG_original_USB_preserved','status':s})
for name,args,error in [('invalid_blob',{'blob':b'\0'*164},1),('journal_used',{'dirty_journal':True},4),
                       ('partial_config',{'existing':b'\x7f'+b'\xff'*4095},3),('ignored_PP',{'ignore_page':0},5),
                       ('torn_PP',{'torn_page':0},5),('commit_PP_ignored',{'ignore_page':15},5)]:
    f=Model(**args);s=f.run();assert s['phase']==0xe001 and s['error']==error and not s['commit_verified']
    if error in (1,3,4):assert not f.programs
    elif args.get('ignore_page')==15:assert f.programs==list(range(14))+[15]
    else:assert f.programs==[0]
    cases.append({'case':name+'_no_retry_no_erase_no_commit_claim','status':s})
f=Model(existing=IMAGE);s=f.run();assert s['phase']==3 and not f.programs and s['commit_verified']==1
cases.append({'case':'exact_existing_config_idempotent_no_PP','status':s})
record={'passed':True,'case_count':len(cases),'cases':cases,'payload_sha256':m.meta['sha256'],
    'child_sha256':m.meta['immutable_XIP_dependency']['child_sha256'],
    'actual_OEM_task_and_ROM_PP_cache_WDG_executed':True,'one_PP_per_config_page':True,
    'config_commit_page15_written_last':True,'private_source_and_image_wiped_before_reset':True,
    'journal_and_original_boot_app_untouched':True,'USB_profile_changed':False,
    'physical_NVM_or_WDG_timing_verified':False,'scope':'Synthetic Flash fixture, explicit SPI completion and Delay scheduling; original native USB identity is not reconfigured.'}
(BUILD/'emulation-result.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps({k:v for k,v in record.items()if k!='cases'},indent=2))
