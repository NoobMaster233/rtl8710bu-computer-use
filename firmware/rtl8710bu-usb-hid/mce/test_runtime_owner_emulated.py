#!/usr/bin/env python3
"""Actual v12 ARM/OEM queues/ROM PP/crypto, with explicit DMA/scheduling model.

No USB access. Flash contents below are a synthetic fresh provisioning fixture,
not an assertion that config or bankC have been installed on the physical card.
"""
import collections
import ctypes as C
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import zlib
from unicorn import UC_HOOK_MEM_READ
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE));import test_runtime_emulated as parent
sys.path.insert(0,str(ROOT/'firmware/rtl8710bu-wifi-hid/tools'));import rwkctl
spec=importlib.util.spec_from_file_location('actual_spi',ROOT/'firmware/rtl8710bu-boot/stage2/emulate_stage2.py')
spi=importlib.util.module_from_spec(spec);spec.loader.exec_module(spi)
BUILD=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else HERE/'runtime-v12-owner-offline'
subprocess.run(['cc','-std=gnu11','-O1','-g','-shared','-fPIC','-fsanitize=undefined',
    '-I'+str(HERE),str(HERE/'owner_linux_oracle.c'),str(HERE/'mce_codec.c'),
    '-o',str(BUILD/'linux-oracle.so')],check=True)
oracle=C.CDLL(str(BUILD/'linux-oracle.so'));oracle.owner_oracle_feed.argtypes=[C.c_void_p,C.c_size_t]
oracle.owner_oracle_metric.argtypes=[C.c_uint]
KEY=bytes(range(1,33));TAG=bytes(range(16,32));SSID=b'offline-test';PASSWORD=b'example-password'
BLOB=struct.pack('<4sIIBBH32s16s32s64s',b'RWC2',2,164,len(SSID),len(PASSWORD),49152,KEY,TAG,SSID,PASSWORD)
BLOB+=struct.pack('<I',zlib.crc32(BLOB));CURRENT=0x1000b724;TICK=0x1000b740;SRC=0x1003c000;DST=SRC+256

class Model(parent.Model):
    def __init__(self,config=True,torn=False,ignore=False,cold=False):
        super().__init__(BUILD)
        self.uc=self.u;self.regs=collections.defaultdict(int);self.regs[0x40003c04]=2
        self.tx=bytearray();self.rx=bytearray();self.wel=False;self.spi_transactions=[];self.programs=[]
        self.ignore_program_offsets=set();self.ignore=ignore;self.mode=None;self.waiting=False
        self.rwk_returns=[];self.rwk_return_sites=set();self.crypt_sites={};self.crypt_results=[]
        self.aes_keys=[];self.aes_counters=[];self.iv_material=[]
        self.hmac_sites={};self.hmac_mismatches=[];self.sha26_sites={};self.sha26_copies=[]
        self.short_copy=False;self.short_copy_trace=[]
        self.u.hook_add(UC_HOOK_MEM_READ,self.read_mmio,begin=0x40020000,end=0x40020fff)
        self.u.hook_add(UC_HOOK_MEM_READ,self.read_mmio,begin=0x40003c00,end=0x40003cff)
        image=bytearray(b'\xff'*4096)
        if config:
            for n,b in enumerate(BLOB):image[n//12*256+n%12]=b
            image[15*256:15*256+12]=b'RPC3'+struct.pack('<II',164,zlib.crc32(BLOB))
        self.u.mem_write(0x081dd000,bytes(image));self.u.mem_write(0x081e0000,b'\xff'*0x1f000)
        if torn:self.u.mem_write(0x081e0003,b'\x7f')
        self.put(TICK,1000);self.put(0x1000b07c,0);self.put(0x1000b73c,0)
        self.put(0x400800f0,2)
        timer=(parent.CAP/'sram-10000000-10040000.private.bin').read_bytes().find(b'Tmr Svc\0')
        assert timer>=52;self.producer=0x10000000+timer-52
        if not cold:
            self.arm();self.create_task_from_actual_idle();self.owner=self.witness()['task_handle']
            self.put(CURRENT,self.owner)
    def read_mmio(self,uc,access,at,size,value,user):
        spi.Machine.memory_read(self,uc,access,at,size,value,user)
    def write(self,uc,access,at,size,value,user):
        if 0x40020000<=at<0x40021000 or 0x40003c00<=at<0x40003d00:
            self.writes.append((at,size,value,uc.reg_read(UC_ARM_REG_PC)))
            if at==spi.SPIC+8 and value==1 and self.tx and self.tx[0]==2:
                tx=bytes(self.tx);self.tx.clear();offset=int.from_bytes(tx[1:4],'big')
                assert self.wel and len(tx)==16 and 0x1e0000<=offset<0x1ff000 and not offset%256
                assert bytes(uc.mem_read(0x08000000+offset,256))==b'\xff'*256
                self.programs.append((offset,tx[4:].hex()));self.spi_transactions.append({'opcode':2,'bytes':16})
                if not self.ignore:uc.mem_write(0x08000000+offset,tx[4:])
                self.wel=False;self.regs[at]=value;return
            spi.Machine.memory_write(self,uc,access,at,size,value,user);return
        super().write(uc,access,at,size,value,user)
    def code(self,uc,pc,size,user):
        if hasattr(self,'rwk_return_sites'):
            if pc==(self.symbols.get('rwk_receive',0)&~1):self.rwk_return_sites.add(uc.reg_read(UC_ARM_REG_LR)&~1)
            if pc in self.rwk_return_sites:self.rwk_returns.append(uc.reg_read(UC_ARM_REG_R0))
            if pc==(self.symbols.get('rwk_hmac',0)&~1) and uc.reg_read(UC_ARM_REG_R2)==26:
                self.iv_material.append(bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R1),26)))
            if pc==(self.symbols.get('rwk_hmac',0)&~1):
                key=bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R0),32));n=uc.reg_read(UC_ARM_REG_R2)
                data=bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R1),n))
                self.hmac_sites[uc.reg_read(UC_ARM_REG_LR)&~1]=(uc.reg_read(UC_ARM_REG_R3),hmac.new(key,data,hashlib.sha256).digest(),n)
            if pc in self.hmac_sites:
                out,expected,n=self.hmac_sites[pc];actual=bytes(uc.mem_read(out,32))
                if actual!=expected:self.hmac_mismatches.append((n,actual.hex(),expected.hex()))
            if pc==(self.symbols.get('crypt',0)&~1):self.crypt_sites[uc.reg_read(UC_ARM_REG_LR)&~1]=uc.reg_read(UC_ARM_REG_R1)
            if pc in self.crypt_sites:self.crypt_results.append(bytes(uc.mem_read(self.crypt_sites[pc]+40,16)).hex())
            exports=self.meta['owner_dependencies']['shared_XIP_functions']
            if pc==(int(exports['memcpy'],0)&~1):self.short_copy=uc.reg_read(UC_ARM_REG_R2)==26
            if self.short_copy and 0x081aa2fc<=pc<=0x081aa312:
                self.short_copy_trace.append((hex(pc),*(hex(uc.reg_read(r))for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_XPSR))))
            if pc==(int(exports['mbedtls_sha256_update'],0)&~1) and uc.reg_read(UC_ARM_REG_R2)==26:
                self.sha26_sites[uc.reg_read(UC_ARM_REG_LR)&~1]=(uc.reg_read(UC_ARM_REG_R0),uc.reg_read(UC_ARM_REG_R1))
            if pc in self.sha26_sites:
                ctx,source=self.sha26_sites[pc];self.sha26_copies.append((bytes(uc.mem_read(source,26)).hex(),bytes(uc.mem_read(ctx+40,26)).hex()))
            if pc==(int(exports['mbedtls_aes_setkey_enc'],0)&~1):self.aes_keys.append(bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R1),32)))
            if pc==(int(exports['mbedtls_aes_crypt_ctr'],0)&~1):self.aes_counters.append(bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R3),16)))
        if pc==0x10007f90 and self.mode=='producer':
            assert uc.reg_read(UC_ARM_REG_R0)==1;self.waiting=True;uc.emu_stop();return
        super().code(uc,pc,size,user)
    def startup(self):
        self.run_task([bytes.fromhex('9f1401'),b'BOOT',b'NETS',b'PRV2'+BLOB],extra_delays=8)
    def status(self):
        return dict(zip(('magic version phase error boot_slot boot_capacity nonce_ready queues_ready published rpc_requests rpc_results input_packets release_pending queue_high_water').split(),
            struct.unpack('<14I',self.u.mem_read(self.symbols['mce_owner_status'],56))))
    def poll(self,elapsed=1):
        self.put(TICK,self.get(TICK)+elapsed);self.put(CURRENT,self.owner)
        self.call(self.symbols['mce_owner_poll'],limit=500000)
    def exchange(self,request):
        # Explicit context switch at the compiled producer's Delay(1). Native
        # queues/critical/owner/control/crypto execute normally on both sides.
        # This models scheduling, not the ARM interrupt/PendSV hardware timing.
        self.u.mem_write(SRC,request);self.u.mem_write(DST,b'\0'*88)
        self.put(CURRENT,self.producer)
        for reg,value in ((UC_ARM_REG_SP,0x1003d000),(UC_ARM_REG_LR,parent.STOP|1),
                          (UC_ARM_REG_XPSR,0x1000000),(UC_ARM_REG_R0,self.symbols['mailbox']),
                          (UC_ARM_REG_R1,SRC),(UC_ARM_REG_R2,DST)):
            self.u.reg_write(reg,value)
        self.mode='producer';self.done=False
        for _ in range(105):
            self.waiting=False;self.u.emu_start(self.u.reg_read(UC_ARM_REG_PC)|1 if _ else self.symbols['exchange_from_network']|1,0,count=1000000)
            if self.done:break
            assert self.waiting,'producer neither returned nor yielded'
            context=self.u.context_save();self.mode=None
            # This harness changes contexts manually rather than delivering
            # real PendSV. Invalidate translations at these explicit switches:
            # otherwise this Unicorn run reused an incorrect IT-tail path in
            # memcpy26 (last2B skipped). Independent memory/HMAC oracles and
            # complete frame checks remain mandatory; firmware crypto is not
            # patched to accommodate an emulator result.
            self.u.ctl_flush_tb();self.poll();self.u.context_restore(context);self.u.ctl_flush_tb();self.put(CURRENT,self.producer)
            self.u.reg_write(UC_ARM_REG_PC,self.u.reg_read(UC_ARM_REG_LR));self.mode='producer';self.done=False
        else:raise AssertionError('finite producer did not stop')
        self.mode=None;result=self.u.reg_read(UC_ARM_REG_R0)
        return result,bytes(self.u.mem_read(DST,88))

cases=[]
m=Model();m.startup();status=m.status();print('startup',status,flush=True)
assert (status['phase'],status['nonce_ready'],status['queues_ready'],status['published'])==(3,1,1,1)
assert len(m.programs)==1 and m.programs[0][0]==0x1e0000
assert m.witness()['scan_plugin_result']==0 and m.sent[-1]==b'ELOC'
interface=int(m.meta['owner_dependencies']['interface'],0)
assert struct.unpack('<7I',m.u.mem_read(interface,28))[:3]==(0x3150524f,1,28)
provision=int(m.meta['scan_dependencies']['private_provision'],0)
assert bytes(m.u.mem_read(provision,164))==BLOB
cases.append({'case':'real_boot_ROM_single_PP_receipt_nonce_native_queues_child_constructor_interface_config_publish','status':status})

client_nonce=bytes(range(0x40,0x50));request=rwkctl.frame(1,client_nonce,1)
request[56:]=rwkctl.mac(KEY,request[:56]);rc,reply=m.exchange(bytes(request));assert rc==0
assert hmac.compare_digest(reply[56:],rwkctl.mac(KEY,reply[:56])) and reply[5]==0x81
server_nonce=hmac.new(KEY,b'RWK1/HELLO/nonce-counter/v1'+TAG+struct.pack('>QQ',1,1),hashlib.sha256).digest()[:16]
assert reply[16:32]==server_nonce
enc=rwkctl.mac(KEY,b'RWK1 enc'+client_nonce+server_nonce);mac=rwkctl.mac(KEY,b'RWK1 mac'+client_nonce+server_nonce)
assert bytes(m.u.mem_read(m.symbols['control']+32,32))==enc
assert bytes(m.u.mem_read(m.symbols['control']+64,32))==mac
assert bytes(m.u.mem_read(m.symbols['control']+96,16))==server_nonce
cases.append({'case':'actual_producer_yield_owner_auth_crypto_reply_matches_independent_HMAC_nonce'})

def command(op,sequence,body=b'',ttl=300):
    request=rwkctl.frame(op,server_nonce,sequence,(m.get(TICK)+ttl)&0xffffffff,body)
    rwkctl.crypt_body(request,enc,server_nonce);request[56:]=rwkctl.mac(mac,request[:56])
    status,reply=m.exchange(bytes(request));assert status==0,(hex(status),m.status(),m.get(TICK),m.rwk_returns,m.crypt_results,
        [k==enc for k in m.aes_keys],[v.hex() for v in m.aes_counters],rwkctl.mac(enc,server_nonce+bytes(request[8:16])+bytes((op,1)))[:16].hex(),[v.hex() for v in m.iv_material],m.hmac_mismatches,m.sha26_copies,m.short_copy_trace)
    assert hmac.compare_digest(reply[56:],rwkctl.mac(mac,reply[:56]));rwkctl.crypt_body(bytearray(reply),enc,server_nonce)
    assert struct.unpack_from('<h',reply,36)[0]==0
    return bytes(request),reply

before=len(m.sent);mouse,reply=command(2,1,bytes((0,5,253)))
for _ in range(8):m.poll()
assert m.status()['input_packets']>0 and len(m.sent)>before
before=m.status()['input_packets'];status,again=m.exchange(mouse);assert status==0 and again==reply
assert m.status()['input_packets']==before
cases.append({'case':'actual_AES_authenticated_mouse_queued_USB_DMA_raw_waveform_deduplicated'})

command(3,2,bytes((2,0,0,0,0,0,0,0)))
for _ in range(8):m.poll()
before=m.status()['input_packets'];m.poll(800)
for _ in range(12):m.poll()
assert m.status()['input_packets']>before and m.status()['release_pending']==0
cases.append({'case':'lease_release_progresses_in_USB_owner_without_network'})
oracle.owner_oracle_reset()
for packet in m.sent:
    if packet and 0x80<=packet[0]<=0x9e:oracle.owner_oracle_feed(packet,len(packet))
assert [oracle.owner_oracle_metric(i) for i in range(4)]==[5,-3,0,0]
assert oracle.owner_oracle_metric(4)>0
cases.append({'case':'actual_emulated_USB_packets_original_Linux_decoder_motion5_minus3_shift_released_no_decode_errors'})
assert not m.hmac_mismatches

bad=bytearray(mouse);bad[-1]^=1;status,_=m.exchange(bytes(bad));assert status!=0
cases.append({'case':'bad_HMAC_never_ACKed'})

for name,kwargs in [('uncommitted_config',{'config':False}),('ignored_PP',{'ignore':True})]:
    f=Model(**kwargs);f.startup();assert f.status()['phase']==0xe001 and not f.status()['published']
    assert not f.entries['actual_scan_constructor_after_inic']
    assert f.sent[-1]==b'ELOC';cases.append({'case':name+'_no_constructor_no_interface_no_nonce_use'})
f=Model(torn=True);f.startup();assert f.status()['boot_slot']==1 and f.programs[0][0]==0x1e0100
cases.append({'case':'torn_previous_page_skipped_by_integrated_owner_boot'})

record={'passed':True,'case_count':len(cases),'cases':cases,'payload_sha256':m.meta['sha256'],
        'child_sha256':m.meta['owner_dependencies']['child_binary_sha256'],'actual_ROM_queue_crypto_instructions':True,
        'RF_and_DHCP_executed':False,'physical_USB_or_NVM_tested':False,'scheduling_and_DMA_explicitly_modeled':True}
record['independent_full_HMAC_oracles_passed']=not m.hmac_mismatches
record['original_Linux_decoder_verified_on_actual_modeled_DMA_bytes']=True
record['manual_context_switch_translation_cache_invalidated']=True
(BUILD/'owner-emulation-result.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps({k:v for k,v in record.items()if k!='cases'},indent=2))
