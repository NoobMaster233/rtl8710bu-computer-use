#!/usr/bin/env python3
"""Offline compiled trial + actual OEM IRQ/Idle/task-create/USOC/WDG execution.

USB DMA completion, W1C registers, watchdog oscillator, and RTOS scheduling at
Delay() boundaries are explicit models. No USB library or hardware is opened.
"""
from __future__ import annotations
import argparse
import collections
import hashlib
import json
import pathlib
import struct
import sys

HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'research/ml903-receiver/receiver-only/firmware-image/analysis-deps'))
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import *

CAP=ROOT/'research/realtek-usb-wifi/live/20261210T051110647459Z-native-capture'
STOP=0x7ff00
STACK=0x1003ec00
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

class Model:
    def __init__(self, build):
        self.meta=json.loads((build/'manifest.json').read_text())
        self.hot=self.meta.get('hot_reset',False)
        self.dma_reset=self.meta.get('dma_reset',False)
        self.scan_after_inic=self.meta.get('scan_after_inic',False)
        self.clear_mac_isolation=self.meta.get('clear_mac_isolation',False)
        self.vendor_power_prep=self.meta.get('vendor_power_prep',False)
        self.large_out_buffer=self.meta.get('large_out_buffer',False)
        self.late_reset_probe=self.meta.get('late_reset_probe',False)
        self.local_mac_owner=self.meta.get('local_mac_owner',False)
        self.network_bank_b=self.meta.get('network_bank_b',False)
        self.owner_rpc=self.meta.get('owner_rpc',False)
        self.config_provisioner=self.meta.get('config_provisioner',False)
        self.plugin_entry=(int(self.meta['scan_dependencies']['entry'],0)&~1) if self.owner_rpc else 0x081496f0 if self.network_bank_b else 0x08104a28
        self.symbols={k:int(v,16) for k,v in self.meta['symbols'].items()}
        binary=(build/'runtime_probe.bin').read_bytes()
        assert hashlib.sha256(binary).hexdigest()==self.meta['sha256']
        self.u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
        self.u.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
        for address,size in ((0,0x80000),(0x10000000,0x40000),(0x40000000,0x100000),(0xe0000000,0x10000)):
            self.u.mem_map(address,size)
        self.u.mem_write(0,(CAP/'rom-00000000-00080000.private.bin').read_bytes())
        self.u.mem_write(0x10000000,(CAP/'sram-10000000-10040000.private.bin').read_bytes())
        self.u.mem_write(0x10032000,binary)
        if self.scan_after_inic:
            flash=(ROOT/'research/realtek-usb-wifi/live/20261210T113757625289Z-scan-storage-install/full-array-after.private.bin').read_bytes()
            assert hashlib.sha256(flash).hexdigest()=='6dd45f3b744ceb85a1ff997ce665d7904fb6c471225ab275b584425a29261ae9'
            self.u.mem_map(0x08000000,0x200000);self.u.mem_write(0x08000000,flash)
            if self.network_bank_b:
                folder=pathlib.Path(self.meta['owner_dependencies']['child_build']) if self.owner_rpc else ROOT/'firmware/rtl8710bu-wifi-hid/build-plugin-rom2-network-safe-bank-b'
                network=(folder/'ACTUAL_ROM2_NETWORK_REVIEW_DO_NOT_INSTALL.bin').read_bytes()
                expected=self.meta['owner_dependencies']['child_binary_sha256'] if self.owner_rpc else 'cba5e100f9ae861f02002aca3c9e984c576702b88647fc7908592c0d7ff49c71'
                assert hashlib.sha256(network).hexdigest()==expected
                self.u.mem_write(0x08180000 if self.owner_rpc else 0x08140000,network+b'\xff'*(0x3d000-len(network)))
            self.put(0xe000ed00,0x410fc241);self.put(0xe000ed88,0x00f00000)
        self.put(0x100001a0,self.symbols['mce_probe_arm']|1)
        self.put(0x40002800,0)
        self.put(0x400c2000,0x62e)
        self.put(0x400c2008,0x888)
        self.put(0x400c2030,3)
        if self.clear_mac_isolation:self.put(0x40080000,0x12345620)
        if self.late_reset_probe:self.put(0x40080090,0x01050506)
        if self.hot or self.dma_reset:
            self.put(0x400c2004,0xc9123456)
            for off,value in ((0x20,7),(0x24,7),(0x28,6),(0x2c,3)):
                self.put(0x400c2000+off,value)
        self.put(0xe000ed08,0x10000000)
        self.original_stage2=bytes(self.u.mem_read(0x10030000,0x2000))
        self.pending=[]
        self.entries=collections.Counter()
        self.writes=[]
        self.sent=[]
        self.ready_in=[]
        self.auto_consume=True
        self.rerun_requests=0
        self.reset_asserted=False
        self.reset_released=False
        self.phy_disabled=False
        self.phy_enabled=False
        self.initialization_delays=[]
        self.delay_handler=None
        self.delay_calls=0
        self.extra_dma_status=0
        self.scan_complete_sample=False
        self.delay_us_calls=[];self.late_reset_low=False;self.late_fw_boot_model=False
        self.done=False
        self.u.hook_add(UC_HOOK_CODE,self.code)
        self.u.hook_add(UC_HOOK_MEM_WRITE,self.write)

    def get(self,address):return struct.unpack('<I',self.u.mem_read(address,4))[0]
    def put(self,address,value):self.u.mem_write(address,struct.pack('<I',value&0xffffffff))
    def witness(self):
        value=dict(zip(FIELDS,struct.unpack('<%dI'%len(FIELDS),self.u.mem_read(0x10039c00,4*len(FIELDS)))))
        if self.hot or self.dma_reset:
            start=0x10039c00+4*len(FIELDS)+32
            value.update(zip(HOT_FIELDS,struct.unpack('<%dI'%len(HOT_FIELDS),self.u.mem_read(start,4*len(HOT_FIELDS)))))
            if self.scan_after_inic:
                start+=4*len(HOT_FIELDS)
                value.update(zip(('scan_plugin_entry','scan_plugin_result','scan_plugin_started'),
                    struct.unpack('<3I',self.u.mem_read(start,12))))
                if self.clear_mac_isolation:
                    value.update(zip(('mac_iso_before','mac_iso_after','mac_iso_changed'),
                        struct.unpack('<3I',self.u.mem_read(start+12,12))))
                    if self.vendor_power_prep:
                        value['vendor_power_prepared']=self.get(start+24+40)
                        if self.late_reset_probe:
                            value.update(zip(('late_reset_attempted','late_fw_before','late_fw_after','late_wait_ticks'),
                                struct.unpack('<4I',self.u.mem_read(start+68,16))))
                        if self.local_mac_owner:
                            value.update(zip(('mac_owner_before','mac_owner_after','mac_owner_written','mac_owner_error'),
                                struct.unpack('<4I',self.u.mem_read(start+68,16))))
        return value
    def defer_put(self,address,value):self.pending.append((address,value))
    def skip(self,value=None):
        if value is not None:self.u.reg_write(UC_ARM_REG_R0,value)
        self.u.reg_write(UC_ARM_REG_PC,self.u.reg_read(UC_ARM_REG_LR))

    def write(self,uc,access,address,size,value,_):
        pc=uc.reg_read(UC_ARM_REG_PC)
        self.writes.append((address,size,value,pc))
        assert not 0x10030000<=address<0x10032000 or (self.meta.get('autostart_owner') and 0x10031f80<=address<0x10031fa0),'overlap with parent stage2 reservation'
        if address<0x10000000:raise AssertionError(('ROM/Flash write',hex(address),hex(pc)))
        if 0x40000000<=address<0x40100000:
            allowed={0x40002800,0x4008007c,0x4008006c,0x4008009c,
                     0x400c2000,0x400c2004,0x400c2008,0x400c200c,0x400c2010,0x400c2014,
                     0x400c2018,0x400c2024,0x400c202c,0x400c2030,0x400c2034,
                     0x400c2040,0x400c2044,0x400c0060,0x400c0061,
                     0x400c0062,0x400c0063,0x400c00f9}
            if self.clear_mac_isolation:allowed.add(0x40080000)
            if self.vendor_power_prep:allowed.update((0x40080004,0x40080020,0x40080050,0x400800f0))
            if self.late_reset_probe:allowed.add(0x40080093)
            if self.meta.get('sie64_wake_probe')and address==0x400c0064:
                assert size==1 and value==(bytes(uc.mem_read(address,1))[0]|2)
                assert self.get(0x40002800)&0x7effffff==0x56a500a0
                allowed.add(address)
            assert address in allowed,('unexpected peripheral write',hex(address),hex(pc))
            if address==0x40080000:
                assert self.clear_mac_isolation and size==1
                assert value==(self.get(address)&0xff)&~0x20
                assert self.get(0x40002800)&0x7effffff==0x56a500a0 and self.rerun_requests==1
            if address in (0x40080004,0x40080020,0x40080050,0x400800f0):
                assert self.vendor_power_prep and size==1
                expected=0 if address==0x40080050 else (self.get(address)&0xff)|(2 if address==0x400800f0 else 1)
                if self.local_mac_owner and address==0x400800f0:expected=(self.get(address)&0xff)&~2
                assert value==expected
                assert self.get(0x40002800)&0x7effffff==0x56a500a0 and self.rerun_requests==1
            if address==0x40080093:
                assert self.late_reset_probe and size==1
                assert self.get(0x40002800)&0x7effffff==0x56a500a0
                assert self.get(0x10020020)==6 and self.get(0x10020018)==0x31535752
                old=self.get(address)&255
                if not value&1:
                    assert value==old&~1;self.late_reset_low=True
                else:
                    assert self.late_reset_low and self.delay_us_calls[-1:]==[50] and value==old|1
                    if self.late_fw_boot_model:
                        self.defer_put(0x40080090,(self.get(0x40080090)&0x00ffffff)|(value<<24)|0xc0)
            if address==0x40002800:self.defer_put(address,value&~((1<<31)|(1<<24)))
            if (self.hot or self.dma_reset) and address==0x400c2004:
                old=self.get(address)
                assert value&0x40ffffff==old&0x40ffffff,'SW reset changed AHB_AUX/clock reserved bits'
                if self.hot:assert not self.get(0x400c2000)&8,'v2 reset before PHY-off'
                else:assert self.get(0x400c2000)&8,'v3 must preserve active PHY clock'
                if not value&0xbf000000:self.reset_asserted=True
                elif value&0xbf000000==0xbf000000 and self.reset_asserted:
                    self.reset_released=True
                    self.defer_put(0x400c2020,0);self.defer_put(0x400c2028,0)
            if self.hot and address==0x400c2000:
                old=self.get(address)
                if old&8 and not value&8:self.phy_disabled=True
                if not old&8 and value&8:
                    assert self.phy_disabled and self.reset_released
                    assert self.initialization_delays==[20]
                    assert bytes(self.u.mem_read(0x400c0060,4))==bytes.fromhex('84170800')
                    assert self.get(0x400c2010)==self.symbols['txbd']
                    assert self.get(0x400c2014)==self.symbols['rxbd']
                    assert self.get(0x400c2020)==self.get(0x400c2028)==0
                    self.phy_enabled=True
            if self.hot and address in (0x400c0060,0x400c0061,0x400c0062,0x400c0063):
                assert self.get(0x400c2000)&4 and not self.get(0x400c2000)&8,'identity write before PHY-off mode set'
            if address==0x400c2000 and value&0x10:
                # Register self-clear is a model, not a claim that a host really
                # disconnected/re-enumerated. Require the original OEM hot-
                # switch trigger after all identity/ring setup is complete.
                assert bytes(self.u.mem_read(0x400c0060,4))==bytes.fromhex('84170800')
                assert self.get(0x400c2010)==self.symbols['txbd']
                assert self.get(0x400c2014)==self.symbols['rxbd']
                assert self.get(0x400c2030)==0
                self.rerun_requests+=1
                self.defer_put(address,value&~0x10)
            if address==0x4008007c:self.defer_put(address,self.get(address)&~value)
            if address==0x400c2034:self.defer_put(0x400c2038,self.get(0x400c2038)&~value)
            if address==0x400c202c:
                # One supplied RXBD is consumed by the USB IN host in this model.
                ring=self.symbols['rxbd']; previous=self.get(address)&1
                desc=ring+8*previous; word=self.get(desc)
                if word&0xc000==0x4000:
                    n=word&0x3fff; assert 0<n<512
                    buf=self.get(desc+4)
                    assert previous not in self.ready_in,'queue overwritten while host has not consumed it'
                    self.ready_in.append(previous)
                    if self.auto_consume:self.consume_in()

    def consume_in(self):
        if not self.ready_in:return
        index=self.ready_in.pop(0);desc=self.symbols['rxbd']+8*index
        word=self.get(desc);n=word&0x3fff
        self.sent.append(bytes(self.u.mem_read(self.get(desc+4),n)))
        self.defer_put(desc,(word&~0xc000)|0x8000)
        self.defer_put(0x400c2038,self.get(0x400c2038)|2)

    def code(self,uc,pc,size,_):
        for address,value in self.pending:self.put(address,value)
        self.pending.clear()
        if self.scan_after_inic and pc==self.plugin_entry:
            assert self.rerun_requests==1 and self.get(0x400c2000)==0x64f
            assert self.get(0x40002800)&0x7effffff==0x56a500a0
            assert uc.reg_read(UC_ARM_REG_IPSR)==0
            self.entries['actual_scan_constructor_after_inic']+=1
        if self.late_reset_probe and pc==0x3858:
            self.delay_us_calls.append(uc.reg_read(UC_ARM_REG_R0))
            assert self.late_reset_low and self.delay_us_calls[-1]==50
        if pc in (0x1000acec,0x10008018,0x10005eb0,0x10007a44,0x10005a00,
                  0x10005cf0,0x5250,0x52a8,0x5300,0x531c,0x533c,0x534c,0x537c,
                  0x52ec,0x5474,0x5488,0xe3e4,0xe440):self.entries[hex(pc)]+=1
        if pc==STOP:self.done=True;uc.emu_stop()
        if pc==0x10007a44:
            assert uc.reg_read(UC_ARM_REG_IPSR)==0,'RTOS task creation from IRQ'
            assert self.get(0x10005eb0)==0xbf004770,'Idle hook not restored before RTOS'
        if pc==0x10007f90:
            assert uc.reg_read(UC_ARM_REG_IPSR)==0,'Task Delay from IRQ'
            duration=uc.reg_read(UC_ARM_REG_R0)
            if self.hot and self.witness()['phase']==2:
                self.initialization_delays.append(duration)
                assert self.initialization_delays==[20,1,5][:len(self.initialization_delays)]
                self.skip()
                return
            assert duration==1
            self.delay_calls+=1
            if self.delay_calls>=self.stop_after_delays:
                uc.emu_stop()
                return
            if self.delay_handler:self.delay_handler(self)
            self.skip()
        if pc==0x7604 or (not (self.owner_rpc or self.config_provisioner) and pc in (0x7df4,0x7e78,0x7ee0,0x7fe0,0x8050,0x8164)):
            raise AssertionError(('Unexpected Flash/eFuse function',hex(pc)))

    def call(self,entry,args=(),ipsr=0,stop=None,limit=200000):
        self.done=False
        self.u.reg_write(UC_ARM_REG_SP,STACK)
        self.u.reg_write(UC_ARM_REG_LR,STOP|1)
        self.u.reg_write(UC_ARM_REG_XPSR,(1<<24)|ipsr)
        for n,v in enumerate(args):self.u.reg_write(UC_ARM_REG_R0+n,v)
        saved={reg:0xc4110000+n for n,reg in enumerate((UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,
               UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11))}
        for reg,v in saved.items():self.u.reg_write(reg,v)
        self.u.emu_start(entry|1,0,count=limit)
        if stop is None:
            assert self.done,'did not return'
            assert self.u.reg_read(UC_ARM_REG_SP)==STACK
            assert all(self.u.reg_read(reg)==v for reg,v in saved.items())
        stage2=bytes(self.u.mem_read(0x10030000,0x2000))
        if self.meta.get('autostart_owner'):
            assert stage2[:0x1f80]==self.original_stage2[:0x1f80] and stage2[0x1fa0:]==self.original_stage2[0x1fa0:]
        else:assert stage2==self.original_stage2
        return self.u.reg_read(UC_ARM_REG_R0)

    def arm(self,key=0x3145434d,address=0x4d434501):
        self.put(0x4008007c,0x80);self.put(0x4008006c,0x87000000)
        self.put(0x400800f8,address);self.put(0x4008009c,key)
        self.call(self.symbols['mce_probe_arm'],(0x11223344,),ipsr=56)
        assert self.get(0x100001a0)==0x1000aced
        assert self.get(0x4008007c)==0 and self.get(0x4008006c)==0x07000000

    def create_task_from_actual_idle(self):
        # Execute the actual BL instruction inside OEM Idle, return sentinel at
        # the next instruction. The FreeRTOS create body/allocator are not stubbed.
        self.u.mem_write(0x1000801c,b'\x00\xbe')
        old_stop=globals()['STOP'];globals()['STOP']=0x1000801c
        try:self.call(0x10008018,ipsr=0)
        finally:globals()['STOP']=old_stop
        w=self.witness();assert w['create_result']==1 and w['task_handle']
        tcb=w['task_handle'];sp=self.get(tcb);frame=sp+36
        assert self.get(frame+24)==self.symbols['mce_probe_task']|1
        assert self.get(frame)==0 and self.get(frame+20)==0x10005d65
        assert w['stack_begin']<=sp<w['stack_end']
        return sp

    def inject(self,data):
        assert self.rerun_requests==1,'cannot model new-host DMA before hot-mode SIE rerun request'
        index=self.get(0x400c2024)&1;desc=self.symbols['txbd']+8*index
        assert self.get(desc)&0xc000==0x4000,'host OUT descriptor not ready'
        assert len(data)<=(1536 if self.large_out_buffer else 512)
        self.u.mem_write(self.get(desc+4),data)
        self.put(desc,(self.get(desc)&0xffff0000)|0x8000|len(data))
        self.put(0x400c2038,self.get(0x400c2038)|1|self.extra_dma_status)

    def run_task(self,messages,drain_after=None,extra_delays=4):
        self.stop_after_delays=len(messages)+extra_delays
        def boundary(m):
            if m.scan_complete_sample:
                m.put(0x10020020,6);m.put(0x1002002c,1);m.put(0x10020030,1)
                record=bytearray(48);record[:4]=b'test';record[32]=4;record[33:39]=bytes.fromhex('021122334455');record[39]=6
                struct.pack_into('<h',record,40,-42);struct.pack_into('<I',record,44,0x400004)
                m.u.mem_write(0x10020048,bytes(record))
            if drain_after is not None and m.delay_calls>=drain_after:m.consume_in()
            if messages:
                index=m.get(0x400c2024)&1
                if m.get(m.symbols['txbd']+8*index)&0xc000==0x4000:
                    m.inject(messages.pop(0))
        self.delay_handler=boundary
        # Load the hardware frame produced by the actual captured port code.
        saved=self.get(self.witness()['task_handle']);frame=saved+36
        for n,reg in enumerate((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R12,UC_ARM_REG_LR)):
            self.u.reg_write(reg,self.get(frame+4*n))
        self.u.reg_write(UC_ARM_REG_SP,frame+32)
        self.u.reg_write(UC_ARM_REG_XPSR,self.get(frame+28))
        self.u.emu_start(self.get(frame+24),0,count=5000000 if self.owner_rpc or self.config_provisioner else 1000000)
        assert self.delay_calls==self.stop_after_delays,'service did not yield as modeled'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('build',nargs='?',type=pathlib.Path,default=HERE/'runtime-offline')
    build=p.parse_args().build.resolve()
    cases=[]
    m=Model(build);m.arm();w=m.witness()
    assert w['phase']==1 and not w['error'] and w['irq_ipsr']==56
    assert m.get(0x40002800)>>16&255==0xa5
    assert m.get(0x1000106c)==m.symbols['mce_probe_sbrk']|1
    m.create_task_from_actual_idle()
    assert m.get(0x10005eb0)==0xbf004770
    m.run_task([bytes.fromhex(x) for x in ['ff22','9f16','9f0d','9f15','9f0c03e8','9f0d']]
               +[b'ECHOhello',b'STAT'])
    assert m.sent[:6]==[bytes.fromhex(x) for x in ['ff2201','9f160001','9f0c07d0','9f1401','9f0c03e8','9f0c03e8']]
    assert m.sent[6]==b'ECHOhello' and m.sent[7][:4]==b'MCES'
    w=m.witness();assert w['phase']==4 and not w['error'] and w['task_ipsr']==w['foreground_ipsr']==0
    assert m.get(0x400c2030)==0
    assert m.rerun_requests==1 and w['rerun_before']==0x64f and w['rerun_after']==0x64f
    if m.hot:
        assert m.phy_disabled and m.phy_enabled and m.reset_released
        assert m.initialization_delays==[20,1,5]
        assert w['tx_hw_before']==7 and w['rx_hw_before']==6
        assert w['tx_hw_after_reset']==w['rx_hw_after_reset']==0
        assert w['tx_sw_after_reset']==7 and w['rx_sw_after_reset']==3
        assert all(w[k]==0 for k in ('tx_hw_after_init','tx_sw_after_init','rx_hw_after_init','rx_sw_after_init'))
        assert w['clock_reset_before']&0x40ffffff==w['clock_reset_after']&0x40ffffff
        assert w['hot_delay_ticks']==26 and w['phy_off_cr']==0x622 and w['mode_phy_off_cr']==0x647
    if m.dma_reset:
        assert m.reset_released and not m.phy_disabled and not m.phy_enabled
        assert not m.initialization_delays and not m.entries['0x52ec']
        assert w['hot_version']==3 and w['phy_enabled_cr']==0x64f
        assert w['tx_hw_before']==7 and w['rx_hw_before']==6
        assert w['tx_hw_after_reset']==w['rx_hw_after_reset']==0
        assert w['tx_sw_after_reset']==7 and w['rx_sw_after_reset']==3
        assert all(w[k]==0 for k in ('tx_hw_after_init','tx_sw_after_init','rx_hw_after_init','rx_sw_after_init'))
        assert w['clock_reset_before']&0x40ffffff==w['clock_reset_after']&0x40ffffff
    assert bytes(m.u.mem_read(0x400c0060,4))==bytes.fromhex('84170800')
    assert not any(frame and frame[0]>=0x80 and frame[0]<=0x9e for frame in m.sent),'unexpected raw input'
    cases.append({'name':'actual_IRQ_Idle_GenericCreate_port_frame_USOC_then_modeled_DMA','witness':w,'actual_entries':dict(m.entries)})
    if m.scan_after_inic and not m.network_bank_b:
        assert w['scan_plugin_entry']==0x08104a29 and w['scan_plugin_result']==0 and w['scan_plugin_started']==1
        assert m.get(0x10020018)==0x31535752 and m.get(0x1002001c)==1
        assert m.entries['actual_scan_constructor_after_inic']==1 and m.get(0x1000106c)==m.symbols['mce_probe_sbrk']|1
        cases.append({'name':'actual_frozen_scan_fingerprints_RAM_constructor_and_native_task_create_after_inic',
                      'radio_task_executed':False,'guard':'current priority1 service remains ready before its Delay1'})
        m=Model(build);m.arm();m.create_task_from_actual_idle();m.scan_complete_sample=True
        m.run_task([b'WIFI',b'AP00',b'AP01',b'AP16'])
        assert m.sent[0][:4]==b'WIFS' and len(m.sent[0])==64
        assert struct.unpack_from('<I',m.sent[0],24)[0]==1
        assert m.sent[1][:8]==b'AP00test' and len(m.sent[1])==52
        assert m.sent[2:]==[b'ERNG',b'ERNG']
        cases.append({'name':'actual_compiled_WIFI_and_bounded_AP_queries_with_modeled_child_scan_record','radio_task_executed':False})
        m=Model(build);m.arm();m.create_task_from_actual_idle();m.put(0xe000ed00,0)
        m.run_task([b'WIFI',b'AP00'])
        assert m.witness()['scan_plugin_result']==0xfffffffd
        assert m.sent[0][:52]==b'WIFS'+bytes(48) and struct.unpack_from('<I',m.sent[0],52)[0]==0xfffffffd
        assert m.sent[1]==b'ERNG'
        cases.append({'name':'failed_frozen_ROM_gate_exposes_constructor_error_never_stale_scan_success','radio_task_executed':False})
        if m.clear_mac_isolation:
            for value in (0,0x20,0x123456ff,0xabcddfdf):
                m=Model(build);m.put(0x40080000,value);m.arm();m.create_task_from_actual_idle();m.run_task([b'WIFI'])
                assert m.get(0x40080000)==value&~0x20
                assert m.witness()['mac_iso_before']==value and m.witness()['mac_iso_after']==value&~0x20
                writes=[(a,size,v) for a,size,v,_ in m.writes if a==0x40080000]
                assert len(writes)==bool(value&0x20)
                cases.append({'name':f'vendor_ISO_bit5_byte_RMW_preserves_other_bits_{value:08x}','radio_task_executed':False})
            for value in (0xfafafafa,0xeaeaeaea,0xffffffff):
                m=Model(build);m.put(0x40080000,value);m.arm();m.create_task_from_actual_idle();m.run_task([b'WIFI'])
                assert m.witness()['scan_plugin_result']==0xe1500001
                assert not m.entries['actual_scan_constructor_after_inic']
                assert not any(a==0x40080000 for a,_,_,_ in m.writes)
                cases.append({'name':f'unavailable_ISO_sentinel_{value:08x}_aborts_before_MAC_write_or_scan','radio_task_executed':False})
            m=Model(build);m.arm();m.create_task_from_actual_idle();m.scan_complete_sample=True
            m.put(0x40080608,0x700860ce);m.run_task([b'MACS'])
            assert len(m.sent)==1 and m.sent[0][:4]==b'MACS' and len(m.sent[0])==64
            assert struct.unpack_from('<3I',m.sent[0],4)==(0x12345620,0x12345600,1)
            assert struct.unpack_from('<I',m.sent[0],44)[0]==0x700860ce
            cases.append({'name':'bounded_MACS_snapshot_after_completed_scan','radio_task_executed':False})
            if m.vendor_power_prep:
                m=Model(build)
                baseline={0x40080000:0xff00,0x40080004:1,0x40080020:0,0x40080050:0xfe000401,0x400800f0:2}
                for address,value in baseline.items():m.put(address,value)
                m.arm();m.create_task_from_actual_idle();m.run_task([b'WIFI'])
                assert m.witness()['vendor_power_prepared']==1
                assert m.get(0x40080050)==0xfe000400
                writes=[(a,size,value) for a,size,value,_ in m.writes if a in baseline]
                assert writes==[(0x40080004,1,1),(0x40080020,1,1),(0x40080050,1,0),(0x400800f0,1,0 if m.local_mac_owner else 2)]
                cases.append({'name':'exact_vendor_power_prep_order_and_byte_width_from_real_post_detach_baseline','radio_task_executed':False})
                if m.local_mac_owner:
                    for f0 in (0,1,2,3,0x123456f3):
                        m=Model(build);m.put(0x400800f0,f0);m.arm();m.create_task_from_actual_idle();m.run_task([b'WIFI'])
                        assert m.get(0x400800f0)==f0&~2
                        assert m.witness()['mac_owner_before']==f0 and m.witness()['mac_owner_after']==f0&~2
                        assert m.witness()['mac_owner_written']==1 and m.witness()['mac_owner_error']==0
                        assert m.entries['actual_scan_constructor_after_inic']==1
                        cases.append({'name':f'local_MAC_gate_F0_{f0:08x}_bit1_only_clear_before_actual_constructor','physical_bus_route_modeled':True})
                for address in (0x40080004,0x40080020,0x40080050,0x400800f0):
                    m=Model(build);m.put(address,0xfafafafa);m.arm();m.create_task_from_actual_idle();m.run_task([b'WIFI'])
                    assert m.witness()['scan_plugin_result']==0xe1500003
                    assert not m.entries['actual_scan_constructor_after_inic']
                    assert not any(a in (0x40080000,0x40080004,0x40080020,0x40080050,0x400800f0) for a,_,_,_ in m.writes)
                    cases.append({'name':f'unavailable_power_register_{address:08x}_blocks_all_power_writes_and_scan','radio_task_executed':False})
                if m.large_out_buffer:
                    m=Model(build);m.arm();m.create_task_from_actual_idle();m.scan_complete_sample=True
                    m.put(0x40000210,0x12345678);m.run_task([b'SYSS'])
                    assert len(m.sent)==1 and m.sent[0][:4]==b'SYSS' and len(m.sent[0])==64
                    assert struct.unpack_from('<I',m.sent[0],12)[0]==0x12345678
                    assert m.get(m.symbols['txbd']+12)-m.get(m.symbols['txbd']+4)==1536
                    cases.append({'name':'bounded_system_snapshot_and_separate1536B_host_OUT_buffers','radio_task_executed':False})
                    m=Model(build);m.arm();m.create_task_from_actual_idle()
                    m.run_task([b'ECHO'+bytes(509),b'ECHO'+bytes(1020),b'ECHO'+bytes(1532),bytes.fromhex('ff22')])
                    assert m.sent==[b'ERNG',b'ERNG',b'ERNG',bytes.fromhex('ff2201')]
                    assert not m.witness()['bad_packets'] and m.witness()['host_packets']==4
                    cases.append({'name':'compiled513_1024_1536B_rejection_rearms_and_next_query_completes','physical_full_packet_delimiter_modeled':True})
                    if m.late_reset_probe:
                        for ready in (False,True):
                            m=Model(build);m.arm();m.create_task_from_actual_idle();m.scan_complete_sample=True;m.late_fw_boot_model=ready
                            m.run_task([b'MCLR',b'MCLR'],extra_delays=110)
                            assert m.sent[0][:4]==b'MCLR' and len(m.sent[0])==64 and m.sent[1]==b'EALR'
                            assert m.delay_us_calls==[50]
                            assert struct.unpack_from('<I',m.sent[0],4)[0]==0x01050506
                            assert struct.unpack_from('<I',m.sent[0],8)[0]==(0x010505c6 if ready else 0x01050506)
                            assert m.witness()['late_wait_ticks']==(0 if ready else 100)
                            cases.append({'name':'actual_ROM_50us_reset_then_'+('modeled_ready' if ready else '100tick_timeout')+'_no_repeat','8051_execution_modeled':True})
                        m=Model(build);m.put(0x40080090,0x010505c6);m.arm();m.create_task_from_actual_idle();m.scan_complete_sample=True
                        m.run_task([b'MCLR']);assert m.sent[0][:4]==b'MCLR' and struct.unpack_from('<I',m.sent[0],32)[0]==0
                        assert not m.delay_us_calls and not any(a==0x40080093 for a,_,_,_ in m.writes)
                        cases.append({'name':'already_ready_firmware_not_reset'})
                        m=Model(build);m.arm();m.create_task_from_actual_idle();m.run_task([b'MCLR'])
                        assert m.sent==[b'EBUS'] and not any(a==0x40080093 for a,_,_,_ in m.writes)
                        cases.append({'name':'scan_not_complete_blocks_late_reset'})
                        for value in (0,0xfafafafa,0xeaeaeaea):
                            m=Model(build);m.put(0x40080090,value);m.arm();m.create_task_from_actual_idle();m.scan_complete_sample=True
                            m.run_task([b'MCLR']);assert m.sent==[b'EFLD'] and not any(a==0x40080093 for a,_,_,_ in m.writes)
                            cases.append({'name':f'invalid_FW_status_{value:08x}_blocks_late_reset'})
    if m.network_bank_b:
        health=0x1002002c;provision=0x10020de4
        import zlib
        blob=bytearray(164);blob[:4]=b'RWC2';struct.pack_into('<II',blob,4,2,164)
        blob[12:16]=bytes([4,16])+struct.pack('<H',49152);blob[16:48]=bytes(range(1,33))
        blob[48:64]=bytes(range(1,17));blob[64:68]=b'test';blob[96:112]=b'model-passphrase'
        struct.pack_into('<I',blob,160,zlib.crc32(blob[:160]))
        def network_model(child_wait=True):
            value=Model(build);value.put(0x400800f0,2)
            def worker_wait(uc,pc,size,user):
                # Explicit scheduling model: child is only advanced to its
                # initial config-wait state, not an RF or DHCP success.
                if child_wait and uc.reg_read(UC_ARM_REG_R0)==0x0814935d:value.put(health+8,1)
            value.u.hook_add(UC_HOOK_CODE,worker_wait,begin=0x10007a44,end=0x10007a44)
            value.arm();value.create_task_from_actual_idle();return value
        m=network_model();m.run_task([b'NETS',b'PRV2'+blob,b'PRV2'+blob,b'NETS'])
        assert m.witness()['scan_plugin_entry']==0x081496f1 and not m.witness()['scan_plugin_result']
        assert m.entries['actual_scan_constructor_after_inic']==1
        assert m.get(0x400800f0)==0 and m.sent[0][:4]==b'NETS' and len(m.sent[0])==64
        assert m.sent[1:3]==[b'PNOK',b'EBUS']
        assert bytes(m.u.mem_read(provision,164))==bytes(blob)
        assert m.get(health+32)==m.get(health+36)==0 # nonce/input unavailable
        writes=[(at,size,v) for at,size,v,_ in m.writes if provision<=at<provision+164][-168:]
        assert writes[:4]==[(provision+n,1,0) for n in range(4)]
        assert writes[-4:]==[(provision+n,1,blob[n]) for n in range(4)]
        assert writes[4:-4]==[(provision+n,1,blob[n]) for n in range(4,164)]
        cases.append({'name':'actual_bankB_constructor_and_native_task_create_then_one_shot_RWC2_magic_last_copy',
                      'child_initial_wait_explicitly_modeled':True,'RF_DHCP_not_executed':True})
        for name,bad in [('truncated',b'PRV2'+blob[:-1]),('bad_magic',b'PRV2XXXX'+blob[4:]),
                         ('bad_version',b'PRV2'+blob[:4]+bytes(4)+blob[8:]),
                         ('bad_size',b'PRV2'+blob[:8]+bytes(4)+blob[12:])]:
            m=network_model();m.run_task([bad])
            assert m.sent==[b'ERNG'] and bytes(m.u.mem_read(provision,164))==bytes(164)
            cases.append({'name':name+'_private_provision_rejected_before_copy'})
        m=network_model(False);m.run_task([b'PRV2'+blob]);assert m.sent==[b'EBUS']
        assert bytes(m.u.mem_read(provision,164))==bytes(164)
        cases.append({'name':'network_not_waiting_blocks_private_provision'})
        m=network_model();m.put(0xe000ed00,0);m.run_task([b'NETS',b'PRV2'+blob])
        assert m.sent==[b'EBUS',b'EBUS'] and m.witness()['scan_plugin_result']==0xfffffffd
        cases.append({'name':'wrong_real_ROM_fingerprint_blocks_network_constructor_and_provision'})
        m=network_model();m.put(0x400800f0,0xfafafafa);m.run_task([b'NETS',b'PRV2'+blob])
        assert m.sent==[b'EBUS',b'EBUS'] and not m.entries['actual_scan_constructor_after_inic']
        cases.append({'name':'unavailable_MAC_power_bus_blocks_network_and_provision'})
    m=Model(build);m.arm();m.create_task_from_actual_idle();m.auto_consume=False
    commands=bytes.fromhex('ff229f169f0dff0b9f15ff23')
    m.run_task([commands],drain_after=5,extra_delays=14)
    assert m.sent==[bytes.fromhex(x) for x in ('ff2201','9f160001','9f0c07d0','ff0b01000200','9f1401','ff23')]
    assert m.witness()['engine_commands']==6 and m.witness()['busy_queues']>0
    assert m.witness()['host_packets']==1 and not m.witness()['bad_packets']
    cases.append({'name':'full_IN_ring_backpressure_preserves_OUT_offset_and_pending_responses','witness':m.witness()})
    m=Model(build);m.arm();m.create_task_from_actual_idle()
    echo511=b'ECHO'+bytes((n&255 for n in range(507)))
    echo512=b'ECHO'+bytes((n&255 for n in range(508)))
    m.run_task([echo511,echo512,bytes.fromhex('ff22')])
    assert m.sent==[echo511,b'ERNG',bytes.fromhex('ff2201')]
    assert m.witness()['host_packets']==3 and not m.witness()['error']
    cases.append({'name':'echo511_roundtrip_echo512_rejected_and_service_continues'})
    if m.meta.get('clear_no_tx_bd'):
        for status in (0x400,0x600):
            m=Model(build);m.arm();m.create_task_from_actual_idle();m.extra_dma_status=status
            m.run_task([echo512,b'STAT',bytes.fromhex('ff22')])
            assert m.sent[0]==b'ERNG' and m.sent[1][:4]==b'MCES' and m.sent[2]==bytes.fromhex('ff2201')
            assert m.witness()['dma_interrupt_status']&status==status
            assert m.witness()['dma_errors']==status&~0x403
            assert not m.get(0x400c2038)&0x400
            assert m.get(0x400c2038)&0x200==status&0x200
            assert any(a==0x400c2034 and v&0x400 for a,_,v,_ in m.writes)
            cases.append({'name':f'NO_TX_BD_W1C_{status:x}_preserves_bad_descriptor_evidence',
                          'witness':m.witness(),'hardware_starvation_resumption_modeled':False})
    m=Model(build);m.arm();m.create_task_from_actual_idle()
    m.run_task([b'DONE'])
    assert m.sent==[b'DONE'] and m.witness()['phase']==5
    assert m.witness()['stop_requested']==2 and m.get(0x40002800)==(0x50a5001f if m.hot or m.dma_reset else 0x4ea5001f)
    cases.append({'name':'DONE_ack_then_short_WDT_restart_register_sequence'})
    m=Model(build);m.arm(key=0);assert m.witness()['error']==1
    assert m.get(0x40002800)==0 and m.get(0x10005eb0)==0xbf004770
    cases.append({'name':'bad_key_restores_callback_no_writes_to_idle_WDT'})
    for name,address,value in [('idle_not_original',0x10005eb0,0x47704770),
                               ('heap_collision',0x1000b508,0x10032000),
                               ('sbrk_already_hooked',0x1000106c,0x10030101),
                               ('existing_watchdog',0x40002800,0xa50000)]:
        m=Model(build);m.put(address,value);m.arm();assert m.witness()['error']
        assert not any(0x400c0000<=a<0x400c3000 for a,_,_,_ in m.writes)
        cases.append({'name':name+'_rejects_before_USB_mode_change'})
    result={'offline_only':True,'passed':True,'cases':cases,
            'payload_sha256':json.loads((build/'manifest.json').read_text())['sha256'],
            'limitations':['DMA packets are modeled, not real USB transfers',
              'Actual RTOS create/heap/port-frame code runs; scheduling and delay blocking are modeled',
              'WDT register code runs; oscillator and reset are not emulated',
              'No Windows driver binding, real user input, or power-cycle proof']}
    (build/'emulation-result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
