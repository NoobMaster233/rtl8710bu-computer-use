#!/usr/bin/env python3
"""Compiled boot journal plus actual captured ROM PP/cache, modeled SPI only."""
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import zlib
from elftools.elf.elffile import ELFFile
from unicorn.arm_const import UC_ARM_REG_PRIMASK,UC_ARM_REG_XPSR

HERE=Path(__file__).resolve().parents[1];ROOT=HERE.parents[1];OUT=HERE/'build-device-boot-pages';OUT.mkdir(exist_ok=True)
path=ROOT/'firmware/rtl8710bu-boot/stage2/emulate_stage2.py'
spec=importlib.util.spec_from_file_location('boot_model',path);emu=importlib.util.module_from_spec(spec);spec.loader.exec_module(emu)
flags=['-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-mgeneral-regs-only','-Os','-g','-ffreestanding',
 '-fno-builtin','-ffunction-sections','-fdata-sections','-nostdlib','-I'+str(HERE/'include')]
sources=[HERE/'src'/n for n in ('device_boot_pages.c','device_boot_rom2.c','provision_v2.c')]+[HERE/'tests/boot_pages_arm_libc.c']
elf=OUT/'boot-pages-rom2.elf'
subprocess.run(['arm-none-eabi-gcc',*flags,'-Wl,--gc-sections','-T'+str(HERE/'tests/boot_pages_arm.ld'),*map(str,sources),'-lgcc','-o',str(elf)],check=True)
with elf.open('rb') as stream:
 e=ELFFile(stream);symbols={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
 loads=[(s['p_vaddr'],s.data())for s in e.iter_segments()if s['p_type']=='PT_LOAD' and s['p_filesz']]
(OUT/'boot-pages-rom2.asm').write_text(subprocess.check_output(['arm-none-eabi-objdump','-d',str(elf)],text=True))
cap=ROOT/'research/realtek-usb-wifi/live/20261210T051110647459Z-native-capture'
rom=(cap/'rom-00000000-00080000.private.bin').read_bytes();ram=(cap/'sram-10000000-10040000.private.bin').read_bytes()
flash=(ROOT/'research/realtek-usb-wifi/live/20261210T051358070028Z-native-capture/mapped-flash-prefix-00200000-pass1.private.bin').read_bytes()
art=ROOT/'research/realtek-usb-wifi/boot-storage/deep-pass/build/oneshot'
key=bytes(range(1,33));tag=bytes(range(16,32));ssid=b'offline-test';password=b'example-password'
blob=struct.pack('<4sIIBBH32s16s32s64s',b'RWC2',2,164,len(ssid),len(password),49152,key,tag,ssid,password)
blob+=struct.pack('<I',zlib.crc32(blob))
config=bytearray(b'\xff'*4096)
for n,b in enumerate(blob):config[n//12*256+n%12]=b
config[15*256:15*256+12]=b'RPC3'+struct.pack('<II',164,zlib.crc32(blob))

class Machine(emu.Machine):
 def __init__(self):
  data=bytearray(flash);data[0x1dd000:0x1de000]=config;data[0x1e0000:0x1ff000]=b'\xff'*0x1f000
  super().__init__(bytes(data),rom,ram,art,watchdog=0x56a500a0)
  self.initial=bytes(data);self.ignore=False
  for at,b in loads:self.uc.mem_write(at,b)
  self.uc.mem_write(symbols['__bss_start__'],bytes(symbols['__bss_end__']-symbols['__bss_start__']))
  self.uc.mem_write(0xe000ed00,struct.pack('<I',0x410fc241));self.uc.reg_write(UC_ARM_REG_XPSR,0x1000000)
 def memory_write(self,uc,access,address,size,value,data):
  if address==emu.SPIC+8 and value==1 and self.tx and self.tx[0]==2:
   tx=bytes(self.tx);self.tx.clear();assert self.wel and len(tx)==16
   at=int.from_bytes(tx[1:4],'big');assert 0x1e0000<=at<0x1ff000 and at%256==0
   before=bytes(uc.mem_read(emu.FLASH+at,256));assert before==b'\xff'*256
   self.spi_transactions.append({'opcode':2,'bytes':len(tx),'offset':hex(at)})
   self.programs.append({'offset':at,'requested':tx[4:].hex()})
   if not self.ignore:uc.mem_write(emu.FLASH+at,tx[4:])
   self.wel=False;self.regs[address]=value;return
  super().memory_write(uc,access,address,size,value,data)
 def begin(self):return self.call(symbols['rwk_device_boot_begin'],(0x1003b000,0x1003b100),max_instructions=5_000_000)

cases=[];entries=collections.Counter()
def add(name,m):
 cases.append({'case':name,'programs':m.programs,'PP_count':sum(t['opcode']==2 for t in m.spi_transactions)})
 entries.update(m.rom_entries)

m=Machine();assert m.begin()==0
r=struct.unpack('<IIIIQ16s',m.uc.mem_read(0x1003b100,40));assert r==(0x31504a42,31,496,0,1,tag)
assert len(m.programs)==1 and m.programs[0]['offset']==0x1e0000
assert m.flash()[:0x1e0000]==m.initial[:0x1e0000] and m.flash()[0x1e0100:]==m.initial[0x1e0100:]
assert m.uc.reg_read(UC_ARM_REG_PRIMASK)==0
assert m.begin()==0xfffffffc and len(m.programs)==1
add('actual_ROM_single12B_PP_full_scan_receipt_and_duplicate_refusal',m)

m=Machine();m.uc.mem_write(emu.FLASH+0x1e0003,b'\x7f');assert m.begin()==0
assert m.programs[0]['offset']==0x1e0100 and struct.unpack('<Q',m.uc.mem_read(0x1003b110,8))[0]==2
add('torn_page_consumed_before_next_actual_PP',m)

m=Machine();m.ignore=True;assert m.begin()==0xfffffffe and not any(m.uc.mem_read(0x1003b100,40))
assert len(m.programs)==1 and m.begin()==0xfffffffc
add('ignored_PP_no_receipt_no_retry',m)

for why,at,value in [('WDG_off',0x40002800,1),('ROM_fingerprint',0x8164,0),('wrong_CPU',0xe000ed00,0)]:
 m=Machine()
 if at==0x40002800:m.regs[at]=value
 else:m.put32(at,value)
 assert m.begin()==0xfffffffe and not m.programs;add(why+'_refuses_write',m)

for at in (0x3000,0x5004,0x1dd000,0x1dff00,0x1e0004,0x1ff000):
 m=Machine();m.uc.mem_write(0x1003b200,b'BPJ1'+struct.pack('<II',1,0))
 assert m.call(symbols['rwk_rom2_boot_program12'],(0,at,0x1003b200))==0xffffffff and not m.programs
 add('out_of_journal_or_unaligned_'+hex(at),m)

m=Machine();m.uc.mem_write(emu.FLASH+0x1e0100,b'\0');assert m.begin()==0xffffffff and not m.programs
add('journal_hole_fail_closed',m)
record={'passed':True,'case_count':len(cases),'cases':cases,'actual_ROM_entries':dict(entries),
 'elf_sha256':hashlib.sha256(elf.read_bytes()).hexdigest(),'ROM_sha256':hashlib.sha256(rom).hexdigest(),
 'physical_NVM_write_tested':False,'SPI_and_cache_completion_explicitly_modeled':True,
 'live_allocation_approved':False,'PP_bytes':12,'PP_per_page':1,'runtime_erase_supported':False}
(OUT/'rom2-model.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps({k:v for k,v in record.items()if k not in ('cases','actual_ROM_entries')},indent=2))
