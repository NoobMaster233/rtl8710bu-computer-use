#!/usr/bin/env python3
"""Actual captured RTOS queues + compiled wrapper. No hardware or scheduler."""
from pathlib import Path
import collections,hashlib,importlib.util,json,subprocess
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];OUT=HERE/'mailbox-offline'
spec=importlib.util.spec_from_file_location('oem_audit',ROOT/'research/realtek-usb-wifi/boot-storage/deep-pass/audit_native_services.py')
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_BASEPRI
flags=['arm-none-eabi-gcc','-Os','-ffreestanding','-fno-builtin','-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-mgeneral-regs-only','-ffunction-sections','-fdata-sections','-I'+str(HERE),'-I'+str(ROOT/'firmware/rtl8710bu-wifi-hid/include')]
fixture=OUT/'mailbox_oem_fixture.arm.o'
subprocess.run([*flags,'-c',str(HERE/'mailbox_oem_fixture.c'),'-o',str(fixture)],check=True)
elf=OUT/'mailbox_oem_fixture.elf'
objects=[OUT/(n+'.arm.o')for n in ('mce_mailbox','mce_mailbox_oem','mce_service','mce_codec','mce_input')]
subprocess.run([*flags,'-nostdlib','-Wl,--gc-sections','-T'+str(HERE/'mailbox_oem_fixture.ld'),str(fixture),*(str(p)for p in objects),'-lgcc','-o',str(elf)],check=True)
binary=OUT/'mailbox_oem_fixture.bin';subprocess.run(['arm-none-eabi-objcopy','-O','binary',str(elf),str(binary)],check=True)
symbols={}
for line in subprocess.check_output(['arm-none-eabi-nm','-n',str(elf)],text=True).splitlines():
 p=line.split()
 if len(p)==3:symbols[p[2]]=int(p[0],16)
m=audit.machine();m.uc.mem_write(0x10034000,binary.read_bytes());m.uc.mem_write(symbols['__bss_start__'],bytes(symbols['__bss_end__']-symbols['__bss_start__']))
m.put32(0x1000b07c,0);m.put32(0x1000b73c,0);m.put32(0x1000b5fc,1);m.uc.reg_write(UC_ARM_REG_BASEPRI,0)
owner=m.get32(0x1000b724)
# Another captured real TCB identified by its timer-service name at offset52.
ram=audit.RAM;timer=ram.find(b'Tmr Svc\0');assert timer>=52
producer=0x10000000+timer-52
assert producer!=owner
entries=collections.Counter();peripheral_writes=[]
api={v[0]&~1:k for k,v in audit.RTOS.items()}
def code(uc,pc,size,user):
 if pc in api:entries[api[pc]]+=1
def write(uc,access,address,size,value,user):
 if 0x40000000<=address<0x40100000:peripheral_writes.append((hex(address),hex(value)))
m.uc.hook_add(UC_HOOK_CODE,code);m.uc.hook_add(UC_HOOK_MEM_WRITE,write)
checks=[]
def check(name,value):assert value,name;checks.append(name)
def call(name,*args,network=False):
 m.put32(0x1000b724,producer if network else owner)
 return m.call(symbols['fixture_'+name],args)
def metric(n):return call('metric',n)
def signed(x):return x if x<0x80000000 else x-0x100000000
free=m.get32(0x1000b4d8)
check('init actual queues',call('init')==0)
heap=free-m.get32(0x1000b4d8);check('actual heap cost664',heap==664)
check('foreign task denied',signed(call('poll',1000,network=True))==-1)
check('enable is pending in network',call('submit',3,1100,0,network=True)==1 and metric(1)==0)
call('poll',1000);check('owner enables after session check',metric(1)==1)
check('network gets actual result',call('take',network=True)==0 and metric(7)==0)
check('expired admitted request',call('submit',2,1001,0,network=True)==1)
before=metric(5);call('poll',1001);call('take',network=True)
check('deadline prevents actual apply',signed(metric(7))==-110 and metric(5)==before)
check('wrong nonce admitted but never applied',call('submit',1,1100,1,network=True)==1)
call('poll',1000);call('take',network=True);check('owner rejects wrong nonce',signed(metric(7))==-125 and metric(5)==before)
check('rpc request copies88 bytes',call('submit',4,1100,0,network=True)==1)
call('poll',1000);call('take',network=True)
check('actual result queue copies88 bytes',metric(8)==88 and bytes(m.uc.mem_read(metric(13),88))==bytes(n^0xa5 for n in range(88)))
check('rpc executes once',metric(6)==1)
check('two ordinary request credits',call('submit',2,1100,0,network=True)==1 and call('submit',2,1100,0,network=True)==1)
check('ordinary saturated',signed(call('submit',2,1100,0,network=True))==-16)
check('independent release accepted while full',call('release',network=True)==1)
for _ in range(20):call('poll',1000)
check('release completes without result consumer',call('safety_status',network=True)==0 and metric(12)==0 and metric(1)==0)
check('old requests canceled once',call('take',network=True)==0 and signed(metric(7))==-125 and call('take',network=True)==0 and signed(metric(7))==-125)
check('owner closes actual queues',call('close')==0)
check('actual allocator fully restored',m.get32(0x1000b4d8)==free)
check('critical nesting and mask restored',m.get32(0x1000b07c)==0 and m.uc.reg_read(UC_ARM_REG_BASEPRI)==0)
check('no device peripheral Flash or PHY write',not peripheral_writes and not m.programs and not m.spi_transactions)
record={'passed':True,'checks':checks,'actual_oem_entries':dict(entries),'heap_bytes':heap,
 'rom_sha256':hashlib.sha256(audit.ROM).hexdigest(),'app_sha256':audit.RTOS and json.loads((ROOT/'research/realtek-usb-wifi/boot-storage/deep-pass/oem-rtos-api.json').read_text())['factory_app_payload_sha256'],
 'fixture_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'fixture':'Echo RPC only; actual RWK1 control/crypto verified separately by native tests',
 'scope':'Actual queue/create/delete/heap5/critical/current-task code; context changes modeled, no preemption/ISR wake or hardware USB',
 'hardware_access':False,'peripheral_writes':peripheral_writes}
(OUT/'oem-queue-emulation.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps({'passed':True,'checks':len(checks),'actual_heap_bytes':heap,'entries':dict(entries)},indent=2))
