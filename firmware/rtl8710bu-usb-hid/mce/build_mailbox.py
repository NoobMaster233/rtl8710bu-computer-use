#!/usr/bin/env python3
"""Offline native integration + ARM RAM/stack audit. Never imports USB."""
from pathlib import Path
import hashlib,json,subprocess,sys
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
BUSINESS=ROOT/'firmware/rtl8710bu-wifi-hid';CRYPTO=Path('/opt/realtek/mbedtls-2.28.10')
OUT=HERE/'mailbox-offline';OUT.mkdir(exist_ok=True)
sources=[HERE/'mce_mailbox.c',HERE/'mce_mailbox_control.c',HERE/'mce_service.c',HERE/'mce_codec.c',
         BUSINESS/'src/mce_input.c',BUSINESS/'src/mce_control.c',BUSINESS/'src/control.c',
         CRYPTO/'library/aes.c',CRYPTO/'library/sha256.c',CRYPTO/'library/platform_util.c']
includes=['-I'+str(HERE),'-I'+str(BUSINESS/'include'),'-I'+str(CRYPTO/'include'),'-DMBEDTLS_CONFIG_FILE="crypto_config.h"']
subprocess.run(['cc','-std=gnu11','-O1','-g','-Wall','-Wextra','-Wno-unused-function','-Wno-misleading-indentation',
 '-Wno-unused-but-set-variable','-fPIC','-shared','-fsanitize=undefined',*includes,
 *(str(p)for p in sources),str(HERE/'mailbox_test_api.c'),'-o',str(OUT/'libmailbox.so')],check=True)
run=subprocess.run([sys.executable,str(HERE/'test_mailbox.py')],text=True,capture_output=True)
(OUT/'tests.log').write_text(run.stdout+run.stderr);print(run.stdout+run.stderr,end='');run.check_returncode()
flags=['arm-none-eabi-gcc','-std=c11','-Os','-ffreestanding','-fno-builtin','-fstack-usage','-ffunction-sections','-fdata-sections',
 '-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-mgeneral-regs-only',*includes]
objects=[]
for path in sources+[HERE/'mce_mailbox_oem.c']:
 obj=OUT/(path.stem+'.arm.o');subprocess.run([*flags,'-c',str(path),'-o',str(obj)],check=True);objects.append(obj)
layout=OUT/'layout.c';layout.write_text('#include "mce_mailbox.h"\n#include "mce_control.h"\n'
 'unsigned char mailbox_size[sizeof(mce_mailbox)];\nunsigned char request_size[sizeof(mce_mailbox_request)];\n'
 'unsigned char result_size[sizeof(mce_mailbox_result)];\nunsigned char service_size[sizeof(mce_service)];\n'
 'unsigned char control_size[sizeof(rwk_mce_control)];\n'
 'struct bd {unsigned word,address;};\n'
 'struct final_mutable {mce_service service;rwk_mce_control control;mce_mailbox mailbox;'
 'struct bd txbd[2] __attribute__((aligned(64)));struct bd rxbd[2] __attribute__((aligned(64)));'
 'unsigned char tx[2][512] __attribute__((aligned(64)));unsigned char rx[2][512] __attribute__((aligned(64)));'
 'unsigned stack[1024] __attribute__((aligned(8)));};\n'
 'unsigned char final_mutable_size[sizeof(struct final_mutable)];\n')
subprocess.run([*flags,'-c',str(layout),'-o',str(OUT/'layout.arm.o')],check=True)
nm=subprocess.check_output(['arm-none-eabi-nm','-S',str(OUT/'layout.arm.o')],text=True)
sizes={line.split()[-1]:int(line.split()[1],16)for line in nm.splitlines()if '_size' in line}
align=lambda n:(n+7)&~7
heap=2*align(76+8)+align(2*sizes['request_size']+1+8)+align(2*sizes['result_size']+1+8)
record={'passed':True,'test_groups':15,'sanitizers':['undefined'],'hardware_access':False,
 'scope':'Modeled RTOS producer/owner contexts; actual C RWK1 control/crypto/service and original Linux parser/decoder; no real preemption',
 'queue_depth':2,'arm_layout':sizes,'oem_queue_heap_bytes_expected':heap,
 'oem_allocator_evidence':'actual Create605D requests76B object and depth*item+1 buffer; OEM heap5 header8/align8',
 'arm_objects':{obj.name:subprocess.check_output(['arm-none-eabi-size',str(obj)],text=True)for obj in objects},
 'arm_stack_usage':{p.name:p.read_text()for p in OUT.glob('*.su')},
 'sources':{str(p):hashlib.sha256(p.read_bytes()).hexdigest()for p in sources+[HERE/'mce_mailbox.h',HERE/'mce_mailbox_oem.c',HERE/'mailbox_test_api.c',
 HERE/'mce_service.h',HERE/'mce_codec.h',BUSINESS/'include/mce_control.h',BUSINESS/'include/mce_input.h',BUSINESS/'include/control.h']}}
(OUT/'verification.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps({'arm_layout':sizes,'oem_queue_heap_bytes_expected':heap},indent=2))
