#!/usr/bin/env python3
"""Compile portable queue+real business adapter under ASan/UBSan; no USB."""
from pathlib import Path
import hashlib,json,subprocess
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
BUSINESS=ROOT/'firmware/rtl8710bu-wifi-hid'
OUT=HERE/'service-offline';OUT.mkdir(exist_ok=True)
sources=[HERE/'test_mce_service.c',HERE/'mce_service.c',HERE/'mce_codec.c',BUSINESS/'src/mce_input.c']
includes=['-I'+str(HERE),'-I'+str(BUSINESS/'include')]
cmd=['cc','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-fno-omit-frame-pointer','-no-pie',*includes,*(str(p)for p in sources),'-o',str(OUT/'test_mce_service')]
subprocess.run(cmd,check=True)
run=subprocess.run([str(OUT/'test_mce_service')],check=True,text=True,capture_output=True)
arm=['arm-none-eabi-gcc','-std=c11','-Os','-Wall','-Wextra','-Werror','-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-mgeneral-regs-only','-ffunction-sections','-fdata-sections','-fno-builtin','-fstack-usage',*includes,'-c',str(HERE/'mce_service.c'),'-o',str(OUT/'mce_service.arm.o')]
subprocess.run(arm,check=True)
size=subprocess.run(['arm-none-eabi-size',str(OUT/'mce_service.arm.o')],check=True,text=True,capture_output=True).stdout
undefined=subprocess.run(['arm-none-eabi-nm','-u',str(OUT/'mce_service.arm.o')],check=True,text=True,capture_output=True).stdout
layout=OUT/'layout.c';layout.write_text('#include "mce_service.h"\nunsigned char mce_service_state_bytes[sizeof(mce_service)];\n')
subprocess.run([*arm[:-4],'-c',str(layout),'-o',str(OUT/'layout.arm.o')],check=True)
state_symbol=subprocess.run(['arm-none-eabi-nm','-S',str(OUT/'layout.arm.o')],check=True,text=True,capture_output=True).stdout
state_bytes=int(next(line.split()[1]for line in state_symbol.splitlines()if line.endswith(' mce_service_state_bytes')),16)
stack=(OUT/'mce_service.arm.su').read_text()
files=sources+[HERE/'mce_service.h',BUSINESS/'include/mce_input.h']
record={'passed':True,'hardware_access':False,'usb_transport_tested':False,'network_tested':False,
        'scenarios':9,'ring_wrap_reports':256,'sanitizers':['address','undefined'],'test_output':run.stdout,
        'arm_size':size,'arm_state_bytes':state_bytes,'arm_local_stack_usage':stack,'arm_undefined':undefined,
        'sources':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()for p in files}}
(OUT/'verification.json').write_text(json.dumps(record,indent=2)+'\n')
print(run.stdout,end='');print(size,end='');print(undefined,end='')
