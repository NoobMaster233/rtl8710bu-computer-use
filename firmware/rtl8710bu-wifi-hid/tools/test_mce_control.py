#!/usr/bin/env python3
"""Build/test offline authenticated MCE coordinator. Never accesses USB."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parents[1]
CODEC=HERE.parent/'rtl8710bu-usb-hid/mce'
CRYPTO=Path('/opt/realtek/mbedtls-2.28.10')
OUT=HERE/'build-mce-control';OUT.mkdir(exist_ok=True)
sources=[HERE/'src/control.c',HERE/'src/mce_control.c',HERE/'src/mce_input.c',
         CODEC/'mce_service.c',CODEC/'mce_codec.c',
         CRYPTO/'library/aes.c',CRYPTO/'library/sha256.c',CRYPTO/'library/platform_util.c',
         HERE/'tests/mce_control_test_api.c']
includes=['-I'+str(HERE/'include'),'-I'+str(CODEC),'-I'+str(CRYPTO/'include'),
          '-DMBEDTLS_CONFIG_FILE="crypto_config.h"']
subprocess.run(['cc','-std=gnu11','-O1','-g','-Wall','-Wextra','-Wno-unused-function',
    '-Wno-misleading-indentation','-Wno-unused-but-set-variable','-fPIC','-shared',
    '-fsanitize=undefined',*includes,*(str(p)for p in sources),
    '-o',str(OUT/'libintegration.so')],check=True)
tests=subprocess.run([sys.executable,str(HERE/'tests/test_mce_control.py')],
                     text=True,capture_output=True)
(OUT/'tests.log').write_text(tests.stdout+tests.stderr)
print(tests.stdout+tests.stderr,end='')
tests.check_returncode()
obj=OUT/'mce_control.arm.o'
subprocess.run(['arm-none-eabi-gcc','-std=c11','-Os','-ffreestanding',
    '-fno-builtin','-fstack-usage','-Wall','-Wextra','-Werror',
    '-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-mgeneral-regs-only',
    *includes,'-c',str(HERE/'src/mce_control.c'),'-o',str(obj)],check=True)
record={'passed':True,'test_groups':13,'failed_reinit_argument_variants':4,'sanitizer':'undefined',
        'scope':'Authenticated frame -> actual C queue/codec -> original Linux parser/decoder; model input sink',
        'hardware_access':False,'radio_tested':False,'usb_transport_tested':False,
        'windows_kernel_tested':False,'production_nonce_connected':False,
        'single_serialized_owner_required':True,
        'arm_size':subprocess.check_output(['arm-none-eabi-size',str(obj)],text=True),
        'arm_local_stack_usage':(OUT/'mce_control.arm.su').read_text(),
    'sources':{str(p.relative_to(HERE.parent))if p.is_relative_to(HERE.parent)else str(p):
                   hashlib.sha256(p.read_bytes()).hexdigest()for p in sources+[HERE/'include/mce_control.h']}}
(OUT/'verification.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps(record,indent=2))
