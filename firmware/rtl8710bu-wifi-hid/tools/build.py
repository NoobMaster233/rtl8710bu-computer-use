#!/usr/bin/env python3
"""Build the portable command core for host and Cortex-M4F; never flash."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SDK_DEFAULT = Path('/opt/realtek/RTL0B_SDK')
CRYPTO_DEFAULT = Path('/opt/realtek/mbedtls-2.28.10')


def run(argv):
    subprocess.run([str(a) for a in argv],check=True)


def build(sdk, crypto=CRYPTO_DEFAULT, sanitize=True):
    includes = ['-I'+str(ROOT/'include'),'-I'+str(crypto/'include'),
                '-DMBEDTLS_CONFIG_FILE="crypto_config.h"']
    sources = [ROOT/'src/control.c',ROOT/'src/provision.c',
               crypto/'library/aes.c',crypto/'library/sha256.c',crypto/'library/platform_util.c']
    host = ROOT/'build-host';arm = ROOT/'build-arm'
    host.mkdir(exist_ok=True);arm.mkdir(exist_ok=True)
    common = ['-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-parameter',
              '-ffunction-sections','-fdata-sections',*includes]
    run(['gcc',*common,'-O1','-g','-fPIC','-shared','-fsanitize=undefined',
         *sources,ROOT/'tests/test_api.c','-o',host/'libcontrol.so'])
    # A fixed executable mapping avoids intermittent ASan startup crashes in
    # this container's PIE/ASLR address space. The shared ctypes library keeps
    # PIC and UBSan; the firmware build is unaffected by this host-only flag.
    run(['gcc',*common,'-O1','-g','-fno-omit-frame-pointer','-no-pie',
         '-fsanitize=address,undefined',*sources,ROOT/'tests/fuzz_control.c',
         '-o',host/'fuzz_control'])
    armflags=['-mcpu=cortex-m4','-mthumb','-mfloat-abi=hard','-mfpu=fpv4-sp-d16','-Os','-g']
    objects=[]
    for source in sources:
        obj=arm/(source.stem+'.o');run(['arm-none-eabi-gcc',*common,*armflags,'-c',source,'-o',obj]);objects.append(obj)
    run(['arm-none-eabi-ar','rcs',arm/'librwk-control.a',*objects])
    if sanitize:run([host/'fuzz_control'])
    files=[host/'libcontrol.so',host/'fuzz_control',arm/'librwk-control.a']
    manifest={'sdk':str(sdk),'sdk_commit':subprocess.check_output(['git','-C',str(sdk),'rev-parse','HEAD'],text=True).strip(),
              'crypto':str(crypto),'crypto_commit':subprocess.check_output(['git','-C',str(crypto),'rev-parse','HEAD'],text=True).strip(),
              'artifacts':[{'path':str(p.relative_to(ROOT)),'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in files],
              'target':'Cortex-M4F hard-float command-core static library',
              'live_usb':False,'firmware_installed':False,
              'complete_radio_firmware':False,
              'limits':['USB HID backend not implemented in this module','ROM2 SDK import compatibility requires independent reconciliation','Device secure-random backend must be verified before accepting network sessions']}
    (ROOT/'build-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(manifest,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--sdk',type=Path,default=SDK_DEFAULT)
    p.add_argument('--crypto',type=Path,default=CRYPTO_DEFAULT)
    args=p.parse_args();build(args.sdk,args.crypto)
