#!/usr/bin/env python3
"""Compile and test portable C modules. No USB access or input injection."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
CORE=ROOT/'firmware/rtl8710bu-wifi-hid'
MCE=ROOT/'firmware/rtl8710bu-usb-hid/mce'

def run(command):subprocess.run([str(v)for v in command],check=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mbedtls',required=True,type=Path)
    a=p.parse_args();crypto=a.mbedtls.resolve()
    for name in ('aes.c','sha256.c','platform_util.c'):
        if not(crypto/'library'/name).is_file():raise SystemExit('Mbed TLS source missing: '+name)
    build=CORE/'build-host';build.mkdir(exist_ok=True)
    flags=['-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-Wno-unused-parameter',
           '-I'+str(CORE/'include'),'-I'+str(crypto/'include'),'-DMBEDTLS_CONFIG_FILE="crypto_config.h"']
    sources=[CORE/'src/control.c',CORE/'src/provision.c',*[crypto/'library'/n for n in ('aes.c','sha256.c','platform_util.c')]]
    run(['cc',*flags,'-fPIC','-shared','-fsanitize=undefined',*sources,CORE/'tests/test_api.c','-o',build/'libcontrol.so'])
    run([sys.executable,CORE/'tests/test_control.py'])
    run(['cc',*flags,'-fno-omit-frame-pointer','-no-pie','-fsanitize=address,undefined',*sources,
         CORE/'tests/fuzz_control.c','-o',build/'fuzz_control'])
    run([build/'fuzz_control'])
    run([sys.executable,CORE/'tests/test_provision_v2.py'])
    includes=['-I'+str(MCE),'-I'+str(CORE/'include')]
    run(['cc','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-no-pie','-fsanitize=address,undefined',
         *includes,MCE/'test_mce_service.c',MCE/'mce_service.c',MCE/'mce_codec.c',CORE/'src/mce_input.c',
         '-o',build/'test_mce_service'])
    run([build/'test_mce_service'])
    vector=build/'neutral_vector.c'
    vector.write_text('#include <assert.h>\n#include "mce_codec.h"\nint main(void){assert(mce_keyboard_body2(0,0,0)==0x3e000000u);assert(mce_keyboard_body2(2,0,0)==0x05000002u);return 0;}\n')
    run(['cc','-std=c11','-Wall','-Wextra','-Werror',*includes,vector,MCE/'mce_codec.c','-o',build/'neutral_vector'])
    run([build/'neutral_vector'])
    run([sys.executable,MCE/'verify_codec.py','--host-only'])
    run(['cc','-std=gnu11','-O1','-g','-Wall','-Wextra','-Wno-unused-function',
         '-Wno-misleading-indentation','-Wno-unused-but-set-variable','-no-pie','-fsanitize=address,undefined',
         '-DMCE_NEUTRAL_RETRY=2','-DMCE_CROSS_CHANNEL_LOSS=1',*includes,CORE/'tests/test_mce_input.c',CORE/'src/mce_input.c',MCE/'mce_codec.c',
         '-o',build/'test_neutral_retry'])
    run([build/'test_neutral_retry'])
    report={'passed':True,'hardware_access':False,'input_sent':False,'tests':['C/Python encrypted protocol','20000 malformed inputs under ASan/UBSan','RWC2 lifecycle','serialized queue and release','Windows neutral-code vectors','original Linux parser and decoder','1249 adapter and independent-channel neutral-loss cases']}
    report_dir=ROOT/'artifacts/tests';report_dir.mkdir(parents=True,exist_ok=True)
    (report_dir/'portable-result.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
