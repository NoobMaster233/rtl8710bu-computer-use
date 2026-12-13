#!/usr/bin/env python3
"""Build/test the isolated nonce module, never invokes SDK or USB."""
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
CRYPTO=Path('/opt/realtek/mbedtls-2.28.10')
OUT=ROOT/'build-nonce-offline'


def run(*args):
    result=subprocess.run([str(x)for x in args],capture_output=True,text=True)
    if result.returncode:raise RuntimeError(result.stdout+result.stderr)
    return result.stdout


def main():
    OUT.mkdir(exist_ok=True)
    flags=['-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-I'+str(ROOT/'include'),
           '-I'+str(CRYPTO/'include'),'-DMBEDTLS_CONFIG_FILE="crypto_config.h"']
    host=['gcc',*flags,'-O1','-g','-fPIC','-fsanitize=undefined']
    run(*host,'-Drwk_hmac=rwk_test_real_hmac','-c',ROOT/'src/control.c','-o',OUT/'control-reference.o')
    run(*host,'-DRWK_NONCE_TEST_HOOKS','-shared',ROOT/'src/nonce_counter.c',ROOT/'tests/nonce_hmac_test_port.c',
        OUT/'control-reference.o',CRYPTO/'library/aes.c',CRYPTO/'library/sha256.c',CRYPTO/'library/platform_util.c',
        '-o',OUT/'libnonce-test.so')
    # Production object has no test reset/rewind hooks and no SDK dependency.
    run('arm-none-eabi-gcc',*flags,'-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-Os','-ffreestanding',
        '-c',ROOT/'src/nonce_counter.c','-o',OUT/'nonce-counter-production.o')
    symbols=run('arm-none-eabi-nm',OUT/'nonce-counter-production.o')
    assert 'rwk_nonce_test_'not in symbols and 'rwk_secure_random'not in symbols
    assert '__atomic_'not in symbols and '__sync_'not in symbols
    (OUT/'nonce-counter-production.asm').write_text(run('arm-none-eabi-objdump','-dr',OUT/'nonce-counter-production.o'))
    print(run(str(ROOT.parents[1]/'.venv/bin/python'),ROOT/'tests/test_nonce_counter.py'))
    report=json.loads((OUT/'test-result.json').read_text())
    report['production_object_sha256']=hashlib.sha256((OUT/'nonce-counter-production.o').read_bytes()).hexdigest()
    report['production_has_reset_or_secure_random_override']=False
    report['production_requires_atomic_runtime_helper']=False
    (OUT/'test-result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))


if __name__=='__main__':main()
