#!/usr/bin/env python3
"""Run only offline builds/tests and retain an evidence record; no device I/O."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
EVIDENCE=ROOT.parents[1]/'research/realtek-usb-wifi/wifi-build'


def main():
    EVIDENCE.mkdir(parents=True,exist_ok=True)
    steps=[('portable-build',[sys.executable,str(ROOT/'tools/build.py')]),
           ('protocol-tests',[sys.executable,str(ROOT/'tests/test_control.py')]),
           ('sdk-reference-build',[sys.executable,str(ROOT/'tools/build_sdk.py')])]
    results=[]
    for name,command in steps:
        result=subprocess.run(command,capture_output=True,text=True)
        log=EVIDENCE/(name+'.log');log.write_text(result.stdout+result.stderr)
        results.append({'step':name,'exit_code':result.returncode,'log':str(log)})
        print(name+': '+('passed' if not result.returncode else 'FAILED'),flush=True)
        if result.returncode:break
    sources=[]
    for directory in ('src','include','tools','tests'):
        for path in sorted((ROOT/directory).glob('*')):
            if path.is_file():sources.append({'path':str(path.relative_to(ROOT)),
                                             'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    audit=ROOT/'build-sdk/rom-import-audit.json'
    result={'time_utc':datetime.now(timezone.utc).isoformat(),
            'all_steps_passed':len(results)==len(steps) and all(not r['exit_code'] for r in results),
            'steps':results,'source_hashes':sources,
            'python':sys.version.split()[0],
            'python_cryptography':subprocess.check_output([sys.executable,'-c',
                    'import cryptography;print(cryptography.__version__)'],text=True).strip(),
            'compiler':subprocess.check_output(['arm-none-eabi-gcc','-dumpfullversion'],text=True).strip(),
            'newlib_package':subprocess.check_output(['dpkg-query','-W','-f=${Version}',
                    'libnewlib-arm-none-eabi'],text=True),
            'live_usb_access':False,'radio_connection_tested':False,
            'hid_enumeration_tested':False,'firmware_installed':False,
            'rom2_abi_verified':False,'cold_start_tested':False,
            'installable':False}
    if audit.exists():result['reference_elf_sha256']=json.loads(audit.read_text())['sha256']
    (EVIDENCE/'verification.json').write_text(json.dumps(result,indent=2)+'\n')
    return 0 if result['all_steps_passed'] else 1


if __name__=='__main__':
    raise SystemExit(main())
