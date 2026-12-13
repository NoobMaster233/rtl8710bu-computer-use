#!/usr/bin/env python3
"""Build the reviewed attach/reset thunk; no target access."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path
HERE=Path(__file__).resolve().parent


def build(output,name,reset):
    elf=output/(name+'.elf');binary=output/(name+'.bin')
    cmd=['arm-none-eabi-gcc','-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-Os','-ffreestanding','-fno-builtin',
         '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-nostdlib','-Wall','-Wextra','-Werror',
         '-Wl,--build-id=none','-T',str(HERE/'attach_thunk.ld'),str(HERE/'attach_thunk.c'),'-o',str(elf)]
    if reset:cmd.insert(1,'-DRESET_ONLY=1')
    subprocess.run(cmd,check=True);subprocess.run(['arm-none-eabi-objcopy','-O','binary',str(elf),str(binary)],check=True)
    asm=subprocess.run(['arm-none-eabi-objdump','-d','-s',str(elf)],check=True,capture_output=True,text=True).stdout
    (output/(name+'.asm')).write_text(asm)
    symbols={}
    for line in subprocess.run(['arm-none-eabi-nm','-n',str(elf)],check=True,capture_output=True,text=True).stdout.splitlines():
        parts=line.split()
        if len(parts)==3:symbols[parts[2]]=int(parts[0],16)
    payload=binary.read_bytes();assert len(payload)<=320
    return {'offline_only':True,'address':'0x10031ec0','bytes':len(payload),'entry':hex(symbols['attach_thunk']|1),
            'sha256':hashlib.sha256(payload).hexdigest(),'witness':hex(symbols['attach_witness']),'witness_bytes':32,
            'file':name+'.bin','operation':'0x5332a002' if reset else '0x5332a001',
            'attach_target':'0x10030001','original_irq':'0x1000aced','restores_original_before_call':True,
            'return_value_emitted_to_host_data':True,'nvm_write':False}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    report={'attach':build(a.output,'attach_thunk',False),'reset':build(a.output,'reset_thunk',True)}
    (a.output/'manifest.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))


if __name__=='__main__':main()
