#!/usr/bin/env python3
"""Offline C adapter, original Linux parser/decoder, ASan/UBSan, ARM audit."""
import hashlib
import json
from pathlib import Path
import subprocess
import argparse

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--neutral-retry',action='store_true')
parser.add_argument('--channel-neutral',action='store_true')
args=parser.parse_args()
extra=['-DMCE_NEUTRAL_RETRY=2','-DMCE_CROSS_CHANNEL_LOSS=1'] if args.channel_neutral else ['-DMCE_NEUTRAL_RETRY=1'] if args.neutral_retry else []

HERE=Path(__file__).resolve().parents[1]
CODEC=HERE.parent/'rtl8710bu-usb-hid/mce'
BUILD=HERE/('build-mce-input-channel' if args.channel_neutral else 'build-mce-input-retry' if args.neutral_retry else 'build-mce-input')
BUILD.mkdir(exist_ok=True)
assert (CODEC/'build-offline/linux_oracle.c').is_file(), 'Run the codec verifier to prepare pinned Linux source extraction'
binary=BUILD/'test_mce_input'
subprocess.run(['cc',*extra,'-std=gnu11','-O1','-g','-Wall','-Wextra','-Wno-unused-function',
    '-Wno-misleading-indentation','-Wno-unused-but-set-variable','-fsanitize=address,undefined',
    '-fno-omit-frame-pointer','-no-pie','-I',str(HERE/'include'),'-I',str(CODEC),
    str(HERE/'tests/test_mce_input.c'),str(HERE/'src/mce_input.c'),str(CODEC/'mce_codec.c'),
    '-o',str(binary)],check=True)
result=json.loads(subprocess.check_output([str(binary)],text=True))
obj=BUILD/'mce_input.arm.o'
subprocess.run(['arm-none-eabi-gcc',*extra,'-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-mgeneral-regs-only',
    '-Os','-ffreestanding','-fno-builtin','-Wall','-Wextra','-Werror','-I',str(HERE/'include'),'-I',str(CODEC),
    '-c',str(HERE/'src/mce_input.c'),'-o',str(obj)],check=True)
symbols=subprocess.check_output(['arm-none-eabi-nm','-u',str(obj)],text=True)
assert set(symbols.split())<={'U','mce_mcir2_keyboard2','mce_mcir2_mouse'},symbols
result.update(source_sha256={str(p.relative_to(HERE.parent)):hashlib.sha256(p.read_bytes()).hexdigest()
    for p in (HERE/'include/mce_input.h',HERE/'src/mce_input.c',CODEC/'mce_codec.c',CODEC/'build-offline/linux_oracle.c')},
    arm_size=subprocess.check_output(['arm-none-eabi-size',str(obj)],text=True).strip(),
    arm_object_sha256=hashlib.sha256(obj.read_bytes()).hexdigest(),
    actual_usb_tested=False,windows_kernel_tested=False,
    limitation='Portable adapter only; a real serialized USB queue and scheduler polling must be connected before device use.')
(BUILD/'verification.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
