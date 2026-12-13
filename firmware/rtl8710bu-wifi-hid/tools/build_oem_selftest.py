#!/usr/bin/env python3
"""Build a RAM-only task/ROM-fingerprint/MAC check. Never accesses a device."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
PROJECT=ROOT.parents[1]
BUILD=ROOT/'build-oem-selftest'
EVIDENCE=PROJECT/'research/realtek-usb-wifi/wifi-build/deep-pass'


def main():
    global BUILD
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--no-mac',action='store_true',help='Do not touch clock-gated WLAN MMIO; write record version2 and leave both MAC arrays zero')
    args=parser.parse_args()
    if args.no_mac:BUILD=ROOT/'build-oem-selftest-no-mac'
    BUILD.mkdir(exist_ok=True)
    rom=(PROJECT/'research/realtek-usb-wifi/live/20261210T051110647459Z-native-capture/rom-00000000-00080000.private.bin').read_bytes()
    semantics=json.loads((EVIDENCE/'rom2-wifi-semantics.json').read_text())
    rows=[row for row in semantics['tests'] if row['passed']]
    lines=['typedef struct { uint32_t entry;uint8_t bytes[16]; } rom_signature;',
           'static const rom_signature rwk_rom_signatures[]={']
    for row in rows:
        address=int(row['rom2_candidate'],16)&~1
        lines.append(' {0x%x,{%s}},'%(address,','.join('0x%02x'%value for value in rom[address:address+16])))
    lines.append('};');(BUILD/'rom2_selftest_signatures.h').write_text('\n'.join(lines)+'\n')
    linker=BUILD/'selftest.ld'
    linker.write_text('''ENTRY(rwk_oem_wifi_selftest_start)
MEMORY { WORK (rwx) : ORIGIN = 0x10020000, LENGTH = 0x2000 }
SECTIONS {
 .text : { *(.text*) *(.rodata*) } >WORK
 .data : { *(.data*) } >WORK
 .bss (NOLOAD): { *(.bss*) *(COMMON) } >WORK
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) }
}
''')
    elf=BUILD/'OEM_WIFI_FOUNDATION_RAM_ONLY.elf';binary=BUILD/'OEM_WIFI_FOUNDATION_RAM_ONLY.bin'
    subprocess.run(['arm-none-eabi-gcc',*(['-DRWK_SELFTEST_NO_MAC=1'] if args.no_mac else []),'-std=gnu99','-Os','-g','-mcpu=cortex-m4','-mthumb',
        '-mfloat-abi=hard','-mfpu=fpv4-sp-d16','-ffreestanding','-fno-builtin',
        '-fno-if-conversion','-fno-if-conversion2','-ffunction-sections','-fdata-sections',
        '-nostdlib','-I'+str(BUILD),'-T'+str(linker),'-Wl,--gc-sections',
        '-Wl,-Map='+str(BUILD/'selftest.map'),str(ROOT/'src/oem_wifi_selftest.c'),'-o',str(elf)],check=True)
    subprocess.run(['arm-none-eabi-objcopy','-O','binary',str(elf),str(binary)],check=True)
    nm=subprocess.check_output(['arm-none-eabi-nm','-n','-S',str(elf)],text=True)
    (BUILD/'symbols.txt').write_text(nm)
    symbols={parts[-1]:int(parts[0],16) for line in nm.splitlines() if len(parts:=line.split())>=3}
    manifest={'ram_base':'0x10020000','ram_end':hex(0x10020000+binary.stat().st_size),
        'bytes':binary.stat().st_size,'sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
        'entry':hex(symbols['rwk_oem_wifi_selftest_start']|1),'worker':hex(symbols['worker']|1),
        'record':hex(symbols['rwk_oem_wifi_selftest']),'record_bytes':244,
        'rom_fingerprint_count':len(rows),'executes_only_hardware_verified_pure_entries':['0x15081','0x18141','0x15961','0x13add'],
        'native_task_create':'0x10007a45','native_delay':'0x10007f91',
        'native_dynamic_stack_bytes':2048,'native_tcb_bytes':72,
        'live_usb_access':False,'flash_write':False,'radio_start':False,
        'mac_mmio_read':not args.no_mac,'record_version':2 if args.no_mac else 1,
        'prerequisites':['Foreground execution, IPSR=0','Formally bound original sbrk <=0x10020000; verify break <=limit',
                         'Original heap chain and immutable native code match known capture','Parent owns device and WDT recovery'],
        'caveat':'Fingerprints verify ROM byte identity only; they do not establish full ABI or radio operation.'}
    (BUILD/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(manifest,indent=2))


if __name__=='__main__':main()
