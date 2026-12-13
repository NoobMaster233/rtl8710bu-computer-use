#!/usr/bin/env python3
"""Generate an offline UMC firmware getter; this is not H2C compatibility proof."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT.parents[1]/'research/realtek-usb-wifi/sources/rtl8710bufw_UMC.bin'
GLOBAL=Path('/opt/realtek/firmware/rtl8710bufw_UMC.bin')
EXPECTED='ca3701b33c715136d818fd7fc95ef851c30f2fd9d5e265781094c7234fc7da01'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir',type=Path,default=ROOT/'build-scan/config')
    args=parser.parse_args()
    data=SOURCE.read_bytes();digest=hashlib.sha256(data).hexdigest()
    if digest!=EXPECTED:raise RuntimeError('Unexpected UMC image hash')
    signature=struct.unpack_from('<H',data)[0];code_size=struct.unpack_from('<H',data,12)[0]
    if signature!=0x10b2 or code_size!=len(data)-32:raise RuntimeError('Unexpected firmware header/length')
    GLOBAL.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(SOURCE,GLOBAL)
    build=args.output_dir;build.mkdir(parents=True,exist_ok=True)
    lines=['/* Public Realtek UMC v16.0 firmware; original bytes preserved. */',
           '#include <stdint.h>','extern void rwk_scan_unsupported_firmware(void);',
           'const uint8_t rwk_umc_8051_firmware[]={']
    lines+=[' '+','.join('0x%02x'%value for value in data[off:off+16])+',' for off in range(0,len(data),16)]
    lines+=['};',
      'void ODM_ReadFirmware_MP_8711B_FW_NIC(void *dm,uint8_t **firmware,uint32_t *length) {',
      ' (void)dm;*firmware=(uint8_t *)rwk_umc_8051_firmware;*length=sizeof(rwk_umc_8051_firmware);','}',
      'void ODM_ReadFirmware_MP_8711B_FW_WoWLAN(void *dm,uint8_t **firmware,uint32_t *length) {',
      ' (void)dm;(void)firmware;(void)length;rwk_scan_unsupported_firmware();','}',
      'void ODM_ReadFirmware_MP_8711B_FW_ROM(void) { rwk_scan_unsupported_firmware(); }']
    (build/'umc_firmware_getter.c').write_text('\n'.join(lines)+'\n')
    result={'sha256':digest,'bytes':len(data),'ram_code_bytes':code_size,'signature':hex(signature),
            'category':hex(data[2]),'version':struct.unpack_from('<H',data,4)[0],
            'global_component':str(GLOBAL),'original_sdk_iot_signature':'0x10b1','sdk_iot_category':'0x60',
            'header_mask_accepted':signature&0xfff0==0x10b0,'h2c_compatibility_verified':False,
            'lxdma_radio_behavior_verified':False,'live_usb_access':False,
            'source_url':'https://kernel.googlesource.com/pub/scm/linux/kernel/git/firmware/linux-firmware/+/4cc3eda6360f0daa31647de129a001e408602e97/rtlwifi/rtl8710bufw_UMC.bin',
            'unsupported_wowlan_and_rom_getters':'explicit abort; no substitute-success firmware'}
    (build/'umc-firmware-audit.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))


if __name__=='__main__':main()
