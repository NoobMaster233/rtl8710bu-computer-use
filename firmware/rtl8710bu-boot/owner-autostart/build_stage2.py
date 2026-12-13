#!/usr/bin/env python3
"""Offline owner-autostart wrapper. No USB access or installer exists here."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import zlib
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
MCE=ROOT/'firmware/rtl8710bu-usb-hid/mce'
ORIGINAL='e363a99c0aa58af3d3bb58b9271886a0e615e6e4d69dee894b9b8d2bd0077f37'
def sha(data):return hashlib.sha256(data).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=MCE/'runtime-v15-owner-autostart')
    p.add_argument('--output',type=Path,default=HERE/'build-offline');a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=True);out=a.output.resolve()
    flash=(ROOT/'research/realtek-usb-wifi/live/20261210T051358070028Z-native-capture/mapped-flash-prefix-00200000-pass1.private.bin').read_bytes()
    if sha(flash)!=ORIGINAL:raise RuntimeError('Actual original2MiB backup required')
    meta=json.loads((a.parent/'manifest.json').read_text());parent=(a.parent/'runtime_probe.bin').read_bytes()
    if not meta.get('autostart_owner') or not(meta['variant']in(15,16,17,18)or(meta['variant']==19 and meta.get('sie64_wake_probe'))or(meta['variant']in(20,21,22) and meta.get('sie64_wake_probe')and meta.get('neutral_release_marker')and(meta['variant']<21 or meta.get('neutral_delivery_retries'))and(meta['variant']!=22 or meta.get('neutral_retry_per_channel')))) or len(parent)!=0x8000 or sha(parent)!=meta['sha256']:
        raise RuntimeError('Exact separate autonomous owner parent required')
    app=flash[0x8040:0xe510]
    constants={'OEM_APP_CRC32':zlib.crc32(app),'PARENT_CRC32':zlib.crc32(parent),
        'PARENT_SBRK':int(meta['symbols']['mce_probe_sbrk'],0)|1,'PARENT_BOOTSTRAP':int(meta['autostart']['entry'],0)}
    (out/'parent-image.h').write_text(''.join('#define '+name+' '+hex(value)+'u\n'for name,value in constants.items()))
    flags=['-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft','-mgeneral-regs-only','-Os','-ffreestanding','-fno-builtin',
        '-fno-strict-aliasing','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections',
        '-Wall','-Wextra','-Werror','-fstack-usage','-I'+str(out),'-I'+str(MCE)]
    if meta.get('cold_heap_owner'):flags+=['-DMCE_BOOT_SCHEMA_VERSION='+str(meta.get('boot_state_version',2)),'-DOWNER_BOOT_CANONICAL_SELECTOR=1']
    objects=[]
    for source in (HERE/'stage2.c',MCE/'runtime_boot_state.c',HERE.parent/'resident-migration/entry.S'):
        obj=out/(source.stem+'.o');subprocess.run(['arm-none-eabi-gcc',*flags,'-c',str(source),'-o',str(obj)],check=True);objects.append(obj)
    elf=out/'stage2.elf'
    subprocess.run(['arm-none-eabi-gcc',*flags,'-nostdlib','-Wl,--gc-sections','-Wl,--build-id=none',
        '-Wl,-Map='+str(out/'stage2.map'),'-T',str(HERE.parent/'resident-migration/stage2.ld'),*map(str,objects),'-o',str(elf)],check=True)
    if subprocess.check_output(['arm-none-eabi-nm','-u',str(elf)],text=True).strip():raise RuntimeError('Unexpected undefined Boot symbols')
    nm=subprocess.check_output(['arm-none-eabi-nm','-n',str(elf)],text=True)
    symbols={line.split()[-1]:int(line.split()[0],16)for line in nm.splitlines()if len(line.split())==3}
    (out/'symbols.json').write_text(json.dumps({n:hex(v)for n,v in symbols.items()},indent=2)+'\n')
    (out/'stage2.asm').write_text(subprocess.check_output(['arm-none-eabi-objdump','-d','-s',str(elf)],text=True))
    payload=out/'ram-payload.bin'
    subprocess.run(['arm-none-eabi-objcopy','-j','.loader','-j','.resident','-O','binary',str(elf),str(payload)],check=True)
    data=payload.read_bytes()
    def header(n,address):return b'81958711'+struct.pack('<II',n,address)+b'\xff'*16
    candidate=header(0,0x08002020)+header(len(data),0x10005000)+data
    if len(candidate)>0x1000:raise RuntimeError('Autostart wrapper does not fit existing allocation')
    candidate+=b'\xff'*(0x1000-len(candidate));(out/'candidate-sector-00002000.bin').write_bytes(candidate)
    result={'offline_only':True,'hardware_tested':False,'candidate_sha256':sha(candidate),'ram_payload_bytes':len(data),
        'parent_sha256':sha(parent),'parent_entry':meta['autostart']['entry'],'original_app_sha256':sha(app),
        'constants':{n:hex(v)for n,v in constants.items()},'wrapper_RAM':['0x10030000','0x10032000'],
        'witness':hex(symbols['owner_boot_witness']),'retained_SRAM_state':['0x10031f80','0x10031fa0'],
        'proposed_NVM_parent':['0x1c0000','0x1c8000'],'proposed_candidate':['0x2000','0x3000'],
        'activation_proposal':{'pointer_unchanged':'0x08002000','selector':'80 to00(original), thenFE00(candidate); single bits, never erase metadata sector' if meta.get('sie64_wake_probe') else 'FC toF8 once; never erase metadata sector'},
        'no_runtime_NVM_write_in_wrapper':True,'no_legacy_unary_counters':True,'SRAM_state_is_not_nonce_receipt':True,
        'parent_enumeration_guard':meta.get('enumeration_guard',False),
        'boot_state_version':meta.get('boot_state_version',1),'canonical_odd_selector':meta.get('cold_heap_owner',False),
        'ram_patches':[{'address':'0x10005090','before':'0x1000afc9','after':meta['autostart']['entry']},
            {'address':'0x10006580','before':'0x100064c5','after':hex(constants['PARENT_SBRK'])}],
        'remaining':['Actual Boot/new-task/USB power instruction models','Repeated long-run reconnect acceptance',
            'Allocation/source/backup and commit-last installer review','Software reset autonomous enumeration and recovery','User physical cold test']}
    (out/'review-manifest.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result[k]for k in('candidate_sha256','ram_payload_bytes','parent_sha256','parent_entry')},indent=2))
if __name__=='__main__':main()
