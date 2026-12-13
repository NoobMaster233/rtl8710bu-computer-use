#!/usr/bin/env python3
"""Export a flat review payload and a non-installing Flash allocation proposal."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from elftools.elf.elffile import ELFFile

ROOT=Path(__file__).resolve().parents[1];PROJECT=ROOT.parents[1]
BUILD=ROOT/'build-plugin-rom2-nic'
IMAGE=BUILD/'ACTUAL_ROM2_SCAN_REVIEW_DO_NOT_INSTALL.elf'
BASELINE=PROJECT/'research/realtek-usb-wifi/live/20261210T051358070028Z-native-capture/mapped-flash-prefix-00200000-pass1.private.bin'
HASH=lambda data:hashlib.sha256(data).hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir',type=Path,default=BUILD)
    parser.add_argument('--network',action='store_true')
    args=parser.parse_args()
    build=args.build_dir.resolve()
    image=build/('ACTUAL_ROM2_NETWORK_REVIEW_DO_NOT_INSTALL.elf' if args.network else IMAGE.name)
    with image.open('rb') as stream:
        e=ELFFile(stream);symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
        segments=[{'vma':hex(s['p_vaddr']),'lma':hex(s['p_paddr']),'file_bytes':s['p_filesz'],'memory_bytes':s['p_memsz'],
                   'sha256':HASH(s.data())} for s in e.iter_segments() if s['p_type']=='PT_LOAD']
        allocated=b''.join(s.data() for s in e.iter_segments() if s['p_type']=='PT_LOAD' and s['p_filesz'])
        actual_abs={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()
                    if s['st_shndx']=='SHN_ABS' and 0<s['st_value']<0x80000}
    imports=json.loads((build/'config/rom2-imports.json').read_text())
    expected={row['symbol']:int(row['address'],16) for row in imports['fingerprints'] if row['kind']!='native_oem_thumb'}
    assert set(actual_abs)<=set(expected),('Unreviewed absolute ROM symbols',set(actual_abs)-set(expected))
    assert all(actual_abs.get(name)==value for name,value in expected.items())
    with (PROJECT/'research/realtek-usb-wifi/wifi-build/deep-pass/HalHWImg8711B_FW.o').open('rb') as stream:
        old=ELFFile(stream);old_arrays={}
        for s in old.get_section_by_name('.symtab').iter_symbols():
            if s.name in ('Array_MP_8710B_FW_NIC_IoT','Array_MP_8711B_FW_WoWLAN'):
                section=old.get_section(s['st_shndx']);blob=section.data()[s['st_value']:s['st_value']+s['st_size']]
                old_arrays[s.name]={'bytes':len(blob),'sha256':HASH(blob),'allocated_prefix_matches':allocated.count(blob[:64])}
                assert not allocated.count(blob[:64])
    umc=(PROJECT/'research/realtek-usb-wifi/sources/rtl8710bufw_UMC.bin').read_bytes()
    assert allocated.count(umc)==1
    binary=image.with_suffix('.bin')
    subprocess.run(['arm-none-eabi-objcopy','-O','binary',str(image),str(binary)],check=True)
    blob=binary.read_bytes();start=min(int(s['lma'],16) for s in segments);end=max(int(s['lma'],16)+s['file_bytes'] for s in segments)
    assert start in (0x08100000,0x08140000,0x08180000) and len(blob)==end-start and len(blob)<=0x40000
    if start!=0x08100000:assert args.network
    offset=start-0x08000000
    baseline=BASELINE.read_bytes();assert len(baseline)==0x200000
    touched_end=(offset+len(blob)+4095)&~4095
    sectors=[{'offset':hex(at),'before_sha256':HASH(baseline[at:at+4096])}
             for at in range(offset,touched_end,4096)]
    health_name='rwk_network_health' if args.network else 'rwk_scan_health'
    entry_name='rwk_network_plugin_start' if args.network else 'rwk_scan_plugin_start'
    manifest={'review_only_not_installable':True,'elf_sha256':HASH(image.read_bytes()),'binary_sha256':HASH(blob),
              'binary_bytes':len(blob),'entry_thumb':hex(symbols[entry_name]|1),
              'entry_abi':'int(void), foreground only; 0 task-created, -1 IPSR, -2 create failure, -3 byte gate failure',
              'segments':segments,'rom2_imports':len(expected),'native_os_symbols':imports['native_os_symbols'],
              'all_absolute_ROM_symbols_match_actual_ROM2_evidence':True,'UMC_NIC_image_instances':1,
              'removed_SDK_firmware_arrays':old_arrays,'work_RAM':['0x10020000',hex(symbols['__plugin_bss_end'])],
              'sbrk_required_ceiling':'0x10020000','primary_task_stack_bytes':4096 if args.network else 6144,'primary_task_native_TCB_bytes':72,
              'health_address':hex(symbols[health_name]),
              'scan_health_address':None if args.network else hex(symbols[health_name]),
              'factory_stress_modes_fail_stop':[0xfb,0xfa,0xf5,0xf4] if 'rwk_factory_guard' in symbols else [],
              'factory_guard_record':hex(symbols['rwk_factory_guard']) if 'rwk_factory_guard' in symbols else None,
              'configuration':'Private RAM RWC2 only; no Flash address assigned' if args.network else 'No configuration/association',
              'installer_exists':False,'radio_hardware_tested':False,'physical_cold_boot_tested':False,
              'notes':['This is an addon for the captured OEM scheduler. It is not an Image1/Image2 replacement.',
                       'Retains OEM USB; no custom USB/HID backend enabled by this scan payload.',
                       'Native OS objects/task stacks use OEM heap; Wi-Fi library data has a separate32KiB heap.',
                       'Power mode0 only; H2C source contracts are locally tested, receiver/DMA remain unproven.']}
    (build/'review-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    plan={'review_only_no_flash_operations':True,'proposed_region':[hex(offset),hex(offset+0x40000)],
          'XIP_virtual_base':hex(start),'payload_end':hex(offset+len(blob)),
          'sector_end_exclusive':hex(touched_end),'sector_count':len(sectors),
          'region_is_erased_or_unused':False,'region_currently_contains_original_driver_ISO':True,
          'ISO_extent_impact':'Separate boot-worker audit required; original driver files in this occupied region will be damaged if overwritten.',
          'original_baseline_file':str(BASELINE.relative_to(PROJECT)),'original_baseline_sha256':HASH(baseline),
          'before_sector_hashes_are_baseline_only_current_state_must_be_read_and_confirmed':sectors,
          'preserve_unconditionally':[['0x000000','0x002000'],['0x002000','0x008000'],
                                      ['0x008000','0x010000'],['0x010000','0x011000'],['0x1ff000','0x200000']],
          'activation_metadata_writes':[],'activation_requires_parent_review':True,
          'write_sequence_for_parent_review':['Verify current card and complete current2MiB recovery image.',
            'Leave startup/OTA state unchanged while writing isolated occupied-ISO payload sectors.',
            'Read back every payload byte and verify binary SHA before preparing any trial activation.',
            'Activate only a bounded foreground trial with watchdog, sbrk20000 and immutable OEM USB path.',
            'Retain original startup selection on any load/hash/entry failure.'],
          'strong_gates':['Actual H2C8051 acceptance, LxDMA/radio power-up and native heap budget',
                          'Finite watchdog-based warm trial and original USB recovery',
                          'User physical cold-start test deferred until home']}
    (build/'flash-region-review.json').write_text(json.dumps(plan,indent=2)+'\n')
    print(json.dumps({k:v for k,v in manifest.items() if k not in ('segments','removed_SDK_firmware_arrays','notes')},indent=2))


if __name__=='__main__':main()
