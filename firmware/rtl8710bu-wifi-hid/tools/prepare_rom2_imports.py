#!/usr/bin/env python3
"""Emit only evidence-backed actual ROM2 imports; never copy ROM1 fallbacks."""
import hashlib
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
PROJECT=ROOT.parents[1]
RESEARCH=PROJECT/'research/realtek-usb-wifi'
CAPTURE=RESEARCH/'live/20261210T051110647459Z-native-capture'
ROM_SHA='68abaad1f7aca564facb80a64ee064740eefc47b3df8f8b55a85130b70e2d7bc'


def prepare(config,native_symbols):
    ledger=json.loads((RESEARCH/'wifi-build/deep-pass/plugin-rom2-coverage.json').read_text())
    if ledger['sample_mapped_count']!=ledger['retained_rom_import_count']:
        raise RuntimeError('Actual ROM2 coverage remains unresolved; no reference addresses allowed')
    rom=(CAPTURE/'rom-00000000-00080000.private.bin').read_bytes()
    ram=(CAPTURE/'sram-10000000-10040000.private.bin').read_bytes()
    if hashlib.sha256(rom).hexdigest()!=ROM_SHA:raise RuntimeError('Actual ROM2 capture hash changed')
    symbols={};rows=[]
    for row in ledger['imports']:
        is_data='data_address' in row
        address=int(row['data_address'] if is_data else row['thumb_entry'],16)
        if bool(address&1)==is_data:raise RuntimeError('Data/Thumb address-kind mismatch: '+row['name'])
        symbols[row['name']]=address
        start=address if is_data else address&~1;length=row.get('data_bytes',16)
        data=rom[start:start+length]
        if len(data)!=length:raise RuntimeError('Import outside captured ROM')
        rows.append({'symbol':row['name'],'address':hex(address),'kind':'data' if is_data else 'thumb_function',
                     'fingerprint_address':hex(start),'bytes':length,'sha256':hashlib.sha256(data).hexdigest(),
                     'expected':data.hex(),'evidence':row['evidence']})
    shared=json.loads((RESEARCH/'wifi-build/deep-pass/plugin-shared-rom-ram.json').read_text())
    for row in shared['imports']:symbols[row['name']]=int(row['address'],16)
    for name,pointer in native_symbols.items():
        address=int(pointer,16);start=address&~1
        data=ram[start-0x10000000:start-0x10000000+16]
        if len(data)!=16:raise RuntimeError('Native service outside captured app')
        rows.append({'symbol':name,'address':hex(address),'kind':'native_oem_thumb',
                     'fingerprint_address':hex(start),'bytes':16,'sha256':hashlib.sha256(data).hexdigest(),
                     'expected':data.hex(),'evidence':'research/realtek-usb-wifi/boot-storage/deep-pass/oem-rtos-api.json'})
    linker=config/'rom2-only.ld'
    linker.write_text('/* Actual captured UMC/A-cut ROM2 ONLY. Missing symbols must fail link. */\n'+
                      '\n'.join(name+' = '+hex(address)+';' for name,address in sorted(symbols.items()))+'\n')
    # Array bytes are compared before any radio/IRQ library call. Byte identity
    # is a prerequisite, not a proof of every argument or hardware behavior.
    lines=['#include <stdint.h>',
           'int rwk_rom2_fingerprints_match(void) {',
           ' if(*(volatile const uint32_t *)0xe000ed00!=0x410fc241u)return 0;',
           ' if((*(volatile const uint32_t *)0xe000ed88&0x00f00000u)!=0x00f00000u)return 0;']
    seen=set()
    for i,row in enumerate(rows):
        key=(row['fingerprint_address'],row['expected'])
        if key in seen:continue
        seen.add(key)
        lines.extend([' { static const uint8_t expected_'+str(i)+'[]={'+','.join('0x'+row['expected'][j:j+2] for j in range(0,len(row['expected']),2))+'};',
                      ' volatile const uint8_t *p=(volatile const uint8_t *)'+row['fingerprint_address']+'u;',
                      ' unsigned i;for(i=0;i<sizeof(expected_'+str(i)+');i++)if(p[i]!=expected_'+str(i)+'[i])return 0; }'])
    lines.extend([' return 1;','}'])
    source=config/'rom2_gate.c';source.write_text('\n'.join(lines)+'\n')
    audit={'rom_sha256':ROM_SHA,'no_rom1_fallback':True,'rom_imports':len(ledger['imports']),
           'native_os_symbols':len(native_symbols),'shared_ram_symbols':shared['imports'],
           'fingerprints':rows,'live_usb_access':False,'radio_compatibility_verified':False}
    (config/'rom2-imports.json').write_text(json.dumps(audit,indent=2)+'\n')
    return source
