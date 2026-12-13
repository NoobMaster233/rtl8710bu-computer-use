#!/usr/bin/env python3
"""Cross-build SDK integration and audit ROM imports. NO upload or flash route.

The legacy SDK ROM1 mapping does not match this card's UMC ROM2. The reference
ELF is useful for exact dependency inventory and is explicitly noninstallable.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

ROOT=Path(__file__).resolve().parents[1]
SDK=Path('/opt/realtek/RTL0B_SDK')
CRYPTO=Path('/opt/realtek/mbedtls-2.28.10')
BUILD=ROOT/'build-sdk';CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'


def memory_inventory(path):
    data=path.read_bytes();header=struct.unpack_from('<16sHHIIIIIHHHHHH',data)
    sections=[struct.unpack_from('<IIIIIIIIII',data,header[6]+i*header[11])
              for i in range(header[12])]
    table=sections[header[13]];names=data[table[4]:table[4]+table[5]]
    rows=[]
    for section in sections:
        if not section[2]&2 or not section[5]:continue
        name=names[section[0]:names.index(b'\0',section[0])].decode()
        rows.append({'name':name,'address':hex(section[3]),'size':section[5],
                     'region':'RAM' if 0x10000000<=section[3]<0x10040000 else 'XIP',
                     'nobits':section[1]==8})
    return {'allocated_sections':rows,
            'ram_allocated_bytes':sum(row['size'] for row in rows if row['region']=='RAM'),
            'xip_allocated_bytes':sum(row['size'] for row in rows if row['region']=='XIP'),
            'caveat':'Reference link includes a 102401-byte reserved heap; actual ROM2 globals and available RAM need a separate ABI/layout check.'}


def main():
    CONFIG.mkdir(parents=True,exist_ok=True);OBJECTS.mkdir(parents=True,exist_ok=True)
    for p in (SDK/'project/inc').iterdir():
        if p.is_file():shutil.copy2(p,CONFIG/p.name)
    opts=CONFIG/'platform_opts.h';text=opts.read_text()
    disabled=['SUPPORT_LOG_SERVICE','CONFIG_SSL_CLIENT','CONFIG_WEBSERVER','CONFIG_OTA_UPDATE',
              'CONFIG_BSD_TCP','CONFIG_INCLUDE_SIMPLE_CONFIG','CONFIG_DYNAMIC_TICKLESS']
    for name in disabled:text=re.sub(r'(#define\s+'+name+r'\s+)1\b',r'\g<1>0',text)
    opts.write_text(text)
    autoconf=CONFIG/'platform_autoconf.h';text=autoconf.read_text()
    text=re.sub(r'(#define\s+CONFIG_SOC_PS_MODULE\s+)1\b',r'\g<1>0',text)
    text+='\n#define CONFIG_WITHOUT_MONITOR 1\n';autoconf.write_text(text)
    (CONFIG/'build_info.h').write_text('#define UTS_VERSION "RWK reference only"\n#define RTL8195AFW_COMPILE_TIME "reference"\n#define RTL8195AFW_COMPILE_DATE "20261210"\n#define RTL8195AFW_COMPILE_BY "local-build"\n#define RTL8195AFW_COMPILE_HOST "local"\n#define RTL8195AFW_COMPILE_DOMAIN ""\n#define RTL195AFW_COMPILER "arm-none-eabi-gcc"\n')
    lines=subprocess.check_output(['make','-s','-f',str(ROOT/'sdk_sources.mk'),'list'],text=True).splitlines()
    sources=[Path(s[4:]) for s in lines if s.startswith('SRC ')]
    sources=[p for p in sources if p.name not in ['wsclient_tls.c','rtl8710b_ota.c','uart_adapter.c']]
    includes=[Path(s[4:]) for s in lines if s.startswith('INC ') and s[4:].startswith('/')]
    includes=[ROOT/'include',CONFIG,*includes,CRYPTO/'include']
    flags=['-mcpu=cortex-m4','-mthumb','-mfloat-abi=hard','-mfpu=fpv4-sp-d16','-Os','-g',
           '-std=gnu99','-fcommon','-ffunction-sections','-fdata-sections','-fno-short-enums',
           '-fsigned-char','-DCONFIG_PLATFORM_8711B','-DF_CPU=125000000L',
           '-Wno-pointer-sign','-Wno-incompatible-pointer-types','-Wno-int-conversion',
           '-Wno-implicit-function-declaration','-Wno-deprecated-declarations']
    flags+=['-I'+str(i) for i in includes]
    own=[ROOT/'src/sdk_network.c',ROOT/'src/main_reference.c']
    sources+=own
    def compile_one(pair):
        index,p=pair;obj=OBJECTS/f'{index:03d}-{p.stem}.o'
        args=['arm-none-eabi-gcc',*flags,'-c',str(p),'-o',str(obj)]
        r=subprocess.run(args,capture_output=True,text=True)
        (BUILD/f'compile-{index:03d}.log').write_text(r.stdout+r.stderr)
        return {'source':str(p),'object':str(obj),'exit':r.returncode,'stderr':r.stderr[-2000:]}
    with ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(compile_one,enumerate(sources)))
    (BUILD/'compile-results.json').write_text(json.dumps(results,indent=2)+'\n')
    failed=[r for r in results if r['exit']]
    if failed:
        print(json.dumps(failed[:8],indent=2));return 1
    lib=SDK/'component/soc/realtek/8711b/misc/bsp/lib/common/GCC'
    script=lib/'rlx8711B-symbol-v02-img2_xip1.ld'
    elf=BUILD/'REFERENCE_ROM1_DO_NOT_FLASH.elf'
    objects=[r['object'] for r in results]
    core=ROOT/'build-arm/librwk-control.a'
    args=['arm-none-eabi-gcc',*flags,'--specs=nano.specs','-nostartfiles',
          '-Wl,--gc-sections','-Wl,--cref','-Wl,--emit-relocs','-Wl,--entry=Reset_Handler',
          '-Wl,--no-enum-size-warning','-Wl,--no-wchar-size-warning',
          '-Wl,-wrap,malloc','-Wl,-wrap,free','-Wl,-wrap,realloc',
          '-Wl,-Map='+str(BUILD/'reference.map'),'-L'+str(lib),
          '-T'+str(script),*objects,str(core),'-Wl,--start-group',
          '-l_platform','-l_wlan','-l_wps','-l_dct','-l_rtlstd',
          '-lm','-lc','-lnosys','-lgcc','-Wl,--end-group','-o',str(elf)]
    r=subprocess.run(args,capture_output=True,text=True,cwd=lib)
    (BUILD/'link.log').write_text(r.stdout+r.stderr)
    if r.returncode:print(r.stderr[-6500:]);return 1
    nm=subprocess.check_output(['arm-none-eabi-nm','-n',str(elf)],text=True)
    (BUILD/'symbols.txt').write_text(nm)
    # GNU ld's cross-reference table includes references in discarded input
    # sections. Retained relocation records identify imports in the linked
    # allocated sections, so dead peripheral APIs do not inflate the inventory.
    relocations=subprocess.check_output(['arm-none-eabi-readelf','--relocs','-W',str(elf)],text=True)
    (BUILD/'relocations.txt').write_text(relocations)
    retained=set()
    allocated=False
    for line in relocations.splitlines():
        if line.startswith('Relocation section '):
            allocated=bool(re.search(r"'\.rel\.(ram_|xip_)",line))
        elif allocated:
            match=re.match(r'\s*[0-9a-f]+\s+[0-9a-f]+\s+R_ARM_\w+\s+[0-9a-f]+\s+(\w+)',line)
            if match:retained.add(match.group(1))
    sdk_names={n:int(a,16) for n,a in re.findall(r'(\w+)\s*=\s*(0x[0-9a-fA-F]+)',(lib/'export-rom_symbol_v01.txt').read_text())}
    symbols=[{'name':n,'sdk_rom1_address':hex(a)} for n,a in sdk_names.items()
             if a<0x80000 and n in retained]
    info={'installable':False,'reason':'SDK ROM1 imports and generic Flash layout do not match actual UMC ROM2 card',
          'elf':str(elf),'sha256':hashlib.sha256(elf.read_bytes()).hexdigest(),
          'rom_imports':symbols,'compiled_sources':len(results),
          'live_usb_access':False,'flash_write':False,'memory':memory_inventory(elf),
          'rom_code_import_count':sum(int(s['sdk_rom1_address'],16)&1 for s in symbols),
          'rom_data_import_count':sum(not(int(s['sdk_rom1_address'],16)&1) for s in symbols),
          'size':subprocess.check_output(['arm-none-eabi-size',str(elf)],text=True)}
    assertion=ROOT.parents[1]/'research/realtek-usb-wifi/wifi-build/assertion-rom-map.json'
    if assertion.exists():
        candidates=json.loads(assertion.read_text())
        names={row['symbol'] for row in candidates.get('symbols',[])}
        # Keep string-based localization separate from verified callable entry points.
        info['assertion_named_candidates']=[s for s in symbols if s['name'] in names]
        info['unresolved_imports']=[s for s in symbols if s['name'] not in names]
        info['named_candidate_count']=len(info['assertion_named_candidates'])
        info['unresolved_count']=len(info['unresolved_imports'])
        info['verified_rom2_imports']=0
        info['candidate_caveat']='Assertion xrefs locate bodies; some prologue candidates omit preceding instructions. These are not a replacement linker map.'
    (BUILD/'rom-import-audit.json').write_text(json.dumps(info,indent=2)+'\n')
    print(json.dumps({k:v for k,v in info.items() if k not in
                     ('rom_imports','assertion_named_candidates','unresolved_imports')},indent=2))
    print('ROM imports:',len(symbols))
    return 0


if __name__=='__main__':raise SystemExit(main())
