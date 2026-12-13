#!/usr/bin/env python3
"""Build a reduced Wi-Fi scan reference and inventory retained ROM imports.

Never installs an image. Unknown ROM addresses remain ROM1 reference values.
"""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

from build_sdk import memory_inventory
from prepare_rom2_imports import prepare as prepare_rom2_imports

ROOT=Path(__file__).resolve().parents[1]
SDK=Path('/opt/realtek/RTL0B_SDK')
CRYPTO=Path('/opt/realtek/mbedtls-2.28.10')
BUILD=ROOT/'build-scan';CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'


def main():
    global BUILD,CONFIG,OBJECTS
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plugin',action='store_true',help='Use the OEM RTOS; unresolved native imports must still link-fail')
    parser.add_argument('--rom2',action='store_true',help='Strict actual UMC ROM2 imports; requires --plugin and complete evidence ledger')
    parser.add_argument('--nic-h2c',action='store_true',help='Replace IoT mailbox/power commands with reviewed UMC NIC contracts')
    parser.add_argument('--network',action='store_true',help='Separate RWC2 association/DHCP/RWK UDP candidate')
    parser.add_argument('--factory-guard',action='store_true',help='Explicitly reject destructive factory stress modes; preserve normal DM')
    parser.add_argument('--network-bank-b',action='store_true',help='Separate safe network candidate at08140000, preserving the frozen scan bank')
    parser.add_argument('--active-sta-h2c',action='store_true',help='Separate always-active STA review: PHYDM RSSI5 and no unused AOAC constructor')
    parser.add_argument('--owner-rpc',action='store_true',help='Separate bankC08180000 network producer for the OEM USB owner; no local control object')
    args=parser.parse_args();plugin=args.plugin
    if args.rom2 and not plugin:parser.error('--rom2 requires --plugin')
    if args.nic_h2c and not args.rom2:parser.error('--nic-h2c requires --rom2')
    if args.network and not (plugin and args.rom2 and args.nic_h2c):parser.error('--network requires --plugin --rom2 --nic-h2c')
    if args.factory_guard and not args.nic_h2c:parser.error('--factory-guard requires --nic-h2c')
    if args.network_bank_b and not (args.network and args.factory_guard):parser.error('--network-bank-b requires --network --factory-guard')
    if args.active_sta_h2c and not (args.network_bank_b and args.nic_h2c):parser.error('--active-sta-h2c requires --network-bank-b --nic-h2c')
    if args.owner_rpc and not args.active_sta_h2c:parser.error('--owner-rpc requires --active-sta-h2c')
    if plugin:BUILD=ROOT/'build-plugin';CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'
    if args.rom2:BUILD=ROOT/'build-plugin-rom2';CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'
    if args.nic_h2c:BUILD=ROOT/'build-plugin-rom2-nic';CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'
    if args.network:BUILD=ROOT/'build-plugin-rom2-network';CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'
    if args.factory_guard:
        BUILD=ROOT/('build-plugin-rom2-network-safe' if args.network else 'build-plugin-rom2-scan-safe')
        CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'
    if args.network_bank_b:
        BUILD=ROOT/'build-plugin-rom2-network-safe-bank-b';CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'
    if args.active_sta_h2c:
        BUILD=ROOT/'build-plugin-rom2-network-active-sta';CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'
    if args.owner_rpc:
        BUILD=ROOT/'build-plugin-rom2-network-owner';CONFIG=BUILD/'config';OBJECTS=BUILD/'obj'
    for path in (CONFIG,OBJECTS):path.mkdir(parents=True,exist_ok=True)
    for path in (SDK/'project/inc').iterdir():
        if path.is_file():shutil.copy2(path,CONFIG/path.name)
    opts=CONFIG/'platform_opts.h';text=opts.read_text()
    for name in ('SUPPORT_LOG_SERVICE','CONFIG_SSL_CLIENT','CONFIG_WEBSERVER','CONFIG_OTA_UPDATE',
                 'CONFIG_BSD_TCP','CONFIG_INCLUDE_SIMPLE_CONFIG','CONFIG_DYNAMIC_TICKLESS'):
        text=re.sub(r'(#define\s+'+name+r'\s+)1\b',r'\g<1>0',text)
    opts.write_text(text)
    autoconf=CONFIG/'platform_autoconf.h';text=autoconf.read_text()
    for name in ('CONFIG_SOC_PS_MODULE','CONFIG_DEBUG_ERR_MSG'):
        text=re.sub(r'(#define\s+'+name+r'\s+)1\b',r'\g<1>0',text)
    text+='\n#define CONFIG_WITHOUT_MONITOR 1\n';autoconf.write_text(text)
    if plugin:
        freertos=CONFIG/'FreeRTOSConfig.h';text=freertos.read_text()
        text=re.sub(r'(#define\s+configTOTAL_HEAP_SIZE\s+).*',r'\g<1>((size_t)32768)',text)
        text=re.sub(r'(#define\s+configUSE_TRACE_FACILITY\s+)1\b',r'\g<1>0',text)
        freertos.write_text(text)
    if args.network:
        lwip=CONFIG/'lwipopts.h';text=lwip.read_text()+'\n/* RWK UDP-only candidate overrides. */\n'
        for name,value in {'LWIP_TCP':0,'LWIP_DNS':0,'LWIP_IGMP':0,'MEMP_NUM_NETCONN':3,
                           'MEMP_NUM_UDP_PCB':3,'MEMP_NUM_NETBUF':4,'PBUF_POOL_SIZE':4,
                           'TCPIP_MBOX_SIZE':4,'TCPIP_THREAD_STACKSIZE':512,'ARP_TABLE_SIZE':4,
                           'DEFAULT_UDP_RECVMBOX_SIZE':2,'LWIP_SO_RCVBUF':1,'RECV_BUFSIZE_DEFAULT':176,
                           'IP_REASSEMBLY':0,'IP_FRAG':0}.items():
            text+='\n#undef '+name+'\n#define '+name+' '+str(value)+'\n'
        lwip.write_text(text)
    (CONFIG/'build_info.h').write_text('#define UTS_VERSION "scan-reference"\n#define RTL8195AFW_COMPILE_TIME "offline"\n#define RTL8195AFW_COMPILE_DATE "20261210"\n#define RTL8195AFW_COMPILE_BY "local"\n#define RTL8195AFW_COMPILE_HOST "local"\n#define RTL8195AFW_COMPILE_DOMAIN ""\n#define RTL195AFW_COMPILER "arm-none-eabi-gcc"\n')
    lines=subprocess.check_output(['make','-s','-f',str(ROOT/'sdk_sources.mk'),'list'],text=True).splitlines()
    sources=[Path(s[4:]) for s in lines if s.startswith('SRC ')]
    sources=[p for p in sources if p.name not in ('wsclient_tls.c','rtl8710b_ota.c','uart_adapter.c','startup.c')]
    if plugin:sources=[p for p in sources if p.name not in ('tasks.c','port.c','queue.c','timers.c','list.c','event_groups.c')]
    if args.network:
        api=next(p for p in sources if p.name=='api_lib.c');text=api.read_text()
        old='''err_t netconn_abort(struct netconn *conn)
{
  if (conn->acceptmbox != SYS_MBOX_NULL) {'''
        if old not in text:raise RuntimeError('UDP-only netconn patch context changed')
        text=text.replace(old,'''err_t netconn_abort(struct netconn *conn)
{
#if LWIP_TCP
  if (conn->acceptmbox != SYS_MBOX_NULL) {''')
        text=text.replace('''  return ERR_OK;
}
//Realtek add end''','''  return ERR_OK;
#else
  (void)conn;
  return ERR_VAL;
#endif
}
//Realtek add end''')
        patched=CONFIG/'api_lib_udp.c';patched.write_text(text)
        sources=[patched if p==api else p for p in sources]
        wifi=next(p for p in sources if p.name=='wifi_conf.c');text=wifi.read_text()
        if 'unsigned int max_ap_size = 64;' not in text:raise RuntimeError('Scan limit patch context changed')
        patched=CONFIG/'wifi_conf_small_scan.c';patched.write_text(text.replace('unsigned int max_ap_size = 64;','unsigned int max_ap_size = 16;'))
        sources=[patched if p==wifi else p for p in sources]
        dhcp=next(p for p in sources if p.name=='dhcp.c');text=dhcp.read_text()
        call='igmp_report_groups_leave(netif);'
        if call not in text:raise RuntimeError('DHCP IGMP guard context changed')
        text=text.replace(call,'\n#if LWIP_IGMP\n        '+call+'\n#endif\n')
        patched=CONFIG/'dhcp_udp.c';patched.write_text(text);sources=[patched if p==dhcp else p for p in sources]
        tcpip=next(p for p in sources if p.name=='tcpip.c');text=tcpip.read_text()
        # Remove the vendor's optional caller-priority boost. The actual OEM
        # kernel does not export these APIs; standard mailbox+counting-semaphore
        # synchronization retains a signal even if TCPIP runs before the wait.
        text=text.replace('    UBaseType_t prio = uxTaskPriorityGet(NULL);       // add to prevent switch to tcpip thread between mbox post and sem wait\n','')
        text=text.replace('    if((TCPIP_THREAD_PRIO + 1) > prio)\n      vTaskPrioritySet(NULL, TCPIP_THREAD_PRIO + 1);  // set priority higher than tcpip thread\n','')
        text=text.replace('    vTaskPrioritySet(NULL, prio);                     // restore to original priority\n','')
        if 'uxTaskPriorityGet(' in text or 'vTaskPrioritySet(' in text:raise RuntimeError('Priority-boost patch context changed')
        patched=CONFIG/'tcpip_no_priority_boost.c';patched.write_text(text);sources=[patched if p==tcpip else p for p in sources]
    includes=[Path(s[4:]) for s in lines if s.startswith('INC ') and s[4:].startswith('/')]
    # The dongle Image1 has six export-table words, not the SDK's five.
    heap=next(p for p in sources if p.name=='heap_5.c');text=heap.read_text()
    old='''xHeapRegions[ 0 ].xSizeInBytes = (uint32_t)((uint8_t*)0x10005000 - (uint8_t*)boot_export_symbol.boot_ram_end);
		xHeapRegions[ 0 ].pucStartAddress = (uint8_t*)boot_export_symbol.boot_ram_end;'''
    new='''{
            uint32_t boot_end=((const uint32_t *)&boot_export_symbol)[5];
            if(boot_end<0x10002100 || boot_end>0x10004f00)return NULL;
            if((uint32_t)ucHeap>=0x10030000)return NULL;
            boot_end=(boot_end+7)&~7u;
            xHeapRegions[0].pucStartAddress=(uint8_t *)boot_end;
            xHeapRegions[0].xSizeInBytes=0x10005000-boot_end;
        }'''
    if old not in text:raise RuntimeError('heap patch context changed')
    # The pvvx fork also extends region 1 to 0x10040000 while advertising
    # a separate 0x1003f000 region. Keep both the MSP and diagnostic/ROM
    # scratch area out of this validation target's allocator.
    text=text.replace('(uint8_t*)0x10040000 - (uint8_t*)ucHeap',
                      '(uint8_t*)0x10030000 - (uint8_t*)ucHeap')
    text=text.replace('{ (uint8_t*)0x1003f000, 0x1000}', '{ NULL, 0 }')
    text=text.replace(old,new)
    if plugin:
        begin=text.index('HeapRegion_t xHeapRegions[]',text.index('#elif (defined CONFIG_PLATFORM_8711B)'))
        end=text.index('};',begin)+2
        text=text[:begin]+'HeapRegion_t xHeapRegions[] = {{ucHeap,sizeof(ucHeap)},{NULL,0}};'+text[end:]
        begin=text.index('if(pxEnd == NULL)');end=text.index('/* The heap must be initialised',begin)
        text=text[:begin]+'if(pxEnd == NULL) { vPortDefineHeapRegions(xHeapRegions); }\n\n\t'+text[end:]
    patched=CONFIG/'heap_5_dongle.c';patched.write_text(text)
    sources=[patched if p==heap else p for p in sources]
    sources.extend(ROOT/'src'/name for name in ('sdk_scan_main.c','sdk_scan_startup.c','sdk_rom_port.c','sdk_wpa_port.c'))
    sources.extend(CRYPTO/'library'/name for name in ('aes.c','sha1.c','platform_util.c'))
    subprocess.run([sys.executable,str(ROOT/'tools/prepare_umc_firmware.py'),'--output-dir',str(CONFIG)],check=True,capture_output=True)
    sources.append(CONFIG/'umc_firmware_getter.c')
    if plugin:
        sources=[p for p in sources if p.name!='sdk_scan_startup.c']
        sources.append(ROOT/'src/sdk_scan_plugin.c')
        evidence=json.loads((ROOT.parents[1]/'research/realtek-usb-wifi/boot-storage/deep-pass/oem-rtos-api.json').read_text())
        native_symbols={name:row['thumb_entry'] for name,row in evidence['functions'].items()
                        if name not in ('pvPortMalloc','vPortFree')}
        if args.rom2:sources.append(prepare_rom2_imports(CONFIG,native_symbols))
    if args.nic_h2c:sources.append(ROOT/'src/sdk_nic_h2c.c')
    if args.factory_guard:sources.append(ROOT/'src/sdk_factory_guard.c')
    if args.network:
        sources=[p for p in sources if p.name not in ('sdk_scan_main.c','sdk_scan_plugin.c')]
        sources.extend(ROOT/'src'/name for name in ('sdk_network_v2.c','sdk_network_plugin.c','control.c',
            'provision.c','provision_v2.c','nonce_counter.c'))
        sources.append(CRYPTO/'library/sha256.c')
        if args.owner_rpc:
            sources=[p for p in sources if p.name not in ('sdk_network_v2.c','control.c','nonce_counter.c')]
            sources.append(ROOT/'src/sdk_network_owner.c')
    flags=['-mcpu=cortex-m4','-mthumb','-mfloat-abi=hard','-mfpu=fpv4-sp-d16','-Os','-g',
           '-std=gnu99','-fcommon','-ffunction-sections','-fdata-sections','-fno-short-enums',
           '-fno-if-conversion','-fno-if-conversion2','-fsigned-char','-DCONFIG_PLATFORM_8711B',
           '-DF_CPU=125000000L','-Wno-pointer-sign','-Wno-incompatible-pointer-types',
           '-Wno-int-conversion','-Wno-implicit-function-declaration','-Wno-deprecated-declarations']
    if args.rom2:flags.append('-DRWK_ACTUAL_ROM2_BUILD=1')
    if args.active_sta_h2c:flags.append('-DRWK_ACTIVE_STA_H2C=1')
    if args.network:flags+=['-DRWK_NETWORK_BUILD=1','-fstack-usage']
    flags+=['-I'+str(p) for p in [ROOT/'include',CONFIG,CRYPTO/'include',*includes]]
    def compile_one(pair):
        index,path=pair;obj=OBJECTS/f'{index:03d}-{path.stem}.o'
        crypto_config='network_crypto_config.h' if args.network else 'scan_crypto_config.h'
        extra=['-DMBEDTLS_CONFIG_FILE="'+crypto_config+'"'] if path.name in ('control.c','sdk_wpa_port.c','sdk_network_owner.c','aes.c','sha1.c','sha256.c','platform_util.c') else []
        result=subprocess.run(['arm-none-eabi-gcc',*flags,*extra,'-c',str(path),'-o',str(obj)],capture_output=True,text=True)
        (BUILD/f'compile-{index:03d}.log').write_text(result.stdout+result.stderr)
        return {'source':str(path),'object':str(obj),'exit':result.returncode,'error':result.stderr[-1600:]}
    with ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(compile_one,enumerate(sources)))
    (BUILD/'compile-results.json').write_text(json.dumps(results,indent=2)+'\n')
    failed=[row for row in results if row['exit']]
    if failed:print(json.dumps(failed,indent=2));return 1
    lib=SDK/'component/soc/realtek/8711b/misc/bsp/lib/common/GCC'
    port_objects=[row['object'] for row in results if Path(row['source']).name in ('sdk_rom_port.c','sdk_wpa_port.c')]
    port_symbols=set(re.findall(r'^([0-9a-f]+)\s+\w\s+(\w+)$',subprocess.check_output(['arm-none-eabi-nm','-g','--defined-only',*port_objects],text=True),re.M))
    port_names={name for address,name in port_symbols}
    exports=(lib/'export-rom_symbol_v01.txt').read_text()
    exports='\n'.join(line for line in exports.splitlines() if not any(re.match(r'\s*'+re.escape(name)+r'\s*=',line) for name in port_names))+'\n'
    (CONFIG/'scan-rom-reference.ld').write_text(exports)
    import_script=CONFIG/'rom2-only.ld' if args.rom2 else CONFIG/'scan-rom-reference.ld'
    script=(lib/'rlx8711B-symbol-v02-img2_xip1.ld').read_text().replace('INCLUDE "export-rom_symbol_v01.txt"','INCLUDE "'+str(CONFIG/'scan-rom-reference.ld')+'"')
    linker=CONFIG/'scan-reference.ld';linker.write_text(script)
    elf=BUILD/'ROM1_REFERENCE_SCAN_DO_NOT_FLASH.elf'
    entry='BOOT_Image2'
    if plugin:
        native=CONFIG/'native-rtos.ld'
        # All OS objects remain owned by the captured scheduler. Names are
        # resolved explicitly; missing services still fail the reference link.
        native.write_text('\n'.join('PROVIDE('+name+' = '+address+');'
            for name,address in native_symbols.items())+'\n')
        script='''ENTRY(rwk_scan_plugin_start)
INCLUDE "'''+str(import_script)+'"\nINCLUDE "'+str(native)+'''"
MEMORY {
 FLASH (rx) : ORIGIN = 0x08100000, LENGTH = 0x70000
 WORK (rwx) : ORIGIN = 0x10020000, LENGTH = 0x10000
}
SECTIONS {
 .xip_image2.text : { *(.text*) *(.rodata*) *(.xip_image2.text*) *(.ARM.extab*) *(.ARM.exidx*) } >FLASH
 .ram_image2.text : { __plugin_ramtext_start = .; *(.image2.ram.text*) *(.ram_image2.text*) __plugin_ramtext_end = .; } >WORK AT>FLASH
 __plugin_ramtext_load = LOADADDR(.ram_image2.text);
 .ram_image2.data : { __plugin_data_start = .; *(.data*) *(.ram_image2.data*) __plugin_data_end = .; } >WORK AT>FLASH
 __plugin_data_load = LOADADDR(.ram_image2.data);
 .ram_image2.bss (NOLOAD): { __plugin_bss_start = .; *(.bss*) *(COMMON) *(.ram_image2.bss*) *(.ram_image2.skb.bss*) *(.bfsram.data*) *(.bdsram.data*) __plugin_bss_end = .; } >WORK
 /DISCARD/ : { *(.image2.entry.data*) *(.image2.validate.rodata*) }
}
ASSERT(__plugin_bss_end<=0x10030000,"plugin exceeds reviewed mutable-data window")
'''
        linker.write_text(script);elf=BUILD/'UNRESOLVED_OEM_PLUGIN_DO_NOT_INSTALL.elf';entry='rwk_scan_plugin_start'
        if args.rom2:elf=BUILD/'ACTUAL_ROM2_SCAN_REVIEW_DO_NOT_INSTALL.elf'
        if args.network:
            entry='rwk_network_plugin_start';linker.write_text(script.replace('rwk_scan_plugin_start',entry))
            elf=BUILD/'ACTUAL_ROM2_NETWORK_REVIEW_DO_NOT_INSTALL.elf'
            if args.network_bank_b:
                linker.write_text(linker.read_text().replace('ORIGIN = 0x08100000','ORIGIN = 0x08140000'))
            if args.owner_rpc:
                linker.write_text(linker.read_text().replace('ORIGIN = 0x08140000','ORIGIN = 0x08180000'))
    wlan_library='-l_wlan'
    if args.nic_h2c:
        archive=BUILD/'lib_wlan_nic.a'
        guard_symbols=['rtl8710BN_L0_Check','rtl8710BN_VV2_Check','rtl8710BL_A0_Check','rtl8710BX_A0_Check'] if args.factory_guard else []
        if args.active_sta_h2c:guard_symbols.append('rtl8711b_set_FwRsvdPage_cmd')
        subprocess.run(['arm-none-eabi-objcopy',*['--weaken-symbol='+name for name in guard_symbols],
            '--weaken-symbol=FillH2CCmd8711B',
            '--weaken-symbol=rtl8711b_set_FwPsTuneParam_cmd',
            '--weaken-symbol=rtl8711b_set_FwPwrMode_cmd',
            str(lib/'lib_wlan.a'),str(archive)],check=True,capture_output=True)
        wlan_library=str(archive)
    link_command=['arm-none-eabi-gcc',*flags,'--specs=nano.specs','-nostartfiles',
          '-Wl,--gc-sections','-Wl,--cref','-Wl,--emit-relocs','-Wl,--entry='+entry,
          '-Wl,--no-enum-size-warning','-Wl,--no-wchar-size-warning',
          '-Wl,-wrap,malloc','-Wl,-wrap,free','-Wl,-wrap,realloc',
          '-Wl,-Map='+str(BUILD/'scan.map'),'-L'+str(lib),'-T'+str(linker),
          *(row['object'] for row in results),'-Wl,--start-group','-l_platform',wlan_library,
          '-l_wps','-l_dct','-lm','-lc','-lnosys','-lgcc','-Wl,--end-group','-o',str(elf)]
    if args.owner_rpc:link_command.insert(1,'-Wl,-u,rwk_owner_crypto_exports')
    result=subprocess.run(link_command,capture_output=True,text=True,cwd=lib)
    (BUILD/'link.log').write_text(result.stdout+result.stderr)
    if result.returncode:
        missing=sorted(set(re.findall(r"undefined reference to [`']([^'`]+)'",result.stderr)))
        (BUILD/'unresolved-native-imports.json').write_text(json.dumps({'installable':False,'missing':missing,'stderr':result.stderr},indent=2)+'\n')
        print(result.stderr[-6000:]);return 1
    relocations=subprocess.check_output(['arm-none-eabi-readelf','--relocs','-W',str(elf)],text=True)
    (BUILD/'relocations.txt').write_text(relocations)
    retained=set();allocated=False
    for line in relocations.splitlines():
        if line.startswith('Relocation section '):allocated=bool(re.search(r"'\.rel\.(ram_|xip_)",line))
        elif allocated:
            match=re.match(r'\s*[0-9a-f]+\s+[0-9a-f]+\s+R_ARM_\w+\s+[0-9a-f]+\s+(\w+)',line)
            if match:retained.add(match.group(1))
    sdk_names={name:int(address,16) for name,address in re.findall(r'(\w+)\s*=\s*(0x[0-9a-fA-F]+)',(lib/'export-rom_symbol_v01.txt').read_text())}
    imports=[{'name':name,'rom1_address':hex(address)} for name,address in sdk_names.items() if address<0x80000 and name in retained and name not in port_names]
    memory=memory_inventory(elf)
    if plugin:memory['caveat']='Includes an isolated 32768-byte library heap. Native OS objects and task stacks require additional space in the OEM heap. Reference XIP location is not installed.'
    audit={'installable':False,'elf_sha256':hashlib.sha256(elf.read_bytes()).hexdigest(),
           'memory':memory,'rom_import_count':len(imports),'rom_imports':imports,
           'source_port_symbols':sorted(port_names),'default_mac_burn_removed':True,
           'heap_boot_export_word':5,'nvm_write_imports_replaced_by_denial':True,
           'heap_main_ceiling':'0x10030000','top_64k_reserved':True,
           'startup_rtc_and_adc_entropy_omitted':True,'live_usb_access':False,
           'source_wpa_pbkdf2_prf_keywrap_replay_helpers':True,
           'firmware_getter':'public UMC10B2 NIC; H2C/LxDMA behavior remains unverified',
           'caveat':'ROM1 reference only. ROM2 symbol coverage and runtime USB recovery must be reviewed before building/installing an executable target.'}
    if plugin:audit.update({'retains_oem_scheduler':True,'private_heap_bytes':32768,
                            'native_rtos_symbols':native_symbols,'native_heap_budget_proven':False,
                            'ram_window':['0x10020000','0x10030000'],
                            'sbrk_must_be_bounded_to':'0x10020000'})
    if args.rom2:
        audit['actual_rom2_imports_only']=True
        audit['caveat']='All retained ROM imports use sample-verified actual ROM2 addresses; H2C/LxDMA/radio and installer remain unverified. Review artifact, not an install authorization.'
    if args.nic_h2c:audit.update({'nic_h2c_source_override':True,'powersave_modes_supported':[0],
                                 'unknown_h2c_returns_failure':True,'h2c_nic_max_payload':7})
    if args.network:audit.update({'network_candidate':True,'configuration':'RWC2 private RAM provision only; no persistent Flash address assigned',
                                  'nonce_trusted_boot_adapter_present':False,'HID_backend_present':False,
                                  'default_HELLO_refused':True,'TCP_enabled':False})
    if args.network_bank_b:audit.update({'separate_network_bank':True,'XIP_base':'0x08140000','preserves_existing_scan_bank':True})
    if args.active_sta_h2c:audit.update({'active_STA_only':True,'PHYDM_RSSI_length5_reviewed':True,
                                       'unused_WoWLAN_AOAC_constructor_removed':True,'unknown_H2C_still_rejected':True})
    if args.owner_rpc:audit.update({'network_owner_RPC':True,'XIP_base':'0x08180000','separate_network_bank':True,
        'preserves_existing_network_bank_B':True,'no_local_control_or_nonce_object':True,
        'nonce_trusted_boot_adapter_present':'required from separately reviewed parent; not proven by this build',
        'HID_backend_present':'required owner interface; hardware integration not yet verified'})
    if args.factory_guard:audit.update({'factory_stress_modes_fail_stop':[0xfb,0xfa,0xf5,0xf4],
                                       'destructive_factory_code_replaced_not_fake_success':True})
    (BUILD/'audit.json').write_text(json.dumps(audit,indent=2)+'\n')
    print(json.dumps({k:v for k,v in audit.items() if k not in ('rom_imports','source_port_symbols','memory')},indent=2))
    print('memory',audit['memory']['ram_allocated_bytes'],audit['memory']['xip_allocated_bytes'])
    return 0


if __name__=='__main__':raise SystemExit(main())
