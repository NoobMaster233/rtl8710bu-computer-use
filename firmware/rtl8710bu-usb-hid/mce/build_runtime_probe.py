#!/usr/bin/env python3
"""Offline-only MCE/iNIC RAM trial build; no uploader or USB access."""
import argparse
import hashlib
import json
import pathlib
import subprocess

HERE=pathlib.Path(__file__).resolve().parent
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('output',nargs='?',type=pathlib.Path)
p.add_argument('--hot-reset',action='store_true',help='Build v2: PHY off20ticks, actual DMA SW reset, PHY on after setup')
p.add_argument('--dma-reset',action='store_true',help='Build v3: keep PHY on, only actual DMA/HW SW reset')
p.add_argument('--clear-no-tx-bd',action='store_true',help='Build v4: v3 plus SDK NO_TX_BD W1C acknowledgement')
p.add_argument('--scan-after-inic',action='store_true',help='Build v5: v4 plus the pinned stored scan plugin after iNIC initialization')
p.add_argument('--clear-mac-isolation',action='store_true',help='Build v6: v5 plus the vendor documented SYS_ISO_CTRL bit5 clear')
p.add_argument('--vendor-power-prep',action='store_true',help='Build v7: v6 plus exact vendor power-on preparation before the SDK flow')
p.add_argument('--large-out-buffer',action='store_true',help='Build v8: v7 with SDK-supported1536B OUT buffers and read-only SYS snapshot')
p.add_argument('--late-reset-probe',action='store_true',help='Build v9: v8 plus one-shot documented8051 reset with50us gap after completed scan')
p.add_argument('--local-mac-owner',action='store_true',help='Build v10: v8 with documented USB-host MAC gate F0 bit1 cleared before the SDK scan')
p.add_argument('--network-bank-b',action='store_true',help='Build v11: v10 transport with the pinned separate network constructor and private provisioning')
p.add_argument('--owner-rpc',action='store_true',help='Build v12: durable boot-page nonce, OEM owner queues, network RPC and MCE output; no uploader')
p.add_argument('--continuous-owner',action='store_true',help='Separate v14: healthy USB owner refreshes watchdog every500ms; DONE stops refresh and resets')
p.add_argument('--autostart-owner',action='store_true',help='Separate offline v15: first OEM task initializes owner directly, for a reviewed Boot wrapper')
p.add_argument('--enumeration-guard',action='store_true',help='Separate v16: no watchdog refresh until actual USB MCE command; bounds failed autonomous enumeration')
p.add_argument('--cold-heap-owner',action='store_true',help='Separate v17: admit original cold lazy-libc heap state, retain OEM USB state bit12, SRAM crash schema2')
p.add_argument('--cold-vfs-owner',action='store_true',help='Separate v18: execute full original lazy-libc/reent/VFS initializer before owner, schema3 and detailed admission bits')
p.add_argument('--sie64-wake-probe',action='store_true',help='Separate offline v19 hypothesis: SIE optional byte64 bit1 and readback; actual descriptor/feature behavior still required')
p.add_argument('--neutral-release',action='store_true',help='Separate v20: checksummed nonzero MCIR neutral code avoids Windows end-of-stream equality suppression')
p.add_argument('--neutral-retry',action='store_true',help='Separate v21: resend only neutral states four times at80ms intervals after release')
p.add_argument('--channel-neutral',action='store_true',help='Separate v22: preserve neutral retries independently for keyboard and mouse')
p.add_argument('--config-provisioner',action='store_true',help='Separate v13 finite config12B/page commit; preserves original USB and never erases/programs the boot journal')
args=p.parse_args()
if args.channel_neutral:
    args.neutral_retry=True
    if args.output is None:args.output=HERE/'runtime-v22-owner-channel-neutral'
if args.neutral_retry:
    args.neutral_release=True
    if args.output is None:args.output=HERE/'runtime-v21-owner-neutral-retry'
if args.neutral_release:
    args.sie64_wake_probe=True
    if args.output is None:args.output=HERE/'runtime-v20-owner-neutral-release'
if args.sie64_wake_probe:
    if args.config_provisioner:p.error('Wake probe is separate from config provisioner')
    args.cold_vfs_owner=True
    if args.output is None:args.output=HERE/'runtime-v19-owner-sie64-wake-probe'
if args.config_provisioner and any((args.cold_vfs_owner,args.cold_heap_owner,args.enumeration_guard,args.autostart_owner,args.continuous_owner,args.owner_rpc,args.network_bank_b,args.local_mac_owner,args.scan_after_inic,args.hot_reset,args.dma_reset,args.clear_no_tx_bd,args.clear_mac_isolation,args.vendor_power_prep,args.large_out_buffer,args.late_reset_probe)):
    p.error('--config-provisioner is an independent mode')
if args.cold_vfs_owner:args.cold_heap_owner=True
if args.cold_heap_owner:args.enumeration_guard=True
if args.enumeration_guard:args.autostart_owner=True
if args.autostart_owner:args.continuous_owner=True
if args.continuous_owner:args.owner_rpc=True
if args.owner_rpc:args.network_bank_b=True
if args.network_bank_b:args.local_mac_owner=True
if args.local_mac_owner and args.late_reset_probe:p.error('Separate MAC routing and late reset experiments')
if args.local_mac_owner:args.large_out_buffer=True
if args.late_reset_probe:args.large_out_buffer=True
if args.large_out_buffer:args.vendor_power_prep=True
if args.vendor_power_prep:args.clear_mac_isolation=True
if args.clear_mac_isolation:args.scan_after_inic=True
if args.scan_after_inic:args.clear_no_tx_bd=True
if args.clear_no_tx_bd:args.dma_reset=True
if args.hot_reset and args.dma_reset:p.error('choose one variant')
out=(args.output or HERE/('runtime-v18-owner-cold-vfs' if args.cold_vfs_owner else 'runtime-v17-owner-cold-heap' if args.cold_heap_owner else 'runtime-v16-owner-guard' if args.enumeration_guard else 'runtime-v15-owner-autostart' if args.autostart_owner else 'runtime-v14-owner-continuous' if args.continuous_owner else 'runtime-v13-config-offline' if args.config_provisioner else 'runtime-v12-owner-offline' if args.owner_rpc else 'runtime-v11-network-offline' if args.network_bank_b else 'runtime-v10-scan-offline' if args.local_mac_owner else 'runtime-v9-scan-offline' if args.late_reset_probe else 'runtime-v8-scan-offline' if args.large_out_buffer else 'runtime-v7-scan-offline' if args.vendor_power_prep else 'runtime-v6-scan-offline' if args.clear_mac_isolation else 'runtime-v5-scan-offline' if args.scan_after_inic else 'runtime-v4-offline' if args.clear_no_tx_bd else 'runtime-v3-offline' if args.dma_reset else 'runtime-v2-offline' if args.hot_reset else 'runtime-offline')).resolve();out.mkdir(parents=True,exist_ok=True)
elf=out/'runtime_probe.elf';binary=out/'runtime_probe.bin'
cmd=['arm-none-eabi-gcc','-mcpu=cortex-m4','-mthumb','-mfloat-abi=soft',
     '-mgeneral-regs-only','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector',
     '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections',
     '-fdata-sections','-nostdlib','-Wall','-Wextra','-Werror','-Wl,--build-id=none',
     '-Wl,--gc-sections','-T',str(HERE/'runtime_probe.ld'),
     str(HERE/'runtime_probe.c'),str(HERE/'mce_codec.c'),'-o',str(elf)]
if args.sie64_wake_probe:cmd.insert(1,'-DMCE_SIE64_WAKE_PROBE=1')
cmd.insert(1,'-DMCE_NEUTRAL_MARKER='+('1'if args.neutral_release else'0'))
cmd.insert(1,'-DMCE_NEUTRAL_RETRY='+('2'if args.channel_neutral else'1'if args.neutral_retry else'0'))
if args.hot_reset:cmd.insert(1,'-DMCE_HOT_RESET=1')
if args.dma_reset:cmd.insert(1,'-DMCE_HOT_RESET=2')
if args.clear_no_tx_bd:cmd.insert(1,'-DMCE_CLEAR_NO_TX_BD=1')
if args.scan_after_inic:cmd.insert(1,'-DMCE_SCAN_AFTER_INIC=1')
if args.clear_mac_isolation:cmd.insert(1,'-DMCE_CLEAR_MAC_ISOLATION=1')
if args.vendor_power_prep:cmd.insert(1,'-DMCE_VENDOR_POWER_PREP=1')
if args.large_out_buffer:cmd.insert(1,'-DMCE_LARGE_OUT_BUFFER=1')
if args.late_reset_probe:cmd.insert(1,'-DMCE_LATE_RESET_PROBE=1')
if args.local_mac_owner:cmd.insert(1,'-DMCE_LOCAL_MAC_OWNER=1')
if args.network_bank_b:cmd.insert(1,'-DMCE_NETWORK_BANK_B=1')
if args.owner_rpc or args.config_provisioner:
    business=HERE.parents[2]/'firmware/rtl8710bu-wifi-hid'
    child=business/'build-plugin-rom2-network-owner'
    child_elf=child/'ACTUAL_ROM2_NETWORK_REVIEW_DO_NOT_INSTALL.elf'
    child_manifest=json.loads((child/'review-manifest.json').read_text())
    if hashlib.sha256(child_elf.read_bytes()).hexdigest()!=child_manifest['elf_sha256']:raise ValueError('Child ELF review mismatch')
    child_nm=subprocess.check_output(['arm-none-eabi-nm','-n',str(child_elf)],text=True)
    child_symbols={l.split()[-1]:int(l.split()[0],16)for l in child_nm.splitlines()if len(l.split())==3}
    crypto=('mbedtls_aes_init','mbedtls_aes_free','mbedtls_aes_setkey_enc','mbedtls_aes_crypt_ctr',
            'mbedtls_sha256_init','mbedtls_sha256_free','mbedtls_sha256_starts','mbedtls_sha256_update','mbedtls_sha256_finish')
    functions=(*(crypto if args.owner_rpc else ()),'memcpy','memset','memcmp','memchr')
    if not all(0x08180000<=child_symbols[n]<0x081c0000 for n in functions):raise ValueError('Shared immutable XIP exports outside bankC')
    abi=out/'owner-child-abi.h'
    abi.write_text(''.join('#define '+k+' '+hex(v)+'u\n' for k,v in {
        'MCE_PLUGIN_ENTRY':int(child_manifest['entry_thumb'],0),
        'MCE_NETWORK_HEALTH':child_symbols['rwk_network_health'],
        'MCE_NETWORK_PROVISION':child_symbols['rwk_runtime_provision_v2'],
        'MCE_NETWORK_OWNER_INTERFACE':child_symbols['rwk_owner_rpc']}.items()))
    bindings=out/'owner-child-functions.ld'
    bindings.write_text('\n'.join('PROVIDE('+n+' = '+hex(child_symbols[n]|1)+');'for n in functions)+'\n')
    sources=['runtime_owner.c','mce_service.c','mce_mailbox.c','mce_mailbox_control.c','mce_mailbox_oem.c']
    sources=[HERE/n for n in sources]+[business/'src'/n for n in ('mce_input.c','mce_control.c','control.c','nonce_counter.c','device_boot_pages.c','device_boot_rom2.c','provision_v2.c')]
    if args.continuous_owner:sources.append(HERE/'runtime_lifetime.c')
    if args.autostart_owner:sources.append(HERE/'runtime_boot_state.c')
    if args.config_provisioner:sources=[HERE/'runtime_config.c',business/'src/device_boot_pages.c',business/'src/provision_v2.c']
    cmd[1:1]=['-DMCE_OWNER_RPC=1' if args.owner_rpc else '-DMCE_CONFIG_INSTALL=1','-I'+str(HERE),'-I'+str(business/'include'),
               '-I/opt/realtek/mbedtls-2.28.10/include','-DMBEDTLS_CONFIG_FILE="crypto_config.h"',
               '-include',str(abi),'-fstack-usage','-fno-if-conversion','-fno-if-conversion2','-T',str(bindings),
               '-Wno-deprecated-declarations','-Wno-misleading-indentation']
    if args.config_provisioner:cmd.insert(1,'-Wno-unused-function')
    if args.continuous_owner:cmd.insert(1,'-DMCE_CONTINUOUS_OWNER=1')
    if args.autostart_owner:
        cmd.insert(1,'-DMCE_AUTOSTART_OWNER=1')
        cmd.insert(1,'-Wl,--undefined=mce_probe_bootstrap')
    if args.enumeration_guard:cmd.insert(1,'-DMCE_ENUMERATION_GUARD=1')
    if args.cold_heap_owner:cmd[1:1]=['-DMCE_COLD_HEAP_BOOT=1','-DMCE_BOOT_SCHEMA_VERSION='+('3'if args.cold_vfs_owner else'2')]
    if args.cold_vfs_owner:cmd.insert(1,'-DMCE_COLD_VFS_BOOT=1')
    cmd[-2:-2]=[*map(str,sources),'-lgcc']
subprocess.run(cmd,check=True)
subprocess.run(['arm-none-eabi-objcopy','-O','binary','--gap-fill=0',str(elf),str(binary)],check=True)
(out/'runtime_probe.asm').write_text(subprocess.check_output(['arm-none-eabi-objdump','-d',str(elf)],text=True))
nm=subprocess.check_output(['arm-none-eabi-nm','-n',str(elf)],text=True)
(out/'symbols.txt').write_text(nm)
symbols={l.split()[-1]:int(l.split()[0],16) for l in nm.splitlines() if len(l.split())==3}
undefined=subprocess.check_output(['arm-none-eabi-nm','-u',str(elf)],text=True).strip()
assert not undefined,undefined
data=binary.read_bytes();assert len(data)==0x8000
for name in ('txbd','rxbd','txbuf','rxbuf'):
    if args.config_provisioner and name not in symbols:continue
    assert symbols[name]%64==0,name
manifest={
 'offline_only':True,'hardware_tested':False,'root_hardware_owner':True,
 'hot_reset':args.hot_reset,
 'dma_reset':args.dma_reset,'variant':13 if args.config_provisioner else 12 if args.owner_rpc else 11 if args.network_bank_b else 10 if args.local_mac_owner else 9 if args.late_reset_probe else 8 if args.large_out_buffer else 7 if args.vendor_power_prep else 6 if args.clear_mac_isolation else 5 if args.scan_after_inic else 4 if args.clear_no_tx_bd else 3 if args.dma_reset else 2 if args.hot_reset else 1,
 'clear_no_tx_bd':args.clear_no_tx_bd,
 'scan_after_inic':args.scan_after_inic,
 'clear_mac_isolation':args.clear_mac_isolation,
 'vendor_power_prep':args.vendor_power_prep,
 'large_out_buffer':args.large_out_buffer,
 'late_reset_probe':args.late_reset_probe,
 'local_mac_owner':args.local_mac_owner,
 'network_bank_b':args.network_bank_b,
 'owner_rpc':args.owner_rpc,
 'config_provisioner':args.config_provisioner,
 'address':'0x10032000','bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),
 'arm_entry':hex(symbols['mce_probe_arm']|1),'foreground_entry':hex(symbols['mce_probe_foreground']|1),
 'task_entry':hex(symbols['mce_probe_task']|1),'witness':hex(symbols['mce_probe_witness']),
 'symbols':{k:hex(v) for k,v in symbols.items()},
 'target_rom_sha256':'68abaad1f7aca564facb80a64ee064740eefc47b3df8f8b55a85130b70e2d7bc',
 'target_app_sha256':'e63ffe9c29a8fdce6d3dcaa12b3642878527137dcdff5d2e1786a776ac941253',
 'trigger':{'command':7,'host_address':'0x4d434501','host_data_key':'0x3145434d'},
 'ram_changes':['root owns exact backup/restore of10032000..10039fff',
                '100001a0 callback auto-restores1000aced before work',
                '10005eb0 aligned wordBF004770 temporarily B.W then restored on first Idle callback',
                '1000106c libc sbrk hook caps break at10030000 until OEM warm reset',
                'actual FreeRTOS allocates72-byteTCB in own heap; probe static stack is never freed'],
 'usb_profile':{'vid':'1784','pid':'0008','mode':'iNIC vendorFF/FF/FF, expected two bulk endpoints',
                'ring_entries':2,'buffer_bytes':512,'host_OUT_buffer_bytes':1536 if args.large_out_buffer else 512,'dma_irq_mask':0,'input_samples_sent':False,
                'hot_reenumeration':'After identity/rings/channels setup, OR bit4 into400c2000 as actual OEM10008e3a..10008e42'},
 'recovery':('Independent ~20s WDT; DONE starts '+('verified(8,31)~499ms' if args.hot_reset or args.dma_reset else 'unverified(7,31)~249ms')+
             ' WDT. OEM Flash unchanged. Root re-ejects CD mode if warm reset returns it.'),
 'preflight':['validate USB identity, actual ROM bytes/APIs, immutable app prefix',
              'validate RTOS heap regions and no allocation intersects probe',
              'libc break within16550..2ffff, original callback/idle/sbrk hooks, WDT disabled',
              'do not arm alongside stage2 wrapper or another probe',
              'root must review/emulate this new payload before hardware execution'],
 'mmio_functions':{'USOC_CH_Cmd':'0x5251','USOC_Cmd':'0x52a9','USOC_MODE_Cfg':'0x5301',
                   'USOC_TXBD_SWIDX_Cfg':'0x531d','USOC_RXBD_SWIDX_Cfg':'0x533d',
                   'USOC_StructInit':'0x534d','USOC_Init':'0x537d','USOC_INTCfg':'0x5489',
                   'USOC_PHY_Cmd':'0x52ed','USOC_SW_RST':'0x5475',
                   'WdgInit':'0xe3e5','WdgCmd':'0xe441','GenericCreate':'0x10007a45','Delay':'0x10007f91'},
 'limits':['No actual iNIC switch, DMA transfer or MCE host binding tested yet',
           'Watchdog recovery is independent of USB commands',
           'MCIR2 encoder is not connected to outgoing input samples in this trial'],
 'build_command':cmd}
if args.scan_after_inic:
    manifest['scan_dependencies']={'plugin_sha256':'eb72249f027aecabb234b368f4168b17fe3b2271af125709ffa6f39dc07a7fbe',
        'entry':'0x08104a29','health':'0x10020018','ram_reservation':['0x10020000','0x1002f000'],
        'sbrk_ceiling':'0x10020000','no_new_nvm_write':True,
        'preconditions':'Actual NO_MAC foundation/storage PASS, full Flash comparison, double low/high RAM backups',
        'guard':'This priority1 service is ready until Delay(1); never feeds the independent20s WDG'}
if args.network_bank_b:
    manifest['scan_dependencies'].update(plugin_sha256='cba5e100f9ae861f02002aca3c9e984c576702b88647fc7908592c0d7ff49c71',
        entry='0x081496f1',health='0x1002002c',private_provision='0x10020de4',
        preconditions='Actual bankB full-array storage proof; separate60KiB/32KiB backups; private RWC2 supplied without logging',
        query='NETS64B, PRV2+164B one-shot private copy with magic last; no input backend or trusted nonce yet')
if args.owner_rpc:
    manifest['scan_dependencies'].update(plugin_sha256=child_manifest['binary_sha256'],
        entry=child_manifest['entry_thumb'],health=child_manifest['health_address'],
        private_provision=hex(child_symbols['rwk_runtime_provision_v2']),
        preconditions='Independent bankC/config/journal provisioning proof; real device boot-page consumption; full original and successful-bank preservation',
        query='NETS/BOOT health only. PRV2 always refused. Config comes only from committed private Flash pages.')
    manifest['owner_dependencies']={'child_elf_sha256':child_manifest['elf_sha256'],
        'child_binary_sha256':child_manifest['binary_sha256'],'child_build':str(child),
        'interface':hex(child_symbols['rwk_owner_rpc']),'shared_XIP_functions':{n:hex(child_symbols[n]|1)for n in functions},
        'config_sector':['0x1dd000','0x1de000'],'boot_journal':['0x1e0000','0x1ff000'],
        'boot_capacity':496,'one12B_PP_per_fresh256B_page':True,'runtime_erase_supported':False,
        'live_storage_or_input_verified':False}
    manifest['recovery']='Finite20s WDG; DONE requests release then starts verified499ms WDG. Exactly one fresh12B boot-journal PP is retained; OEM Boot/App unchanged.'
    manifest['nonvolatile_write']='Consumes one fresh256B boot journal page, with one12B PP and full-page readback; no runtime erase/config/activation write.'
    manifest['limits']=['Offline review candidate; live storage/config provisioning and real input not yet verified',
        'Still finite20s WDG; no final autonomous startup or device cold-start claim',
        'MCE input supports two ordinary keys, modifiers, relative motion and left/right buttons',
        'No runtime journal rollover: at496consumed pages explicit reprovision with new key/tag is required']
if args.config_provisioner:
    manifest['private_RAM_envelope']=hex(symbols['mce_private_initial_provision'])
    manifest['config_status']=hex(symbols['mce_config_status'])
    manifest['immutable_XIP_dependency']={'child_sha256':child_manifest['binary_sha256'],
        'child_elf_sha256':child_manifest['elf_sha256'],'functions':{n:hex(child_symbols[n]|1)for n in functions}}
    manifest['usb_profile']={'identity':'original native; no USOC, SIE identity or input work in this task','input_samples_sent':False}
    manifest['recovery']='Long20s WDG first. Task verifies/commits config, wipes private RAM data, then starts verified499ms WDG. Original USB path preserved.'
    manifest['nonvolatile_write']='Exactly15 physical12B PP calls to fresh config pages0..13 and15; commit15 last. No boot-journal, eFuse, activation or erase.'
    manifest['limits']=['Offline only until exact storage proof/fresh config+journal preparation and this payload model pass',
        'Private RAM envelope/derived image must never be dumped to logs, including error cleanup',
        'No automatic retry of a partial config page; explicit host erase/provenance recovery required',
        'No config read service; subsequent owner boots read committed config themselves']
if args.continuous_owner:
    manifest.update(variant=14,continuous_owner=True)
    manifest['mmio_functions']['WdgRefresh']='0xe461'
    manifest['recovery']='Independent20s WDG refreshed every500ms only after a healthy owner poll; DONE stops all refreshes and starts verified499ms WDG. No timer/IRQ/network refresh.'
    manifest['lifetime']={'status_address':hex(symbols['mce_lifetime_status']),'query':'LIFE36B health only',
        'refresh_period_ticks':500,'tick_assumption_ms':1,'owner_phase_required':3,
        'stop_error_bad_DMA_or_wrong_WDG_prevents_refresh':True,'actual_ROM_refresh_fingerprint_checked':True}
    manifest['limits']=['Offline candidate until sustained hardware trial and STOP recovery pass',
        'Host-started RAM prototype; no automatic cold startup activation',
        'No journal rollover; one fresh12B page per owner start,496total',
        'MCE output supports two ordinary keys, modifiers, relative motion and left/right buttons']
if args.autostart_owner:
    manifest.update(variant=15,autostart_owner=True)
    manifest['autostart']={'entry':hex(symbols['mce_probe_bootstrap']|1),'OEM_first_task_literal':'0x10005090',
        'replaced_task':'0x1000afc9','SRAM_crash_guard':'0x10031f80','no_boot_nonce_from_SRAM':True,
        'DONE':'set one-shot SRAM maintenance flag, release, stop refresh and499ms WDG',
        'native_init_stack':'original transient priority7 task is deleted after creating static-stack priority1 owner',
        'USB_power_prefix':'exact OEM8B90 RCC/40000210.bit2/ROM5505/ROM3B21, then native IRQ40 registration'}
    manifest['limits']=['Offline parent for a separately reviewed Boot wrapper; not installed or autonomous-tested',
        'Cold USB descriptors and crash-loop SRAM retention require hardware acceptance',
        'No boot journal rollover; capacity496starts with one physical12B PP per fresh page']
if args.enumeration_guard:
    manifest.update(variant=16,enumeration_guard=True)
    manifest['autostart']['failed_USB_enumeration']='No refresh or healthy marker until actual host packet AND MCE engine command;20s watchdog, then three-failure SRAM fallback'
if args.cold_heap_owner:
    manifest.update(variant=17,cold_heap_owner=True,boot_state_version=2)
    manifest['autostart']['cold_libc']='Original BSS initializes B504/B508 to0; admit flag0or1 and break0orvalid bounded range without writing either field. First sbrk initializes16550 lazily.'
    manifest['autostart']['OEM_USB_state_registration']='actual10006649(12,0,1) before exact original power prefix'
if args.cold_vfs_owner:
    manifest.update(variant=18,cold_vfs_owner=True,boot_state_version=3)
    manifest['autostart']['cold_VFS']='When original libc flag0 and VFS unset: execute full OEM100063E9 (impure_ptr1000B080, real ROM302AD reent init, flag1, eight VFS callbacks). Preserve patched sbrk limit.'
    manifest['autostart']['admission_errors']='4000|(reason<<16):1IPSR,2state,4CPU,8WDG,16Idle,32sbrk,64break,128libcflag'
if args.sie64_wake_probe:
    manifest.update(variant=19,sie64_wake_probe=True)
    manifest['usb_profile']['experimental_option']={'address':'0x400c0064','mask':'0x02','operation':'byte read/OR/write before SIE rerun',
        'witness_suffix':['sie64_before','sie64_after','sie64_after_rerun'],'mapping':'hypothesis; physical descriptor and standard USB feature checks required'}
if args.neutral_release:
    manifest.update(variant=20,neutral_release_marker=True)
    manifest['neutral_release']={'wire_body':'0x3e000000','payload_mask':'0x00ffffff','marker_data_bit':29,
        'expected_HID_report':'05000000','native_sequence_model':'windows-neutral-release-sequence.json',
        'hardware_verified':False,'legacy_v19_binary_preserved':True}
    manifest['limits'].append('SIE64 bit1 remote-wake mapping unverified; no persistence installer provided for this candidate')
if args.neutral_retry:
    manifest.update(variant=21,neutral_delivery_retries=True)
    manifest['neutral_retry']={'additional_attempts':4,'interval_ms':80,
        'new_input_cancels_remaining_retries':True,'movement_and_nonzero_keys_replayed':False,
        'hardware_verified':False}
if args.channel_neutral:
    manifest.update(variant=22,neutral_retry_per_channel=True)
    manifest['neutral_retry'].update(new_input_cancels_remaining_retries=False,
        same_channel_input_replaces_only_its_own_retries=True,
        direct_zero_reports_arm_retries=True,release_pending_channel_mask=True)
(out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(json.dumps({k:manifest[k] for k in ('address','bytes','sha256','arm_entry','witness','recovery')},indent=2))
