/* SPDX-License-Identifier: MIT
 * RAM-only, bounded iNIC/MCE command transport trial. No input samples are sent.
 * Exact target: captured UMC ROM2 68abaad1..., OEM app e63ffe9c... .
 * Root alone backs up/validates RAM and arms this; ~20s WDT restores OEM boot.
 */
#include <stddef.h>
#include <stdint.h>
#include "mce_codec.h"
#ifndef MCE_OWNER_RPC
#define MCE_OWNER_RPC 0
#endif
#ifndef MCE_CONFIG_INSTALL
#define MCE_CONFIG_INSTALL 0
#endif
#if MCE_CONFIG_INSTALL
#include "runtime_config.h"
#endif
#if MCE_OWNER_RPC
#include "runtime_owner.h"
#endif
#ifndef MCE_CONTINUOUS_OWNER
#define MCE_CONTINUOUS_OWNER 0
#endif
#if MCE_CONTINUOUS_OWNER
#include "runtime_lifetime.h"
#endif
#ifndef MCE_AUTOSTART_OWNER
#define MCE_AUTOSTART_OWNER 0
#endif
#if MCE_AUTOSTART_OWNER
#include "runtime_boot_state.h"
#endif
#ifndef MCE_ENUMERATION_GUARD
#define MCE_ENUMERATION_GUARD 0
#endif
#ifndef MCE_COLD_HEAP_BOOT
#define MCE_COLD_HEAP_BOOT 0
#endif
#ifndef MCE_COLD_VFS_BOOT
#define MCE_COLD_VFS_BOOT 0
#endif
#ifndef MCE_SIE64_WAKE_PROBE
#define MCE_SIE64_WAKE_PROBE 0
#endif

#ifndef MCE_HOT_RESET
#define MCE_HOT_RESET 0
#endif
#ifndef MCE_CLEAR_NO_TX_BD
#define MCE_CLEAR_NO_TX_BD 0
#endif
#ifndef MCE_SCAN_AFTER_INIC
#define MCE_SCAN_AFTER_INIC 0
#endif
#ifndef MCE_CLEAR_MAC_ISOLATION
#define MCE_CLEAR_MAC_ISOLATION 0
#endif
#ifndef MCE_VENDOR_POWER_PREP
#define MCE_VENDOR_POWER_PREP 0
#endif
#ifndef MCE_LARGE_OUT_BUFFER
#define MCE_LARGE_OUT_BUFFER 0
#endif
#ifndef MCE_LATE_RESET_PROBE
#define MCE_LATE_RESET_PROBE 0
#endif
#ifndef MCE_LOCAL_MAC_OWNER
#define MCE_LOCAL_MAC_OWNER 0
#endif
#ifndef MCE_NETWORK_BANK_B
#define MCE_NETWORK_BANK_B 0
#endif
#ifndef MCE_PLUGIN_ENTRY
#define MCE_PLUGIN_ENTRY (MCE_NETWORK_BANK_B ? 0x081496f1u : 0x08104a29u)
#endif
#ifndef MCE_NETWORK_HEALTH
#define MCE_NETWORK_HEALTH 0x1002002cu
#endif
#ifndef MCE_NETWORK_PROVISION
#define MCE_NETWORK_PROVISION 0x10020de4u
#endif
#define PLUGIN_ENTRY MCE_PLUGIN_ENTRY

#define R32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define R8(a) (*(volatile uint8_t *)(uintptr_t)(a))
#define USOC 0x400c2000u
#define SIE 0x400c0000u
#define HOST_STATUS 0x4008007cu
#define HOST_CONTROL 0x4008006cu
#define HOST_ADDRESS 0x400800f8u
#define HOST_DATA 0x4008009cu
#define IRQ_SLOT 0x100001a0u
#define OEM_IRQ 0x1000acedu
#define IDLE_HOOK 0x10005eb0u
#define IDLE_WORD 0xbf004770u
#define SBRK_SLOT 0x1000106cu
#define SBRK_GLOBAL 0x1000b508u
#define SBRK_FIRST 0x10016550u
#define SBRK_LIMIT (MCE_SCAN_AFTER_INIC ? 0x10020000u : 0x10030000u)
#define WDG_CONTROL 0x40002800u
#define TRIGGER_ADDRESS 0x4d434501u
#define TRIGGER_KEY 0x3145434du
#define WITNESS_MAGIC 0x3150434du
#define RING 2u
#define BUFFER 512u
#define TX_BUFFER (MCE_LARGE_OUT_BUFFER ? 1536u : BUFFER)
#define STACK_WORDS 1024u

typedef void (*fn_void_u32)(uint32_t);
typedef void (*fn_usoc_u32)(uintptr_t, uint32_t);
typedef void (*fn_irq)(void *);
typedef int32_t (*fn_create)(void (*)(void *), const char *, uint32_t, void *,
                             uint32_t, volatile uint32_t *, uint32_t *, void *);
struct bd { volatile uint32_t word; uint32_t address; };
struct usoc_init {
    uint32_t tx_bar, tx_count, tx_buffer, tx_block, tx_mit_time, tx_mit_count;
    uint32_t rx_bar, rx_count, rx_buffer, rx_block, rx_mit_time, rx_mit_count;
};

__attribute__((used,section(".witness"))) volatile struct probe_witness {
    uint32_t magic, version, phase, error;
    uint32_t irq_ipsr, foreground_ipsr, task_ipsr, task_handle;
    uint32_t create_result, loops, host_packets, device_packets;
    uint32_t host_bytes, device_bytes, bad_packets, busy_queues;
    uint32_t irq_after, idle_before, idle_after, sbrk_before;
    uint32_t heap_before, heap_current, watchdog_before, watchdog_after;
    uint32_t usoc_before, usoc_after, dma_interrupt_status, dma_errors;
    uint32_t engine_commands, engine_unknown, stop_requested, sbrk_failures;
    uint32_t tx_ring, rx_ring, stack_begin, stack_end;
    uint32_t tx_index, rx_index, tx_bd0, tx_bd1, rx_bd0, rx_bd1;
    uint32_t last_length, last_copied;
    uint32_t rerun_before, rerun_after;
    uint8_t last_host[32];
#if MCE_HOT_RESET
    uint32_t hot_version, tick_assumed_us, phy_off_cr, mode_phy_off_cr;
    uint32_t clock_reset_before, clock_reset_after;
    uint32_t indexes_before[4], indexes_after_reset[4], indexes_after_init[4];
    uint32_t hot_delay_ticks, phy_enabled_cr, idle_after_switch;
#endif
#if MCE_SCAN_AFTER_INIC
    uint32_t scan_plugin_entry, scan_plugin_result, scan_plugin_started;
#endif
#if MCE_CLEAR_MAC_ISOLATION
    uint32_t mac_iso_before, mac_iso_after, mac_iso_changed;
#endif
#if MCE_VENDOR_POWER_PREP
    uint32_t vendor_power_before[5], vendor_power_after[5], vendor_power_prepared;
#endif
#if MCE_LATE_RESET_PROBE
    uint32_t late_reset_attempted, late_fw_before, late_fw_after, late_wait_ticks;
#endif
#if MCE_LOCAL_MAC_OWNER
    uint32_t mac_owner_before, mac_owner_after, mac_owner_written, mac_owner_error;
#endif
#if MCE_NETWORK_BANK_B
    uint32_t network_provisioned;
#endif
#if MCE_SIE64_WAKE_PROBE
    uint32_t sie64_before, sie64_after, sie64_after_rerun;
#endif
} mce_probe_witness;

static struct bd txbd[RING] __attribute__((aligned(64)));
static struct bd rxbd[RING] __attribute__((aligned(64)));
#if !MCE_CONFIG_INSTALL
static uint8_t txbuf[RING][TX_BUFFER] __attribute__((aligned(64)));
static uint8_t rxbuf[RING][BUFFER] __attribute__((aligned(64)));
#endif
static uint32_t task_stack[STACK_WORDS] __attribute__((aligned(8)));
#if !MCE_CONFIG_INSTALL
#if MCE_OWNER_RPC
#define engine mce_owner_service.engine
#else
static struct mce_engine engine;
#endif
#endif

static inline void barriers(void) { __asm__ volatile("dsb\n\tisb" ::: "memory"); }
static uint32_t ipsr(void) { uint32_t v; __asm__ volatile("mrs %0, ipsr":"=r"(v)); return v; }

static uint32_t branch_word(uint32_t site, uintptr_t target)
{
    uint32_t d=((uint32_t)target&~1u)-(site+4u), s=(d>>24)&1u;
    uint32_t j1=((d>>23)&1u)^s^1u, j2=((d>>22)&1u)^s^1u;
    return (0xf000u|(s<<10)|((d>>12)&1023u)) |
           ((0x9000u|(j1<<13)|(j2<<11)|((d>>1)&2047u))<<16);
}

static void watchdog_start(int short_reset)
{
    uint32_t config[2] = {short_reset ? ((MCE_HOT_RESET||MCE_CONFIG_INSTALL) ? 8u : 7u) : 11u,
                          short_reset ? 31u : 160u};
    if (short_reset) ((fn_void_u32)(uintptr_t)0xe441u)(0u);
    ((void (*)(const uint32_t *))(uintptr_t)0xe3e5u)(config);
    ((fn_void_u32)(uintptr_t)0xe441u)(1u);
    mce_probe_witness.watchdog_after=R32(WDG_CONTROL);
}

/* Keep the independently allocated libc heap below the parent's stage2 RAM.
 * FreeRTOS heap_5 has separately audited regions and never owns our scratch. */
void *mce_probe_sbrk(int32_t delta)
{
    uint32_t current=R32(SBRK_GLOBAL);
    if (!current) current=SBRK_FIRST;
    int64_t next=(int64_t)current+delta;
    if (current<SBRK_FIRST || current>SBRK_LIMIT || next<SBRK_FIRST || next>SBRK_LIMIT) {
        mce_probe_witness.sbrk_failures++;
        R32(0x100014b4u)=12u;
        return (void *)(uintptr_t)UINT32_MAX;
    }
    R32(SBRK_GLOBAL)=(uint32_t)next;
    return (void *)(uintptr_t)current;
}

#if !MCE_CONFIG_INSTALL
static int send_frame(void *unused, const uint8_t *bytes, size_t length)
{
    uint32_t index=R32(USOC+0x2cu)&(RING-1u);
    (void)unused;
    if (!length || length>=BUFFER) return -1;
    if ((rxbd[index].word&0xc000u)==0x4000u) {
        mce_probe_witness.busy_queues++;
        return -1;
    }
    for (size_t n=0;n<length;n++) rxbuf[index][n]=bytes[n];
    barriers();
    rxbd[index].word=(rxbd[index].word&0xffff0000u)|(uint32_t)length|0x4000u;
    barriers();
    ((fn_usoc_u32)(uintptr_t)0x533du)(USOC,(index+1u)&(RING-1u));
    mce_probe_witness.device_packets++;
    mce_probe_witness.device_bytes+=(uint32_t)length;
    return 0;
}

#if MCE_OWNER_RPC
int mce_owner_send(void *unused,const uint8_t *bytes,size_t length) {
    return send_frame(unused,bytes,length)?MCE_INPUT_EBUSY:0;
}
#endif

static int prefix(const uint8_t *bytes, const char tag[4], uint32_t length)
{
    if (length<4) return 0;
    for (uint32_t n=0;n<4;n++) if(bytes[n]!=(uint8_t)tag[n]) return 0;
    return 1;
}

static void put32(uint8_t *out, uint32_t value)
{
    for (uint32_t n=0;n<4;n++) out[n]=(uint8_t)(value>>(8u*n));
}

static int private_command(const uint8_t *bytes, uint32_t length)
{
#if MCE_CONTINUOUS_OWNER
    if(length==4&&prefix(bytes,"LIFE",length)) {
        uint8_t out[36];out[0]='L';out[1]='I';out[2]='F';out[3]='E';
        const volatile uint32_t *p=(const volatile uint32_t *)&mce_lifetime_status;
        for(unsigned i=0;i<8;i++)put32(out+4+4*i,p[i]);
        return send_frame(NULL,out,sizeof(out))?-1:1;
    }
#endif
#if MCE_OWNER_RPC
    if(length==4&&prefix(bytes,"BOOT",length)) {
        uint8_t out[60];out[0]='B';out[1]='O';out[2]='O';out[3]='T';
        const volatile uint32_t *p=(const volatile uint32_t *)&mce_owner_status;
        for(unsigned i=0;i<14;i++)put32(out+4+4*i,p[i]);
        return send_frame(NULL,out,sizeof(out))?-1:1;
    }
#endif
#if MCE_NETWORK_BANK_B
    if (length==4 && prefix(bytes,"NETS",length)) {
        uint8_t out[64];
        if (!mce_probe_witness.scan_plugin_started || mce_probe_witness.scan_plugin_result ||
            R32(MCE_NETWORK_HEALTH)!=0x32485752u || R32(MCE_NETWORK_HEALTH+4u)!=2u)
            return send_frame(NULL,(const uint8_t *)"EBUS",4) ? -1 : 1;
        out[0]='N';out[1]='E';out[2]='T';out[3]='S';
        for (uint32_t n=0;n<15;n++)put32(out+4+4*n,R32(MCE_NETWORK_HEALTH+4*n));
        return send_frame(NULL,out,sizeof(out)) ? -1 : 1;
    }
    if (prefix(bytes,"PRV2",length)) {
#if MCE_OWNER_RPC
        return send_frame(NULL,(const uint8_t *)"ELOC",4)?-1:1;
#else
        volatile uint8_t *dest=(volatile uint8_t *)(uintptr_t)MCE_NETWORK_PROVISION;
        if (length!=168u || bytes[4]!='R' || bytes[5]!='W' || bytes[6]!='C' || bytes[7]!='2' ||
            bytes[8]!=2u || bytes[9] || bytes[10] || bytes[11] ||
            bytes[12]!=164u || bytes[13] || bytes[14] || bytes[15])
            return send_frame(NULL,(const uint8_t *)"ERNG",4) ? -1 : 1;
        if (mce_probe_witness.network_provisioned || !mce_probe_witness.scan_plugin_started ||
            mce_probe_witness.scan_plugin_result || R32(0x1002002cu)!=0x32485752u ||
            R32(0x10020030u)!=2u || R32(0x10020034u)!=1u ||
            (R32(WDG_CONTROL)&0x7effffffu)!=0x56a500a0u)
            return send_frame(NULL,(const uint8_t *)"EBUS",4) ? -1 : 1;
        /* Publish magic last: the higher-priority network task must not
         * observe a valid header while the envelope is only half copied.
         * The network task independently validates the full RWC2 CRC/fields.
         * Reply acknowledges copying only and never returns secret bytes. */
        for(uint32_t n=0;n<4;n++)dest[n]=0;
        for(uint32_t n=4;n<164;n++)dest[n]=bytes[4+n];
        barriers();
        for(uint32_t n=0;n<4;n++)dest[n]=bytes[4+n];
        barriers();mce_probe_witness.network_provisioned=1u;
        return send_frame(NULL,(const uint8_t *)"PNOK",4) ? -1 : 1;
#endif
    }
#else
#if MCE_SCAN_AFTER_INIC
#if MCE_CLEAR_MAC_ISOLATION
#if MCE_LARGE_OUT_BUFFER
#if MCE_LATE_RESET_PROBE
    if(length==4 && prefix(bytes,"MCLR",length)) {
        uint8_t out[64];
        if(!mce_probe_witness.scan_plugin_started || mce_probe_witness.scan_plugin_result ||
           R32(0x10020018u)!=0x31535752u || R32(0x10020020u)!=6u ||
           (R32(WDG_CONTROL)&0x7effffffu)!=0x56a500a0u)
            return send_frame(NULL,(const uint8_t *)"EBUS",4) ? -1 : 1;
        if(mce_probe_witness.late_reset_attempted)
            return send_frame(NULL,(const uint8_t *)"EALR",4) ? -1 : 1;
        uint32_t before=R32(0x40080090u);
        if(before==0xfafafafau || before==0xeaeaeaeau || (before&6u)!=6u)
            return send_frame(NULL,(const uint8_t *)"EFLD",4) ? -1 : 1;
        mce_probe_witness.late_reset_attempted=1u;
        mce_probe_witness.late_fw_before=before;
        if((before&0xc0u)!=0xc0u) {
            /* Exact vendor _8051Reset8710 sequence, including its50us gap.
             * The captured ROM136A4 reset body has no such delay. This is a
             * one-shot timing diagnostic after completed scan, not RF proof. */
            R8(0x40080093u)&=(uint8_t)~1u;barriers();
            ((fn_void_u32)(uintptr_t)0x3859u)(50u);
            R8(0x40080093u)|=1u;barriers();
            for(uint32_t n=0;n<100u && (R32(0x40080090u)&0xc0u)!=0xc0u;n++) {
                ((fn_void_u32)(uintptr_t)0x10007f91u)(1u);
                mce_probe_witness.late_wait_ticks++;
            }
        }
        mce_probe_witness.late_fw_after=R32(0x40080090u);
        out[0]='M';out[1]='C';out[2]='L';out[3]='R';
        put32(out+4,before);put32(out+8,mce_probe_witness.late_fw_after);
        put32(out+12,mce_probe_witness.late_wait_ticks);put32(out+16,50u);
        put32(out+20,R32(0x40080100u));put32(out+24,R32(0x40080608u));
        put32(out+28,R32(WDG_CONTROL));
        put32(out+32,(before&0xc0u)!=0xc0u);
        for(uint32_t n=9;n<16;n++)put32(out+4*n,0u);
        return send_frame(NULL,out,sizeof(out)) ? -1 : 1;
    }
#endif
#endif /* network vs scan private commands */
    if (length==4 && prefix(bytes,"SYSS",length)) {
        static const uint32_t addresses[]={0x40000200u,0x40000204u,0x40000210u,0x40000214u,
            0x40000230u,0x40000234u,0x40000240u,0x40000244u,0x40000304u,
            0x400000e0u,0x400000f0u,0x400001f0u,0x400c2000u,0x400c2004u,0x40080020u};
        uint8_t out[64];
        if (!mce_probe_witness.scan_plugin_started || mce_probe_witness.scan_plugin_result ||
            R32(0x10020018u)!=0x31535752u || R32(0x10020020u)!=6u)
            return send_frame(NULL,(const uint8_t *)"EBUS",4) ? -1 : 1;
        out[0]='S';out[1]='Y';out[2]='S';out[3]='S';
        for(uint32_t n=0;n<15;n++)put32(out+4+4*n,R32(addresses[n]));
        return send_frame(NULL,out,sizeof(out)) ? -1 : 1;
    }
#endif
    if (length==4 && prefix(bytes,"MACS",length)) {
        static const uint32_t addresses[]={0x40080000u,0x40080004u,0x40080020u,
            0x40080050u,0x400800f0u,0x40080090u,0x40080100u,0x40080608u,
            0x40080080u,0x40080084u,0x40080338u,0x400803b4u};
        uint8_t out[64];
        if (!mce_probe_witness.scan_plugin_started || mce_probe_witness.scan_plugin_result ||
            R32(0x10020018u)!=0x31535752u || R32(0x10020020u)!=6u)
            return send_frame(NULL,(const uint8_t *)"EBUS",4) ? -1 : 1;
        out[0]='M';out[1]='A';out[2]='C';out[3]='S';
        put32(out+4,mce_probe_witness.mac_iso_before);put32(out+8,mce_probe_witness.mac_iso_after);
        put32(out+12,mce_probe_witness.mac_iso_changed);
        for (uint32_t n=0;n<12;n++) put32(out+16+4*n,R32(addresses[n]));
        return send_frame(NULL,out,sizeof(out)) ? -1 : 1;
    }
#endif
    if (length==4 && prefix(bytes,"WIFI",length)) {
        uint8_t out[64];
        volatile const uint32_t *scan=(volatile const uint32_t *)(uintptr_t)0x10020018u;
        out[0]='W';out[1]='I';out[2]='F';out[3]='S';
        for (uint32_t n=0;n<12;n++) put32(out+4+4*n,
            mce_probe_witness.scan_plugin_started && !mce_probe_witness.scan_plugin_result ? scan[n] : 0u);
        put32(out+52,mce_probe_witness.scan_plugin_result);
        put32(out+56,mce_probe_witness.loops);
        put32(out+60,R32(0x1000b4d8u));
        return send_frame(NULL,out,sizeof(out)) ? -1 : 1;
    }
    if (length==4 && bytes[0]=='A' && bytes[1]=='P' && bytes[2]>='0' && bytes[2]<='1' &&
        bytes[3]>='0' && bytes[3]<='9') {
        uint32_t index=10u*(bytes[2]-'0')+bytes[3]-'0';uint8_t out[52];
        volatile const uint8_t *scan=(volatile const uint8_t *)(uintptr_t)0x10020018u;
        if (!mce_probe_witness.scan_plugin_started || mce_probe_witness.scan_plugin_result ||
            R32(0x10020018u)!=0x31535752u || R32(0x1002001cu)!=1u ||
            index>=16u || R32(0x10020020u)!=6u || index>=R32(0x1002002cu))
            return send_frame(NULL,(const uint8_t *)"ERNG",4) ? -1 : 1;
        for(uint32_t n=0;n<4;n++)out[n]=bytes[n];
        for(uint32_t n=0;n<48;n++)out[4+n]=scan[48+48*index+n];
        return send_frame(NULL,out,sizeof(out)) ? -1 : 1;
    }
#endif
    if (prefix(bytes,"ECHO",length)) {
        /* A512-byte echo would require an explicit zero-length terminator for
         * an oversized host read. Keep this diagnostic protocol short-packet
         * framed and reject it, rather than pinning an OUT descriptor forever. */
        if(length>=BUFFER) return send_frame(NULL,(const uint8_t *)"ERNG",4) ? -1 : 1;
        return send_frame(NULL,bytes,length) ? -1 : 1;
    }
    if (length==4 && prefix(bytes,"STAT",length)) {
        uint8_t out[64];
        out[0]='M';out[1]='C';out[2]='E';out[3]='S';
        put32(out+4,mce_probe_witness.phase);put32(out+8,mce_probe_witness.error);
        put32(out+12,mce_probe_witness.loops);put32(out+16,mce_probe_witness.host_packets);
        put32(out+20,mce_probe_witness.device_packets);put32(out+24,engine.commands);
        put32(out+28,engine.unknown_commands);put32(out+32,R32(USOC));
        put32(out+36,R32(USOC+0x38u));put32(out+40,R32(SBRK_GLOBAL));
        put32(out+44,R32(USOC+0x30u));put32(out+48,mce_probe_witness.task_handle);
        put32(out+52,mce_probe_witness.irq_ipsr);put32(out+56,mce_probe_witness.foreground_ipsr);
        put32(out+60,mce_probe_witness.task_ipsr);
        return send_frame(NULL,out,sizeof(out)) ? -1 : 1;
    }
    if (length==4 && prefix(bytes,"DONE",length)) {
        if(send_frame(NULL,bytes,length)) return -1;
#if MCE_AUTOSTART_OWNER
        if(!mce_boot_request_maintenance())mce_probe_witness.error|=0x1000u;
#endif
#if MCE_OWNER_RPC
        mce_owner_release();
#endif
        mce_probe_witness.stop_requested=1;
        return 1;
    }
    return 0;
}

static void initialize_usoc(void)
{
    struct usoc_init init;
    /* OEM has powered/initialized the PHY. No analog/eFUSE/WLAN writes. */
    mce_probe_witness.usoc_before=R32(USOC);
    ((fn_usoc_u32)(uintptr_t)0x5489u)(USOC,0u);
    ((fn_usoc_u32)(uintptr_t)0x52a9u)(USOC,0u);
#if MCE_HOT_RESET == 1
    mce_probe_witness.hot_version=2;
    /* The previous hardware trial ran20604 Delay(1) passes in about20s.
     * Tick~=1ms is an observed estimate, not a clock calibration guarantee. */
    mce_probe_witness.tick_assumed_us=1000;
    mce_probe_witness.clock_reset_before=R32(USOC+4u);
    for(uint32_t n=0;n<4;n++) mce_probe_witness.indexes_before[n]=R32(USOC+0x20u+4u*n);
    /* Actual ROM2 USOC_PHY_Cmd clears only CR bits2/3 on disable. Keep the
     * external PHY off for20 scheduler ticks, rather than assuming rerun
     * physically disconnects an already addressed USB device. */
    ((fn_usoc_u32)(uintptr_t)0x52edu)(USOC,0u);
    mce_probe_witness.phy_off_cr=R32(USOC);
    ((fn_void_u32)(uintptr_t)0x10007f91u)(20u);
    mce_probe_witness.hot_delay_ticks=20;
    /* Actual ROM2 SW_RST5475 clears then sets BF000000 in CLK_RST_CTRL:
     * ITDE/IRDE, TX/RX HW indices, TX/RX IF and UTMI_AUX. AHB_AUX bit30 and
     * every low24bit clock setting are preserved by that captured function. */
    ((void (*)(uintptr_t))(uintptr_t)0x5475u)(USOC);
    mce_probe_witness.clock_reset_after=R32(USOC+4u);
    for(uint32_t n=0;n<4;n++) mce_probe_witness.indexes_after_reset[n]=R32(USOC+0x20u+4u*n);
    /* ROM mode0 writes64F. Clear only documented PHY-enable bit3 while
     * selecting that same mode, so VID/rings can be set before link attach.
     * Keep CM4 SIE access bit2 enabled. This is an explicit new hot-mode
     * hypothesis, not an assertion that the previous rerun did disconnect. */
    R32(USOC)=0x647u;
    mce_probe_witness.mode_phy_off_cr=R32(USOC);
#endif
#if MCE_HOT_RESET == 2
    /* v3 preserves the already-working PHY/clock domain. The v2 stopped-
     * PHY restart did not finish on hardware; reset only DMA/HW indices. */
    mce_probe_witness.hot_version=3;
    mce_probe_witness.tick_assumed_us=1000;
    mce_probe_witness.clock_reset_before=R32(USOC+4u);
    for(uint32_t n=0;n<4;n++) mce_probe_witness.indexes_before[n]=R32(USOC+0x20u+4u*n);
    ((void (*)(uintptr_t))(uintptr_t)0x5475u)(USOC);
    mce_probe_witness.clock_reset_after=R32(USOC+4u);
    for(uint32_t n=0;n<4;n++) mce_probe_witness.indexes_after_reset[n]=R32(USOC+0x20u+4u*n);
#endif
    ((void (*)(uintptr_t,uint32_t,uint32_t))(uintptr_t)0x5251u)(USOC,2u,1u);
    for(uint32_t n=0;n<RING;n++) {
        txbd[n].word=0x4000u;txbd[n].address=(uint32_t)(uintptr_t)txbuf[n];
        rxbd[n].word=0;rxbd[n].address=(uint32_t)(uintptr_t)rxbuf[n];
    }
    barriers();
#if MCE_HOT_RESET != 1
    ((fn_usoc_u32)(uintptr_t)0x5301u)(USOC,0u);
#endif
    R8(SIE+0x60u)=0x84;R8(SIE+0x61u)=0x17;
    R8(SIE+0x62u)=0x08;R8(SIE+0x63u)=0x00;
    R8(SIE+0xf9u)=1;
    ((void (*)(struct usoc_init *))(uintptr_t)0x534du)(&init);
    init.tx_bar=(uint32_t)(uintptr_t)txbd;init.rx_bar=(uint32_t)(uintptr_t)rxbd;
    init.tx_count=RING;init.rx_count=RING;init.tx_buffer=TX_BUFFER;init.rx_buffer=BUFFER;
    init.tx_mit_time=0;init.rx_mit_time=0;init.tx_mit_count=1;init.rx_mit_count=1;
    ((void (*)(uintptr_t,const struct usoc_init *))(uintptr_t)0x537du)(USOC,&init);
    ((fn_usoc_u32)(uintptr_t)0x5489u)(USOC,0u);
    ((fn_usoc_u32)(uintptr_t)0x52a9u)(USOC,1u);
    barriers();
#if MCE_HOT_RESET == 1
    for(uint32_t n=0;n<4;n++) mce_probe_witness.indexes_after_init[n]=R32(USOC+0x20u+4u*n);
    ((fn_usoc_u32)(uintptr_t)0x52edu)(USOC,1u);
    mce_probe_witness.phy_enabled_cr=R32(USOC);
    ((fn_void_u32)(uintptr_t)0x10007f91u)(1u);
    mce_probe_witness.hot_delay_ticks++;
#endif
#if MCE_HOT_RESET == 2
    for(uint32_t n=0;n<4;n++) mce_probe_witness.indexes_after_init[n]=R32(USOC+0x20u+4u*n);
    mce_probe_witness.phy_enabled_cr=R32(USOC);
#endif
    mce_probe_witness.usoc_after=R32(USOC);
    /* This is a hot mode change, unlike the reference firmware's first boot.
     * Actual OEM UMC app10008e3a..10008e42 also ORs bit4 into400c2000 to
     * request SIE rerun after selecting the new mode. Cmd0/1 only changes the
     * DMA channels. Descriptor identity/rings must be ready before rerun. */
    mce_probe_witness.rerun_before=R32(USOC);
#if MCE_SIE64_WAKE_PROBE
    /* Bounded, offline candidate: register64 is the named SIE optional byte.
     * The bit1->remote-wake mapping is a hypothesis from the matching EEPROM
     * optional-function contract. Require actual descriptor A0 and standard
     * feature behavior before promoting this to a persistent release. */
    mce_probe_witness.sie64_before=R8(SIE+0x64u);
    R8(SIE+0x64u)|=2u;barriers();
    mce_probe_witness.sie64_after=R8(SIE+0x64u);
#endif
    R32(USOC)=mce_probe_witness.rerun_before|0x10u;
    barriers();
    mce_probe_witness.rerun_after=R32(USOC);
#if MCE_SIE64_WAKE_PROBE
    mce_probe_witness.sie64_after_rerun=R8(SIE+0x64u);
#endif
#if MCE_HOT_RESET == 1
    ((fn_void_u32)(uintptr_t)0x10007f91u)(5u);
    mce_probe_witness.hot_delay_ticks+=5;
    mce_probe_witness.idle_after_switch=R32(IDLE_HOOK);
#endif
#if MCE_HOT_RESET == 2
    mce_probe_witness.idle_after_switch=R32(IDLE_HOOK);
#endif
}

#endif /* !MCE_CONFIG_INSTALL: USB protocol is absent from config programmer */

/* A real FreeRTOS task, bounded by a hardware watchdog. The scheduler delay on
 * every pass permits OEM tasks/interrupts to run. Never call this from an IRQ. */
void mce_probe_task(void *unused)
{
#if MCE_CONFIG_INSTALL
    (void)unused;mce_probe_witness.task_ipsr=ipsr();
    int result=mce_config_install_foreground();
    mce_probe_witness.phase=result?7u:6u;mce_probe_witness.error=result?0x400u:0u;
    watchdog_start(1);
    for(;;){mce_probe_witness.loops++;((fn_void_u32)(uintptr_t)0x10007f91u)(1u);}
#else
    uint32_t offset=0, packet_length=0;
    (void)unused;
    mce_probe_witness.task_ipsr=ipsr();
    if (mce_probe_witness.task_ipsr) mce_probe_witness.error|=8u;
    else {
#if MCE_OWNER_RPC
        mce_owner_init_service();
#else
        mce_engine_init(&engine);
#endif
        initialize_usoc();
        mce_probe_witness.phase=4;
#if MCE_SCAN_AFTER_INIC
        /* A prototype of the final required combined mode: finish the already
         * proven iNIC setup before the frozen scan constructor creates its
         * priority2 task. This priority1 task remains ready until Delay(1),
         * then bounds Idle's tickless window to one tick without feeding WDG.
         * The host verifies/backups the separate 60KiB work reservation and
         * exact stored scan bytes before allowing this variant to run. */
        mce_probe_witness.scan_plugin_entry=PLUGIN_ENTRY;
#if MCE_CLEAR_MAC_ISOLATION
        /* The actual RTL8710BU vendor USB _InitPowerOn_8710bu starts by
         * clearing WLANON SYS_ISO_CTRL bit5; SDK's linked four-row power
         * flow omits that step. Test this single difference after WDG and
         * iNIC are active, using an8-bit RMW; do not guess further controls.
         * An unavailable bus sentinel aborts before any MAC write/scan. */
        uint32_t isolation=R32(0x40080000u);
        mce_probe_witness.mac_iso_before=isolation;
#if MCE_VENDOR_POWER_PREP
        static const uint32_t power_addresses[]={0x40080000u,0x40080004u,0x40080020u,0x40080050u,0x400800f0u};
        uint32_t unavailable=0;
        for(uint32_t n=0;n<5;n++) {
            uint32_t value=R32(power_addresses[n]);mce_probe_witness.vendor_power_before[n]=value;
            if(value==0xfafafafau || value==0xeaeaeaeau || value==UINT32_MAX)unavailable=1;
        }
#endif
        if (isolation==0xfafafafau || isolation==0xeaeaeaeau || isolation==UINT32_MAX) {
            mce_probe_witness.scan_plugin_result=0xe1500001u;
#if MCE_VENDOR_POWER_PREP
        } else if(unavailable) {
            mce_probe_witness.scan_plugin_result=0xe1500003u;
#endif
        } else {
            if (isolation&0x20u) {
                R8(0x40080000u)=(uint8_t)(isolation&~0x20u);barriers();
                mce_probe_witness.mac_iso_changed=1u;
            }
#if MCE_VENDOR_POWER_PREP
            /* Exact remaining preparation from vendor usb_halinit.c
             * _InitPowerOn_8710bu: FUNC_EN bit0, APS bit0, AFE low byte0,
             * WL_STATUS bit1. All byte stores, no speculative clock bits.
             * The frozen SDK's own power sequence runs after these steps. */
            R8(0x40080004u)|=1u;R8(0x40080020u)|=1u;
            R8(0x40080050u)=0u;
#if MCE_LOCAL_MAC_OWNER
            /* rtl8710b_wl_on.h: F0 bit1 BIT_USB_DOGGLE_MODE enables host
             * access to the Wi-Fi MAC. The kernel-bound CPU reference saw
             * FAFA on CM4 and valid MAC values on USB at the same moment.
             * In iNIC mode test clearing this documented host-access gate
             * before the SDK constructor. Retain MCLK and all other bits.
             * This is a routing hypothesis, not a claim that RF works. */
            mce_probe_witness.mac_owner_before=R32(0x400800f0u);
            R8(0x400800f0u)&=(uint8_t)~2u;barriers();
            mce_probe_witness.mac_owner_after=R32(0x400800f0u);
            mce_probe_witness.mac_owner_written=1u;
            if (mce_probe_witness.mac_owner_after&2u)
                mce_probe_witness.mac_owner_error=1u;
#else
            R8(0x400800f0u)|=2u;barriers();
#endif
            for(uint32_t n=0;n<5;n++)mce_probe_witness.vendor_power_after[n]=R32(power_addresses[n]);
            mce_probe_witness.vendor_power_prepared=1u;
#endif
            mce_probe_witness.mac_iso_after=R32(0x40080000u);
            if (mce_probe_witness.mac_iso_after&0x20u)
                mce_probe_witness.scan_plugin_result=0xe1500002u;
#if MCE_LOCAL_MAC_OWNER
            else if (mce_probe_witness.mac_owner_error)
                mce_probe_witness.scan_plugin_result=0xe1500004u;
#endif
            else
#if MCE_OWNER_RPC
            if(mce_owner_prepare())mce_probe_witness.scan_plugin_result=0xe1500010u;
            else
#endif
                mce_probe_witness.scan_plugin_result=(uint32_t)((int (*)(void))(uintptr_t)PLUGIN_ENTRY)();
        }
#else
        mce_probe_witness.scan_plugin_result=(uint32_t)((int (*)(void))(uintptr_t)PLUGIN_ENTRY)();
#endif
        mce_probe_witness.scan_plugin_started=1u;
#if MCE_OWNER_RPC
        if(!mce_probe_witness.scan_plugin_result&&mce_owner_publish())
            mce_probe_witness.scan_plugin_result=0xe1500011u;
#endif
#endif
    }
    for (;;) {
        if (!mce_probe_witness.error && !mce_probe_witness.stop_requested) {
            uint32_t index=R32(USOC+0x24u)&(RING-1u);
            uint32_t word=txbd[index].word, status=word&0xc000u;
            uint32_t interrupt=R32(USOC+0x38u);
            mce_probe_witness.dma_interrupt_status|=interrupt;
#if MCE_CLEAR_NO_TX_BD
            /* SDK usb_device/src/main.c handles NO_TX_BD separately from
             * bad descriptors and clears it with the same W1C register.
             * v4 tests that documented handling after the v3 full-packet
             * trial left 0x400 asserted. This is not proof of the stall cause. */
            mce_probe_witness.dma_errors|=interrupt&~0x403u;
            if (interrupt&0x403u) R32(USOC+0x34u)=interrupt&0x403u;
#else
            mce_probe_witness.dma_errors|=interrupt&~3u;
            if (interrupt&3u) R32(USOC+0x34u)=interrupt&3u;
#endif
#if MCE_OWNER_RPC
            (void)mce_service_receive(&mce_owner_service,NULL,0);
#else
            (void)mce_engine_consume(&engine,NULL,0,send_frame,NULL);
#endif
            if (status==0x8000u || status==0xc000u) {
                if (!packet_length) {
                    packet_length=word&0x3fffu;
                    mce_probe_witness.host_packets++;
                    mce_probe_witness.host_bytes+=packet_length;
                    mce_probe_witness.last_length=packet_length;
                    uint32_t n=packet_length>32u?32u:packet_length;
                    mce_probe_witness.last_copied=n;
                    for(uint32_t k=0;k<n;k++) mce_probe_witness.last_host[k]=txbuf[index][k];
                }
                if (status==0xc000u || !packet_length || packet_length>TX_BUFFER) {
                    mce_probe_witness.bad_packets++;
                    offset=packet_length;
#if MCE_LARGE_OUT_BUFFER
                } else if(packet_length>BUFFER) {
                    if(!send_frame(NULL,(const uint8_t *)"ERNG",4))offset=packet_length;
#endif
                } else {
                    int priv=offset?0:private_command(txbuf[index],packet_length);
                    if (priv>0) offset=packet_length;
                    else if (!priv)
#if MCE_OWNER_RPC
                        offset+=(uint32_t)mce_service_receive(&mce_owner_service,txbuf[index]+offset,packet_length-offset);
#else
                        offset+=(uint32_t)mce_engine_consume(&engine,txbuf[index]+offset,
                                  packet_length-offset,send_frame,NULL);
#endif
                }
                if (offset==packet_length) {
                    txbd[index].word=(txbd[index].word&0xffff0000u)|0x4000u;
                    barriers();
                    ((fn_usoc_u32)(uintptr_t)0x531du)(USOC,(index+1u)&(RING-1u));
                    packet_length=offset=0;
                }
            }
            mce_probe_witness.tx_index=R32(USOC+0x24u);
            mce_probe_witness.rx_index=R32(USOC+0x2cu);
            mce_probe_witness.tx_bd0=txbd[0].word;mce_probe_witness.tx_bd1=txbd[1].word;
            mce_probe_witness.rx_bd0=rxbd[0].word;mce_probe_witness.rx_bd1=rxbd[1].word;
            mce_probe_witness.engine_commands=engine.commands;
            mce_probe_witness.engine_unknown=engine.unknown_commands;
        }
#if MCE_OWNER_RPC
        if(!mce_probe_witness.error)mce_owner_poll();
#endif
#if MCE_CONTINUOUS_OWNER
#if MCE_AUTOSTART_OWNER
        if(!mce_probe_witness.stop_requested && mce_lifetime_status.healthy_passes>=10000u &&
            (!MCE_ENUMERATION_GUARD || (mce_probe_witness.host_packets && engine.commands)) &&
            R32(MCE_NETWORK_HEALTH+8u)==5u && !mce_boot_mark_healthy())
            mce_probe_witness.error|=0x2000u;
#endif
        mce_lifetime_poll(mce_probe_witness.phase==4u &&
            mce_probe_witness.scan_plugin_started && !mce_probe_witness.scan_plugin_result &&
            mce_owner_status.phase==3u && mce_owner_status.nonce_ready &&
            mce_owner_status.queues_ready && mce_owner_status.published &&
            (!MCE_ENUMERATION_GUARD || (mce_probe_witness.host_packets && engine.commands)),
            mce_probe_witness.error,mce_probe_witness.stop_requested,mce_probe_witness.dma_errors);
#endif
        mce_probe_witness.heap_current=R32(SBRK_GLOBAL);
        mce_probe_witness.loops++;
        ((fn_void_u32)(uintptr_t)0x10007f91u)(1u);
        if (mce_probe_witness.stop_requested==1) {
            mce_probe_witness.stop_requested=2;
            mce_probe_witness.phase=5;
            watchdog_start(1);
        }
    }
#endif
}

/* Called by original Idle task. Restore its empty weak hook before invoking
 * the RTOS, because task creation may preempt this callback immediately. */
void mce_probe_foreground(void)
{
    R32(IDLE_HOOK)=IDLE_WORD;
    barriers();
    mce_probe_witness.idle_after=R32(IDLE_HOOK);
    mce_probe_witness.foreground_ipsr=ipsr();
    if (mce_probe_witness.foreground_ipsr || mce_probe_witness.phase!=1) {
        mce_probe_witness.error|=4u;
        return;
    }
    mce_probe_witness.phase=2;
    /* Only a72-byteTCB uses heap_5; the stack is part of backed-up scratch.
     * Do not delete this task/static stack. The watchdog resets the whole OEM. */
    int32_t result=((fn_create)(uintptr_t)0x10007a45u)(mce_probe_task,"mceprobe",
        STACK_WORDS,NULL,1u,&mce_probe_witness.task_handle,task_stack,NULL);
    mce_probe_witness.create_result=(uint32_t)result;
    if(result!=1) { mce_probe_witness.error|=16u;mce_probe_witness.phase=3; }
}

#if MCE_AUTOSTART_OWNER
/* Replaces only the first OEM FreeRTOS task's RAM initialization literal.
 * Original CRT, vectors, scheduler and heaps have already initialized. The
 * old task's CD setup is bypassed; its known power prefix is retained.
 * This entry is distinct from the hot IRQ56 arm function below. */
__attribute__((used)) void mce_probe_bootstrap(void *unused)
{
    (void)unused;
    mce_probe_witness.magic=WITNESS_MAGIC;mce_probe_witness.version=2;
    mce_probe_witness.foreground_ipsr=ipsr();mce_probe_witness.irq_ipsr=0;
    mce_probe_witness.watchdog_before=R32(WDG_CONTROL);
    mce_probe_witness.watchdog_after=R32(WDG_CONTROL);
    mce_probe_witness.idle_before=R32(IDLE_HOOK);mce_probe_witness.sbrk_before=R32(SBRK_SLOT);
    mce_probe_witness.heap_before=R32(SBRK_GLOBAL);
    mce_probe_witness.tx_ring=(uint32_t)(uintptr_t)txbd;mce_probe_witness.rx_ring=(uint32_t)(uintptr_t)rxbd;
    mce_probe_witness.stack_begin=(uint32_t)(uintptr_t)task_stack;
    mce_probe_witness.stack_end=(uint32_t)(uintptr_t)(task_stack+STACK_WORDS);
#if MCE_COLD_VFS_BOOT
    /* Real cold HAL ran before OEM's lazy100063E8 initializer: VFS slot was
     * actually0, not just an unused heap break. Reuse the complete original
     * routine (impure_ptr, reent init302AD, flag and eight callbacks), rather
     * than writing a fake ready flag or merely filling one callback slot. */
    if(!ipsr() && mce_boot_state_ready() && (R32(WDG_CONTROL)&0x7effffffu)==0x56a500a0u &&
       !R32(0x1000b504u) && (!R32(SBRK_SLOT)||R32(SBRK_SLOT)==(uint32_t)(uintptr_t)mce_probe_sbrk) &&
       R32(0x10006580u)==(uint32_t)(uintptr_t)mce_probe_sbrk) {
        mce_probe_witness.phase=6;
        ((void (*)(void))(uintptr_t)0x100063e9u)();
        mce_probe_witness.phase=0;
    }
    uint32_t admission=0,heap=R32(SBRK_GLOBAL);
    if(ipsr())admission|=1u;
    if(!mce_boot_state_ready())admission|=2u;
    if(R32(0xe000ed00u)!=0x410fc241u)admission|=4u;
    if((R32(WDG_CONTROL)&0x7effffffu)!=0x56a500a0u)admission|=8u;
    if(R32(IDLE_HOOK)!=IDLE_WORD)admission|=16u;
    if(R32(SBRK_SLOT)!=(uint32_t)(uintptr_t)mce_probe_sbrk)admission|=32u;
    if(heap&&(heap<SBRK_FIRST||heap>=SBRK_LIMIT))admission|=64u;
    if(R32(0x1000b504u)!=1u)admission|=128u;
    if(admission)mce_probe_witness.error|=0x4000u|(admission<<16);
#else
    if(ipsr() || !mce_boot_state_ready() || R32(0xe000ed00u)!=0x410fc241u ||
       (R32(WDG_CONTROL)&0x7effffffu)!=0x56a500a0u || R32(IDLE_HOOK)!=IDLE_WORD ||
       R32(SBRK_SLOT)!=(uint32_t)(uintptr_t)mce_probe_sbrk ||
#if MCE_COLD_HEAP_BOOT
       (R32(SBRK_GLOBAL) && (R32(SBRK_GLOBAL)<SBRK_FIRST || R32(SBRK_GLOBAL)>=SBRK_LIMIT)) ||
       R32(0x1000b504u)>1u)
#else
       R32(SBRK_GLOBAL)<SBRK_FIRST || R32(SBRK_GLOBAL)>=SBRK_LIMIT || R32(0x1000b504u)!=1u)
#endif
        mce_probe_witness.error|=0x4000u;
#endif
    if(!mce_probe_witness.error) {
#if MCE_COLD_VFS_BOOT
        mce_probe_witness.phase=7;
#endif
#if MCE_COLD_HEAP_BOOT
        /* Original OEM8B9C: set only bit12 in1000B86C's first state word.
         * Retain this original USB state registration before power setup. */
        ((void (*)(uint32_t,uint32_t,uint32_t))(uintptr_t)0x10006649u)(12u,0u,1u);
#endif
        /* Exact OEM8B90 power prefix: no added voltage/clock guesses. */
        ((void (*)(uint32_t,uint32_t,uint32_t))(uintptr_t)0xa719u)(0x40010000u,0xa0000001u,1u);
        R32(0x40000210u)|=4u;
        ((void (*)(void))(uintptr_t)0x5505u)();
        ((void (*)(void))(uintptr_t)0x3b21u)();
        ((void (*)(fn_irq,uint32_t,void *,uint32_t))(uintptr_t)0xe2d9u)((fn_irq)(uintptr_t)OEM_IRQ,40u,NULL,10u);
        ((void (*)(uint32_t,uint32_t))(uintptr_t)0xe319u)(40u,10u);
        mce_probe_witness.irq_after=R32(IRQ_SLOT);
        if(R32(IRQ_SLOT)!=OEM_IRQ)mce_probe_witness.error|=0x8000u;
        else {mce_probe_witness.phase=1;mce_probe_foreground();}
    }
    /* This is the OEM's temporary priority7 initialization task. Deleting it
     * returns its native4KiB stack before the owner constructs the network.
     * The owner has its own static stack and is never deleted. */
    if(!mce_probe_witness.error && mce_probe_witness.create_result==1)
        ((fn_void_u32)(uintptr_t)0x10007c25u)(0u);
    for(;;)((fn_void_u32)(uintptr_t)0x10007f91u)(1u);
}
#endif

/* Root temporarily hooks IRQ40 and sends cmd7 once. Stop native polling while
 * USB re-enumerates. Non-cmd7 events always chain the original factory ISR. */
__attribute__((section(".text.entry"),used))
void mce_probe_arm(void *data)
{
    if ((R32(HOST_STATUS)&0x80u) && ((R32(HOST_CONTROL)>>24)&31u)==7u) {
        R32(IRQ_SLOT)=OEM_IRQ;
        barriers();
        uint32_t error=0;
        mce_probe_witness.magic=WITNESS_MAGIC;
        mce_probe_witness.version=1;
        mce_probe_witness.irq_ipsr=ipsr();
        mce_probe_witness.irq_after=R32(IRQ_SLOT);
        mce_probe_witness.idle_before=R32(IDLE_HOOK);
        mce_probe_witness.sbrk_before=R32(SBRK_SLOT);
        mce_probe_witness.heap_before=R32(SBRK_GLOBAL);
        mce_probe_witness.watchdog_before=R32(WDG_CONTROL);
        if (R32(HOST_ADDRESS)!=TRIGGER_ADDRESS || R32(HOST_DATA)!=TRIGGER_KEY) error|=1u;
        if (mce_probe_witness.irq_ipsr!=56u || R32(IDLE_HOOK)!=IDLE_WORD ||
            R32(SBRK_SLOT)!=0x100064c5u || R32(SBRK_GLOBAL)>=SBRK_LIMIT ||
            R32(SBRK_GLOBAL)<SBRK_FIRST || R32(0x1000b504u)!=1u) error|=2u;
        if (((R32(WDG_CONTROL)>>16)&255u)==0xa5u) error|=32u;
        mce_probe_witness.error=error;
        mce_probe_witness.tx_ring=(uint32_t)(uintptr_t)txbd;
        mce_probe_witness.rx_ring=(uint32_t)(uintptr_t)rxbd;
        mce_probe_witness.stack_begin=(uint32_t)(uintptr_t)task_stack;
        mce_probe_witness.stack_end=(uint32_t)(uintptr_t)(task_stack+STACK_WORDS);
        if(!error) {
            watchdog_start(0);
            R32(SBRK_SLOT)=(uint32_t)(uintptr_t)mce_probe_sbrk;
            mce_probe_witness.phase=1;
            R32(IDLE_HOOK)=branch_word(IDLE_HOOK,(uintptr_t)mce_probe_foreground);
            barriers();
        }
        R32(HOST_DATA)=error ? (0x80000000u|error) : WITNESS_MAGIC;
        barriers();
    }
    ((fn_irq)(uintptr_t)OEM_IRQ)(data);
}
