/* Explicitly unsupported factory stress modes. Never return fake Wi-Fi success. */
#include <stdint.h>
#ifdef RWK_NETWORK_BUILD
#include "sdk_network_v2.h"
#else
/* Matches the frozen scan's public memory record exactly across TUs. */
typedef struct {uint8_t ssid[32],ssid_length,bssid[6],channel;int16_t rssi;uint32_t security;} rwk_scan_item;
typedef struct {
    uint32_t magic,version,stage,error,progress,count,scan_complete,denied_nvm;
    uint32_t h2c_commands,h2c_denied,last_h2c,last_h2c_length;
    rwk_scan_item items[16];
} rwk_scan_record;
extern volatile rwk_scan_record rwk_scan_health;
#endif
volatile struct {uint32_t magic,version,failure;} rwk_factory_guard={0x54434146,1,0};

__attribute__((noreturn,noinline)) void rwk_factory_guard_reject(uint32_t cid) {
    uint32_t failure=0xfaca0000u|cid;
    rwk_factory_guard.failure=failure;
#ifdef RWK_NETWORK_BUILD
    rwk_network_health.state=0xe0f0;rwk_network_health.last_error=failure;
#else
    rwk_scan_health.stage=0xe0f0;rwk_scan_health.error=failure;
#endif
    /* The independent finite-trial watchdog owns recovery. No scheduler,
     * sleep instruction, clock change, WDT refresh or memory stress test. */
    __asm volatile("cpsid i" ::: "memory");for(;;)__asm volatile("nop");
}
void rtl8710BN_L0_Check(void *p) {(void)p;rwk_factory_guard_reject(0xfb);}
void rtl8710BN_VV2_Check(void *p) {(void)p;rwk_factory_guard_reject(0xfa);}
void rtl8710BL_A0_Check(void *p) {(void)p;rwk_factory_guard_reject(0xf5);}
void rtl8710BX_A0_Check(void *p) {(void)p;rwk_factory_guard_reject(0xf4);}
