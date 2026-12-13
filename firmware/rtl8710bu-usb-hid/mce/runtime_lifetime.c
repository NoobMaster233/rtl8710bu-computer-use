/* SPDX-License-Identifier: MIT
 * Refresh the independent20s watchdog only from a healthy owner pass.
 * Network producers, interrupts and timers never refresh this watchdog.
 */
#include "runtime_lifetime.h"
#define R32(a) (*(volatile uint32_t *)(uintptr_t)(a))
volatile mce_lifetime_status_t mce_lifetime_status={0x3146494cu,1u,0,0,0,0,0,0};
void mce_lifetime_poll(uint32_t ready,uint32_t error,uint32_t stop,uint32_t dma)
{
    uint32_t ipsr,reason=0;
    __asm volatile("mrs %0, ipsr":"=r"(ipsr));
    uint32_t now=((uint32_t (*)(void))(uintptr_t)0x10007d39u)();
    mce_lifetime_status.observed_tick=now;
    if(!ready)reason|=1u;
    if(error)reason|=2u;
    if(stop)reason|=4u;
    if(dma)reason|=8u;
    if(ipsr)reason|=16u;
    if((R32(0x40002800u)&0x7effffffu)!=0x56a500a0u)reason|=32u;
    /* Captured actual ROM2 WdgRefresh: LDR/ORR bit24/STR/BX LR, including
     * its literal watchdog address. No SDK-version address assumption. */
    if(R32(0xe460u)!=0x68134a02u || R32(0xe464u)!=0x7380f043u ||
       R32(0xe468u)!=0x47706013u || R32(0xe46cu)!=0x40002800u)reason|=64u;
    mce_lifetime_status.blocked_reason=reason;
    if(reason){mce_lifetime_status.blocked_passes++;return;}
    mce_lifetime_status.healthy_passes++;
    if(!mce_lifetime_status.feeds || (uint32_t)(now-mce_lifetime_status.last_feed_tick)>=500u) {
        ((void (*)(void))(uintptr_t)0xe461u)();
        mce_lifetime_status.last_feed_tick=now;mce_lifetime_status.feeds++;
    }
}
