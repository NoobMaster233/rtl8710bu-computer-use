/* SPDX-License-Identifier: MIT
 * Separate offline autonomous-owner wrapper. No NVM mutation functions.
 * Original Boot/App stay in Flash; only the copied App's two literals change.
 */
#include <stdint.h>
#include "runtime_boot_state.h"
#include "parent-image.h"
#ifndef OWNER_BOOT_CANONICAL_SELECTOR
#define OWNER_BOOT_CANONICAL_SELECTOR 0
#endif
#define R32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define OEM_BYTES 0x64d0u
#define OEM_FLASH 0x08008040u
#define OEM_RAM 0x10005000u
#define PARENT_RAM 0x10032000u
#define PARENT_FLASH 0x081c0000u
__attribute__((section(".state"),used)) volatile struct {
    uint32_t magic,version,phase,error,primask,sp,lr,attempt_allowed;
    uint32_t app_crc,parent_crc,watchdog_before,watchdog_after,ram_hooks;
} owner_boot_witness;
static uint32_t crc(const volatile uint8_t *p,uint32_t n) {
    uint32_t c=~0u;
    while(n--) {
        c^=*p++;
        for(unsigned k=0;k<8;k++)c=(c>>1)^(0xedb88320u&(0u-(c&1u)));
    }
    return ~c;
}
static void watchdog(int enable) {
    uint32_t config[2]={11,160};
    ((void (*)(uint32_t))(uintptr_t)0xe441u)(0);
    if(enable) {
        ((void (*)(const uint32_t *))(uintptr_t)0xe3e5u)(config);
        ((void (*)(uint32_t))(uintptr_t)0xe441u)(1);
    } else R32(0x40002800u)=owner_boot_witness.watchdog_before&~((1u<<31)|(1u<<24));
    owner_boot_witness.watchdog_after=R32(0x40002800u);
}
extern void stage2_launch_oem(uint32_t,uint32_t,uint32_t) __attribute__((noreturn));
void stage2_start(uint32_t primask,uint32_t sp,uint32_t lr) __attribute__((noreturn));
void stage2_start(uint32_t primask,uint32_t sp,uint32_t lr) {
    owner_boot_witness.magic=0x33425441u;owner_boot_witness.version=3u+OWNER_BOOT_CANONICAL_SELECTOR;owner_boot_witness.phase=1;
    owner_boot_witness.primask=primask;owner_boot_witness.sp=sp;owner_boot_witness.lr=lr;
    owner_boot_witness.watchdog_before=R32(0x40002800u);
    uint32_t selector=R32(0x08005004u);
    int allowed=R32(0xe000ed00u)==0x410fc241u && R32(0x08005000u)==0x08002000u &&
#if OWNER_BOOT_CANONICAL_SELECTOR
        selector && (selector|(selector-1u))==0xffffffffu && (__builtin_ctz(selector)&1u);
#else
        selector==0xfffffff8u;
#endif
    if(!allowed)owner_boot_witness.error|=1u;
    if(allowed) {
        allowed=mce_boot_begin();owner_boot_witness.attempt_allowed=(uint32_t)allowed;
        if(!allowed)owner_boot_witness.error|=2u;
    }
    /* Never take over an unexpected running watchdog. */
    if(allowed && (R32(0x40002800u)&0x7effffffu)!=1u) {
        allowed=0;owner_boot_witness.error|=4u;
    }
    if(allowed)watchdog(1);
    owner_boot_witness.app_crc=crc((const volatile uint8_t *)(uintptr_t)OEM_FLASH,OEM_BYTES);
    if(owner_boot_witness.app_crc!=OEM_APP_CRC32) {allowed=0;owner_boot_witness.error|=8u;}
    for(uint32_t n=0;n<OEM_BYTES;n+=4)R32(OEM_RAM+n)=R32(OEM_FLASH+n);
    if(allowed) {
        owner_boot_witness.parent_crc=crc((const volatile uint8_t *)(uintptr_t)PARENT_FLASH,0x8000u);
        if(owner_boot_witness.parent_crc!=PARENT_CRC32) {allowed=0;owner_boot_witness.error|=16u;}
    }
    if(allowed) {
        for(uint32_t n=0;n<0x8000u;n+=4)R32(PARENT_RAM+n)=R32(PARENT_FLASH+n);
        if(R32(0x10006580u)!=0x100064c5u || R32(0x10005090u)!=0x1000afc9u) {
            allowed=0;owner_boot_witness.error|=32u;
        } else {
            R32(0x10006580u)=PARENT_SBRK;R32(0x10005090u)=PARENT_BOOTSTRAP;
            owner_boot_witness.ram_hooks=2;
        }
    }
    if(!allowed) {
        R32(0x10006580u)=0x100064c5u;R32(0x10005090u)=0x1000afc9u;
        if((owner_boot_witness.watchdog_before&0x7effffffu)==1u)watchdog(0);
    }
    owner_boot_witness.phase=allowed?2u:3u;
    __asm volatile("dsb\n\tisb":::"memory");stage2_launch_oem(primask,sp,lr);
}
