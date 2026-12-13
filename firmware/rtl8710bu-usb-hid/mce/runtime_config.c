/* One-time private configuration commit. Exact original ISO extent/fresh
 * journal must be proven by the host installer before arming this payload.
 * No erase, eFuse, boot selection or journal PROGRAM exists in this module. */
#include "runtime_config.h"
#include "device_boot_pages.h"
#include <string.h>
#define WORD(a) (*(volatile uint32_t *)(uintptr_t)(a))
volatile uint8_t mce_private_initial_provision[164];
volatile mce_config_install_status mce_config_status={.magic=0x33474643u,.version=1};
static uint8_t config_image[4096] __attribute__((aligned(4)));
static void wipe(void *p,unsigned n) {volatile uint8_t *v=p;while(n--)*v++=0;}
static int blank(uint32_t start,uint32_t end) {
    for(uint32_t at=start;at<end;at+=4)if(WORD(0x08000000u+at)!=0xffffffffu)return 0;return 1;
}
static int exact(uint32_t start,const uint8_t *expected,unsigned n) {
    const volatile uint8_t *p=(const volatile uint8_t *)(uintptr_t)(0x08000000u+start);
    while(n--)if(*p++!=*expected++)return 0;return 1;
}
static int program_page(unsigned page) {
    if(!(page<14||page==15))return -1;
    uint32_t at=RWK_BOOT_CONFIG_START+256u*page,mask;
    const uint8_t *data=config_image+256u*page;int result=-1;
    if(!blank(at,at+256))return -1;
    __asm volatile("mrs %0,primask\n\tcpsid i":"=r"(mask)::"memory");
    if(blank(at,at+256)) {
        ++mce_config_status.PP_started;mce_config_status.last_page=page;
        ((void (*)(uint32_t,uint32_t,const void *))(uintptr_t)0x8165u)(at,12,data);
        ((void (*)(void))(uintptr_t)0x6029u)();__asm volatile("dsb\n\tisb":::"memory");
        if(exact(at,data,256)){++mce_config_status.PP_verified;result=0;}
    }
    __asm volatile("msr primask,%0"::"r"(mask):"memory");return result;
}
int mce_config_install_foreground(void) {
    uint32_t ipsr;uint8_t blob[164];int result=-1;
    __asm volatile("mrs %0,ipsr":"=r"(ipsr));
    if(mce_config_status.phase)return -1;
    mce_config_status.phase=1;
    if(ipsr||WORD(0xe000ed00u)!=0x410fc241u||
       WORD(0x8164u)!=0x290c4b32u||WORD(0x8168u)!=0x41f0e92du||
       WORD(0x6028u)!=0x685a4b06u||WORD(0x602cu)!=0x0201f022u||
       (WORD(0x40002800u)&0x7effffffu)!=0x56a500a0u){mce_config_status.error=2;goto done;}
    for(unsigned n=0;n<164;n++)blob[n]=mce_private_initial_provision[n];
    if(rwk_boot_config_encode(blob,config_image)){mce_config_status.error=1;goto done;}
    wipe(blob,sizeof(blob));wipe((void *)mce_private_initial_provision,164);
    if(!blank(RWK_BOOT_PAGES_START,RWK_BOOT_PAGES_END)){mce_config_status.error=4;goto done;}
    if(exact(RWK_BOOT_CONFIG_START,config_image,4096)){result=0;goto complete;}
    if(!blank(RWK_BOOT_CONFIG_START,RWK_BOOT_CONFIG_START+4096)){mce_config_status.error=3;goto done;}
    mce_config_status.phase=2;
    for(unsigned page=0;page<14;page++)if(program_page(page)){mce_config_status.error=5;goto done;}
    /* Commit-last, and only after complete data-page and untouched-page
     * readbacks. No request can choose a page/address or change this order. */
    if(!exact(RWK_BOOT_CONFIG_START,config_image,15*256)||
       !blank(RWK_BOOT_PAGES_START,RWK_BOOT_PAGES_END)){mce_config_status.error=6;goto done;}
    if(program_page(15)||!exact(RWK_BOOT_CONFIG_START,config_image,4096)){mce_config_status.error=5;goto done;}
    result=0;
complete:
    mce_config_status.commit_verified=1;mce_config_status.phase=3;
done:
    if(result)mce_config_status.phase=0xe001;
    wipe(blob,sizeof(blob));wipe((void *)mce_private_initial_provision,164);wipe(config_image,sizeof(config_image));return result;
}
