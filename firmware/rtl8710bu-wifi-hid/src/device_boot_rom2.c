/* Captured UMC ROM2 adapter. NOT installed/activated by compiling this file.
 * Called only by a reviewed pre-network owner after storage provisioning.
 * All executable code here must be linked to SRAM during PP/cache flush. */
#include "device_boot_pages.h"
#include <string.h>
#define WORD(a) (*(volatile uint32_t *)(uintptr_t)(a))
static rwk_boot_page_state boot_state=RWK_BOOT_PAGE_STATE_INITIALIZER;

static int read_array(void *unused,uint32_t at,uint8_t *out,size_t n) {
    (void)unused;
    if(!out||!n||!((at>=RWK_BOOT_CONFIG_START&&at<=RWK_BOOT_CONFIG_START+4096u&&n<=RWK_BOOT_CONFIG_START+4096u-at)||
         (at>=RWK_BOOT_PAGES_START&&at<=RWK_BOOT_PAGES_END&&n<=RWK_BOOT_PAGES_END-at)))return -1;
    const volatile uint8_t *p=(const volatile uint8_t *)(uintptr_t)(0x08000000u+at);
    while(n--)*out++=*p++;return 0;
}
int rwk_rom2_boot_program12(void *unused,uint32_t at,const uint8_t bytes[12]) {
    uint32_t ipsr,mask;int result=-1;(void)unused;
    __asm volatile("mrs %0,ipsr":"=r"(ipsr));
    if(ipsr||!bytes||at%256u||at<RWK_BOOT_PAGES_START||at>=RWK_BOOT_PAGES_END||
       WORD(0xe000ed00u)!=0x410fc241u||
       WORD(0x8164u)!=0x290c4b32u||WORD(0x8168u)!=0x41f0e92du||
       WORD(0x6028u)!=0x685a4b06u||WORD(0x602cu)!=0x0201f022u||
       (WORD(0x40002800u)&0x7effffffu)!=0x56a500a0u)return -1;
    uint32_t words[3];memcpy(words,bytes,12);
    if(words[0]!=0x314a5042u||words[1]!=(at-RWK_BOOT_PAGES_START)/256u+1u)return -1;
    __asm volatile("mrs %0,primask\n\tcpsid i":"=r"(mask)::"memory");
    for(unsigned n=0;n<256;n+=4)if(WORD(0x08000000u+at+n)!=0xffffffffu)goto done;
    /* Actual ROM entry8165 asserts bytes<=12, aligned/multiple4, within one
     *256B page. Exactly one invocation emits one02 transaction. It has no
     * busy-loop timeout; independent hardware WDG bounds a hung device. */
    ((void (*)(uint32_t,uint32_t,const void *))(uintptr_t)0x8165u)(at,12,words);
    ((void (*)(void))(uintptr_t)0x6029u)();
    __asm volatile("dsb\n\tisb":::"memory");
    for(unsigned n=0;n<256;n+=4)if(WORD(0x08000000u+at+n)!=(n<12?words[n/4]:0xffffffffu))goto done;
    result=0;
done:
    __asm volatile("msr primask,%0"::"r"(mask):"memory");
    return result;
}
const rwk_boot_page_io rwk_rom2_boot_page_io={read_array,rwk_rom2_boot_program12,0};
int rwk_device_boot_begin(rwk_config_v2 *config,rwk_nonce_page_receipt *receipt) {
    return rwk_boot_pages_begin(&boot_state,&rwk_rom2_boot_page_io,config,receipt);
}
