/* Bounded foreground foundation check. No RF, USB, Flash, eFuse or IRQ changes. */
#include <stdint.h>
#include <stddef.h>
#include "rom2_selftest_signatures.h"

typedef void (*task_fn)(void *);
typedef int (*create_fn)(task_fn,const char *,uint16_t,void *,uint32_t,void **,void *,void *);
typedef void (*delay_fn)(uint32_t);
typedef uint32_t (*pure_fn)(uint32_t,uint32_t);
typedef struct { uint32_t function,arg0,arg1,expected,actual; } check;
typedef struct {
    uint32_t magic,version,stage,ipsr,create_return,task_handle,progress;
    uint32_t signature_count,signature_matches,signature_mismatches,calls_finished,passed;
    uint32_t cpuid;
    uint8_t mac0[6],mac1[6];
    check cases[9];
} record;
#ifdef RWK_SELFTEST_NO_MAC
#define RWK_SELFTEST_VERSION 2
#else
#define RWK_SELFTEST_VERSION 1
#endif
volatile record rwk_oem_wifi_selftest={.version=RWK_SELFTEST_VERSION};

static const check inputs[9]={
 {0x15081,2,0,1,0},{0x15081,4,0,2,0},{0x15081,11,0,4,0},
 {0x15081,22,0,8,0},{0x15081,12,0,16,0},{0x15081,108,0,2048,0},
 {0x18141,0x55aa,0,14,0},{0x15961,'a','7',0xa7,0},{0x13add,2,1,1,0}
};

static void worker(void *unused) {
    uint32_t ipsr;unsigned i,j,same;volatile record *r=&rwk_oem_wifi_selftest;
    (void)unused;__asm volatile("mrs %0, ipsr":"=r"(ipsr));r->ipsr=ipsr;
    if(ipsr) { r->stage=0xe001;return; }
    r->stage=2;r->cpuid=*(volatile uint32_t *)0xe000ed00;
    r->signature_count=sizeof(rwk_rom_signatures)/sizeof(rwk_rom_signatures[0]);
    for(i=0;i<r->signature_count;i++) {
        same=1;
        for(j=0;j<16;j++)if(*(volatile uint8_t *)(rwk_rom_signatures[i].entry+j)!=rwk_rom_signatures[i].bytes[j])same=0;
        if(same)++r->signature_matches;else ++r->signature_mismatches;
    }
    if(r->signature_mismatches) { r->stage=0xe002;goto idle; }
    for(i=0;i<9;i++) {
        r->cases[i].function=inputs[i].function;r->cases[i].arg0=inputs[i].arg0;
        r->cases[i].arg1=inputs[i].arg1;r->cases[i].expected=inputs[i].expected;
        r->cases[i].actual=((pure_fn)inputs[i].function)(inputs[i].arg0,inputs[i].arg1);
        if(r->cases[i].actual==inputs[i].expected)r->passed|=1u<<i;
        ++r->calls_finished;
    }
#ifndef RWK_SELFTEST_NO_MAC
    for(i=0;i<6;i++) {
        r->mac0[i]=*(volatile uint8_t *)(0x40080610+i);
        r->mac1[i]=*(volatile uint8_t *)(0x40080700+i);
    }
#endif
    r->stage=r->passed==0x1ff&&r->calls_finished==9?3:0xe003;
idle:
    for(;;) { ++r->progress;((delay_fn)0x10007f91)(1); }
}

int rwk_oem_wifi_selftest_start(void) {
    uint32_t ipsr;volatile uint8_t *p=(volatile uint8_t *)&rwk_oem_wifi_selftest;
    __asm volatile("mrs %0, ipsr":"=r"(ipsr));if(ipsr)return -1;
    for(unsigned i=0;i<sizeof(rwk_oem_wifi_selftest);i++)p[i]=0;
    rwk_oem_wifi_selftest.magic=0x32535752;rwk_oem_wifi_selftest.version=RWK_SELFTEST_VERSION;
    rwk_oem_wifi_selftest.stage=1;
    int result=((create_fn)0x10007a45)(worker,"wifi_check",512,0,2,
                (void **)&rwk_oem_wifi_selftest.task_handle,0,0);
    rwk_oem_wifi_selftest.create_return=(uint32_t)result;
    if(result!=1)rwk_oem_wifi_selftest.stage=0xe000;
    return result;
}
