/* Temporary one-shot IRQ thunk. Root may run; this file never opens USB. */
#include <stdint.h>
#define R32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define ORIGINAL ((void (*)(void *))(uintptr_t)0x1000acedu)
__attribute__((section(".witness"),used)) volatile struct {
    uint32_t signature,operation,ipsr,result,callback,vfs,watchdog,reset_armed;
} attach_witness;
__attribute__((section(".text.entry"),used)) void attach_thunk(void *data) {
    uint32_t op=R32(0x400800f8u);
    if((R32(0x4008007cu)&0x80u) && ((R32(0x4008006cu)>>24)&31u)==7u &&
#ifdef RESET_ONLY
       op==0x5332a002u) {
#else
       op==0x5332a001u) {
#endif
        R32(0x100001a0u)=0x1000acedu;
        __asm__ volatile("dsb\n\tisb" ::: "memory");
        uint32_t value;
#ifndef RESET_ONLY
        value=((uint32_t (*)(void))(uintptr_t)0x10030001u)();
#else
        {
            uint32_t before=R32(0x40002800u);
            value=64u;
            if(((before>>16)&255u)!=0xa5u) {
                uint32_t init[2]={8u,31u};
                ((void (*)(const uint32_t *))(uintptr_t)0x0000e3e5u)(init);
                ((void (*)(uint32_t))(uintptr_t)0x0000e441u)(1u);
                if((R32(0x40002800u)&0x7effffffu)==0x50a5001fu) {
                    value=0x52543253u;attach_witness.reset_armed=1u;
                } else {
                    ((void (*)(uint32_t))(uintptr_t)0x0000e441u)(0u);
                    R32(0x40002800u)=before&0x7effffffu;
                }
            }
        }
#endif
        attach_witness.signature=0x31413253u;attach_witness.operation=op;
        __asm__ volatile("mrs %0, ipsr":"=r"(attach_witness.ipsr));
        attach_witness.result=value;attach_witness.callback=R32(0x100001a0u);
        attach_witness.vfs=R32(0x1000106cu);attach_witness.watchdog=R32(0x40002800u);
        R32(0x4008009cu)=value;
        __asm__ volatile("dsb\n\tisb" ::: "memory");
    }
    ORIGINAL(data);
}
