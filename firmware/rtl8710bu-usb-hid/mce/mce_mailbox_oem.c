/* SPDX-License-Identifier: MIT
 * Exact captured UMC ROM2 app e63ffe9c... . Offline only until live validation.
 * References: boot-storage/deep-pass/oem-rtos-api.json (45 actual-code cases).
 */
#include "mce_mailbox.h"
static uint32_t current_ipsr(void)
{uint32_t value;__asm__ volatile("mrs %0,ipsr":"=r"(value));return value;}
#define ENTRY(type,address) ((type)(uintptr_t)(address))
const mce_mailbox_os mce_mailbox_oem_os={
    ENTRY(void *(*)(uint32_t,uint32_t,uint8_t),0x1000605du),
    ENTRY(int32_t (*)(void *,const void *,uint32_t,int32_t),0x100060b5u),
    ENTRY(int32_t (*)(void *,void *,uint32_t,int32_t),0x1000625du),
    ENTRY(void (*)(void *),0x10006395u),
    ENTRY(void (*)(void),0x10005d6du),
    ENTRY(void (*)(void),0x10005d91u),
    ENTRY(void *(*)(void),0x100083c5u),
    ENTRY(int32_t (*)(void),0x1000826du),
    current_ipsr
};
