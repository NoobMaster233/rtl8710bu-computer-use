/* SPDX-License-Identifier: MIT */
#include "runtime_boot_state.h"
#define MAGIC (0x30425441u+MCE_BOOT_SCHEMA_VERSION*0x01000000u)
static volatile mce_boot_state_t *const state=(volatile mce_boot_state_t *)(uintptr_t)MCE_BOOT_STATE_ADDRESS;
static uint32_t crc(const mce_boot_state_t *s) {
    uint32_t result=~0u;
    const uint8_t *bytes=(const uint8_t *)&s->version;
    for(unsigned n=0;n<20;n++) {
        result^=bytes[n];
        for(unsigned bit=0;bit<8;bit++)result=(result>>1)^(0xedb88320u&(0u-(result&1u)));
    }
    return ~result;
}
static int load(mce_boot_state_t *out) {
    uint32_t *p=(uint32_t *)out;
    for(unsigned n=0;n<8;n++)p[n]=((volatile uint32_t *)state)[n];
    return out->magic==MAGIC && out->version==MCE_BOOT_SCHEMA_VERSION && out->failures<=3 &&
        out->maintenance<=1 && out->healthy<=1 && out->crc_inverse==~out->crc && out->crc==crc(out);
}
static void save(mce_boot_state_t *s) {
    s->magic=MAGIC;s->version=MCE_BOOT_SCHEMA_VERSION;s->crc=crc(s);s->crc_inverse=~s->crc;
    state->magic=0;
    for(unsigned n=1;n<8;n++)((volatile uint32_t *)state)[n]=((uint32_t *)s)[n];
    __asm volatile("dmb":::"memory");state->magic=MAGIC;__asm volatile("dmb":::"memory");
}
int mce_boot_begin(void) {
    mce_boot_state_t s;
    if(!load(&s)) {s.version=MCE_BOOT_SCHEMA_VERSION;s.failures=0;s.maintenance=0;s.healthy=0;s.serial=0;}
    if(s.maintenance) {s.maintenance=0;s.failures=0;s.healthy=0;s.serial++;save(&s);return 0;}
    if(s.failures>=3)return 0;
    s.failures++;s.healthy=0;s.serial++;save(&s);return 1;
}
int mce_boot_mark_healthy(void) {
    mce_boot_state_t s;
    if(!load(&s)||s.maintenance)return 0;
    if(!s.healthy||s.failures) {s.failures=0;s.healthy=1;s.serial++;save(&s);}
    return 1;
}
int mce_boot_request_maintenance(void) {
    mce_boot_state_t s;
    if(!load(&s))return 0;
    s.maintenance=1;s.failures=0;s.healthy=0;s.serial++;save(&s);return 1;
}
int mce_boot_state_ready(void) {
    mce_boot_state_t s;return load(&s)&&!s.maintenance&&s.failures>=1&&s.failures<=3;
}
