/* SPDX-License-Identifier: MIT */
#ifndef MCE_RUNTIME_BOOT_STATE_H
#define MCE_RUNTIME_BOOT_STATE_H
#include <stdint.h>
#ifndef MCE_BOOT_SCHEMA_VERSION
#define MCE_BOOT_SCHEMA_VERSION 1u
#endif
#define MCE_BOOT_STATE_ADDRESS 0x10031f80u
typedef struct {
    uint32_t magic,version,failures,maintenance,healthy,serial,crc,crc_inverse;
} mce_boot_state_t;
/* SRAM crash-loop guard, never a trusted nonvolatile nonce receipt. */
int mce_boot_begin(void);
int mce_boot_mark_healthy(void);
int mce_boot_request_maintenance(void);
int mce_boot_state_ready(void);
#endif
