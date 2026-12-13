/* SPDX-License-Identifier: MIT */
#ifndef RWK_PROVISION_V2_H
#define RWK_PROVISION_V2_H
#include <stddef.h>
#include "provision.h"
#define RWK_PROVISION_V2_SIZE 164u
typedef struct {
    rwk_config network;
    uint8_t generation_tag[16];
} rwk_config_v2;
/* RWC2 adds the persistent nonce-generation tag. RWC1 is not silently
 * upgraded: its lack of this field cannot satisfy the nonce boot contract.
 * CRC detects storage errors, not adversarial configuration changes.
 * Failure leaves the caller's output untouched.
 */
int rwk_config_decode_v2(const uint8_t *blob,size_t length,rwk_config_v2 *out);
#endif
