/* SPDX-License-Identifier: MIT */
#ifndef RWK_MCE_CONTROL_H
#define RWK_MCE_CONTROL_H
#include "control.h"
#include "mce_service.h"

/* Portable, SINGLE-OWNER coordinator. The same foreground task must own this
 * object and every call to its mce_service. A future network task must marshal
 * requests to that owner and wait for the actual result; it cannot call here
 * concurrently. No RTOS, USB, radio, provisioning writes or weak backend
 * overrides are supplied. A successful response means queue acceptance, not
 * delivery to an operating system.
 */
typedef struct {
    rwk_control control;
    mce_service *service;
    int (*nonce)(void *,uint8_t *,size_t);
    void *nonce_user;
    uint8_t input_session,initialized;
} rwk_mce_control;
#define RWK_MCE_CONTROL_INITIALIZER {0}

/* Production must pass a reviewed nonce source. The persistent counter
 * adapter is usable only after its trusted-boot/provisioning contract passes;
 * no default PRNG or live hardware adapter is selected by this module.
 * The object MUST start zero-initialized (RWK_MCE_CONTROL_INITIALIZER), or be
 * an object previously managed by these APIs. Reconfiguration first revokes
 * the previous session, including on invalid new arguments. After failure,
 * keep polling: the previous service is retained ONLY to drain its release.
 * Do not free/swap an old service until its owner has drained neutral input.
 */
int rwk_mce_control_init(rwk_mce_control *state,mce_service *service,
                         const uint8_t key[32],
                         int (*nonce)(void *,uint8_t *,size_t),void *nonce_user);
int rwk_mce_control_receive(rwk_mce_control *state,const uint8_t *request,
                            size_t length,uint32_t now_ms,uint8_t response[88]);
/* Call independently of network traffic, target every1ms. Handles the750ms
 * lease and80ms held-input refresh. USB/RX loss terminates the old session;
 * reconnect requires a fresh authenticated HELLO, not a cached retry. */
int rwk_mce_control_poll(rwk_mce_control *state,uint32_t now_ms);
void rwk_mce_control_stop(rwk_mce_control *state);
#endif
