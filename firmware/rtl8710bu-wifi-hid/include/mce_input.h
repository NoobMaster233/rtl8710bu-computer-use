/* SPDX-License-Identifier: MIT */
#ifndef RWK_MCE_INPUT_H
#define RWK_MCE_INPUT_H
#include <stddef.h>
#include <stdint.h>

#define MCE_INPUT_EINVAL (-22)
#define MCE_INPUT_ENOTSUP (-95)
#define MCE_INPUT_EBUSY (-16)
#define MCE_INPUT_REFRESH_MS 80u
#define MCE_INPUT_BATCH_BYTES 384u

/* 0: legacy, 1: v21 shared retry counter, 2: v22 independent channel retries.
 * Only neutral states are resent, never movement or nonzero key presses. */
#ifndef MCE_NEUTRAL_RETRY
#define MCE_NEUTRAL_RETRY 0
#endif

/* The callback accepts the ENTIRE batch atomically or returns an error.
 * It must copy the bytes before returning. Never retain this stack pointer.
 * All API calls require one serialized owner (or a caller-provided lock).
 * A USB service must drain the resulting queue without network participation.
 */
typedef int (*mce_input_enqueue)(void *user, const uint8_t *bytes, size_t length);
typedef struct {
    mce_input_enqueue enqueue;
    void *user;
    uint32_t now, keyboard_refreshed, mouse_refreshed;
    uint8_t modifiers, first, second, buttons, release_pending;
#if MCE_NEUTRAL_RETRY == 2
    uint8_t keyboard_neutral_retries, mouse_neutral_retries;
#elif MCE_NEUTRAL_RETRY == 1
    uint8_t neutral_retries;
#endif
} mce_input;

void mce_input_init(mce_input *state, mce_input_enqueue enqueue, void *user);
int mce_input_mouse(mce_input *state, const uint8_t *report, size_t length);
int mce_input_keyboard(mce_input *state, const uint8_t *report, size_t length);
/* Even when enqueue is busy, release intent remains latched for poll retry.
 * No later press can pass until this release has been accepted by the queue.
 */
int mce_input_release(mce_input *state);
/* Call at least every10ms while active. Refreshes held keys/buttons, never
 * repeats mouse movement. A transport error is returned instead of success.
 */
int mce_input_poll(mce_input *state, uint32_t now_ms);
#endif
