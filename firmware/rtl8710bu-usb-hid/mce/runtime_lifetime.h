/* SPDX-License-Identifier: MIT */
#ifndef MCE_RUNTIME_LIFETIME_H
#define MCE_RUNTIME_LIFETIME_H
#include <stdint.h>
typedef struct {
    uint32_t magic,version,feeds,last_feed_tick,observed_tick;
    uint32_t healthy_passes,blocked_passes,blocked_reason;
} mce_lifetime_status_t;
extern volatile mce_lifetime_status_t mce_lifetime_status;
/* Called only after the USB owner has polled its own queues and leases. */
void mce_lifetime_poll(uint32_t owner_ready,uint32_t probe_error,
                       uint32_t stop_requested,uint32_t dma_errors);
#endif
