/* SPDX-License-Identifier: MIT */
#ifndef RTL8710BU_MCE_SERVICE_H
#define RTL8710BU_MCE_SERVICE_H
#include <stddef.h>
#include <stdint.h>
#include "mce_codec.h"
#include "mce_input.h"

#define MCE_SERVICE_QUEUE_BYTES 1024u

/* Portable foreground service; no USB/MMIO/RTOS or network calls.
 * ALL calls, including report requests, require the SAME serialized owner.
 * send() copies/accepts a whole packet or returns an error without consuming
 * it. It must not re-enter this service. The future OEM task/queue wrapper is
 * not supplied here. Never call these functions from a second RTOS task/IRQ.
 */
typedef struct {
    struct mce_engine engine;
    mce_input input;
    mce_emit_fn send;
    void *user;
    uint8_t bytes[MCE_SERVICE_QUEUE_BYTES];
    uint16_t head,tail,used,high_water;
    uint8_t active,input_enabled,frame_open,close_pending;
    uint32_t accepted_batches,input_packets,control_packets,busy_retries;
} mce_service;

void mce_service_init(mce_service *s,mce_emit_fn send,void *user);
/* Reset/USB disconnect disables input. A previously needed zero report stays
 * latched in the adapter until a live receiver can accept it again. */
void mce_service_set_transport(mce_service *s,int active);
/* Enabling requires an authenticated control session in the caller and a
 * configured, validated transport. Disabled by default, including reconnect.
 * Disabling cancels unsent presses and prioritizes neutral release reports. */
int mce_service_set_input_enabled(mce_service *s,int enabled);
int mce_service_keyboard(mce_service *s,const uint8_t *report,size_t length);
int mce_service_mouse(mce_service *s,const uint8_t *report,size_t length);
int mce_service_release(mce_service *s);
/* Receive may consume only a prefix on BUSY. Caller retains/retries the rest.
 * Host RX-disable disables input and latches release, requiring explicit
 * authenticated re-enable after RX returns. */
size_t mce_service_receive(mce_service *s,const uint8_t *bytes,size_t length);
/* Call regularly from the USB owner (target ~1ms), even without network work.
 * Holds refresh at80ms; control replies precede input; at most one complete
 * raw MCE packet (<=31B) is submitted per call. BUSY never drops bytes. */
int mce_service_poll(mce_service *s,uint32_t now_ms);
#endif
