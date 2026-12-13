/* SPDX-License-Identifier: MIT
 * Not connected to a live device. Existing no-input probes do not use this.
 */
#include "mce_service.h"

static int control_send(void *context,const uint8_t *bytes,size_t length)
{
    mce_service *s=context;
    int result=s->send(s->user,bytes,length);
    if (!result) s->control_packets++;
    else s->busy_retries++;
    return result;
}

static int enqueue_input(void *context,const uint8_t *bytes,size_t length)
{
    mce_service *s=context;
    size_t at=0;
    uint8_t last=0;
    if (!s->active || !s->engine.rx_mask ||
        (!s->input_enabled && !s->input.release_pending)) return MCE_INPUT_ENOTSUP;
    if (!bytes || !length || length>MCE_INPUT_BATCH_BYTES) return MCE_INPUT_EINVAL;
    /* Only complete raw packets. Samples may contain any8-bit value; inspect
     * headers at packet boundaries rather than scanning sample bytes. */
    while (at<length) {
        last=bytes[at];
        if (last<0x80u || last>0x9eu) return MCE_INPUT_EINVAL;
        size_t packet=1u+(last&31u);
        if (packet>length-at) return MCE_INPUT_EINVAL;
        at+=packet;
    }
    if (last!=0x80u) return MCE_INPUT_EINVAL;
    if (length>MCE_SERVICE_QUEUE_BYTES-s->used) {
        s->busy_retries++;
        return MCE_INPUT_EBUSY;
    }
    for (size_t n=0;n<length;n++) {
        s->bytes[s->tail]=bytes[n];
        s->tail=(uint16_t)((s->tail+1u)&(MCE_SERVICE_QUEUE_BYTES-1u));
    }
    s->used=(uint16_t)(s->used+length);
    if (s->used>s->high_water) s->high_water=s->used;
    s->accepted_batches++;
    return 0;
}

static void cancel_unsent(mce_service *s)
{
    s->head=0;s->tail=0;s->used=0;
    /* End a partially submitted waveform before a replacement release. */
    if (s->frame_open) s->close_pending=1;
}

static int safety_release(mce_service *s)
{
    cancel_unsent(s);
    /* release_pending survives inactive USB/RX, even if a previous release
     * had already been accepted into the queue that was just cancelled. */
    return mce_input_release(&s->input);
}

void mce_service_init(mce_service *s,mce_emit_fn send,void *user)
{
    if (!s) return;
    s->send=send;s->user=user;
    s->head=0;s->tail=0;s->used=0;s->high_water=0;
    s->active=0;s->input_enabled=0;s->frame_open=0;s->close_pending=0;
    s->accepted_batches=0;s->input_packets=0;s->control_packets=0;s->busy_retries=0;
    mce_engine_init(&s->engine);
    mce_input_init(&s->input,enqueue_input,s);
}

void mce_service_set_transport(mce_service *s,int active)
{
    if (!s || s->active==(active!=0)) return;
    s->active=(uint8_t)(active!=0);s->input_enabled=0;
    if (!s->active) {
        int needed=s->used || s->frame_open || s->input.modifiers || s->input.first ||
                   s->input.second || s->input.buttons || s->input.release_pending;
        cancel_unsent(s);
        /* A different USB session has no old partial byte stream. Neutral
         * key/button state still must be resent if an earlier press existed. */
        s->frame_open=0;s->close_pending=0;
        if (needed) (void)mce_input_release(&s->input);
    }
    mce_engine_init(&s->engine);
}

int mce_service_set_input_enabled(mce_service *s,int enabled)
{
    if (!s || !s->send) return MCE_INPUT_EINVAL;
    if (enabled) {
        if (!s->active || !s->engine.rx_mask) return MCE_INPUT_ENOTSUP;
        s->input_enabled=1;
        return 0;
    }
    int was_enabled=s->input_enabled;
    s->input_enabled=0;
    if (!was_enabled) return s->input.release_pending?MCE_INPUT_EBUSY:0;
    return safety_release(s);
}

int mce_service_keyboard(mce_service *s,const uint8_t *report,size_t length)
{
    if (!s || !s->active || !s->input_enabled || !s->engine.rx_mask) return MCE_INPUT_ENOTSUP;
    return mce_input_keyboard(&s->input,report,length);
}

int mce_service_mouse(mce_service *s,const uint8_t *report,size_t length)
{
    if (!s || !s->active || !s->input_enabled || !s->engine.rx_mask) return MCE_INPUT_ENOTSUP;
    return mce_input_mouse(&s->input,report,length);
}

int mce_service_release(mce_service *s)
{
    if (!s) return MCE_INPUT_EINVAL;
    return safety_release(s);
}

size_t mce_service_receive(mce_service *s,const uint8_t *bytes,size_t length)
{
    if (!s || !s->active || !s->send || (!bytes && length)) return 0;
    size_t used=0;
    /* Observe each completed command, including RX-off followed by RX-on in
     * the SAME host transfer. Looking only at the final mask loses releases. */
    do {
        uint8_t before=s->engine.rx_mask;
        size_t take=mce_engine_consume(&s->engine,length?bytes+used:0,
                                      length?1u:0u,control_send,s);
        if (before && !s->engine.rx_mask) {
            s->input_enabled=0;
            (void)safety_release(s);
        }
        if (!take) break;
        used+=take;
    } while (used<length);
    return used;
}

int mce_service_poll(mce_service *s,uint32_t now_ms)
{
    uint8_t packet[31];
    if (!s || !s->active || !s->send) return MCE_INPUT_ENOTSUP;
    (void)mce_engine_consume(&s->engine,0,0,control_send,s);
    if (s->engine.pending_length) return MCE_INPUT_EBUSY;
    int refreshed=mce_input_poll(&s->input,now_ms);
    if (!s->engine.rx_mask) return refreshed;
    if (s->close_pending) {
        uint8_t end=0x80;
        int result=s->send(s->user,&end,1);
        if (result) {s->busy_retries++;return result;}
        s->close_pending=0;s->frame_open=0;s->input_packets++;
        return 0;
    }
    if (!s->used) return refreshed;
    size_t length=1u+(s->bytes[s->head]&31u);
    if (length>sizeof(packet) || length>s->used) return MCE_INPUT_EINVAL;
    for (size_t n=0;n<length;n++) packet[n]=s->bytes[(s->head+n)&(MCE_SERVICE_QUEUE_BYTES-1u)];
    int result=s->send(s->user,packet,length);
    if (result) {s->busy_retries++;return result;}
    s->head=(uint16_t)((s->head+length)&(MCE_SERVICE_QUEUE_BYTES-1u));
    s->used=(uint16_t)(s->used-length);s->frame_open=(uint8_t)(packet[0]!=0x80u);
    s->input_packets++;
    return 0;
}
