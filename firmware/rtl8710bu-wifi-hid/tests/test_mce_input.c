/* SPDX-License-Identifier: GPL-2.0-only
 * Offline integration tests include the generated, original Linux oracle.
 * Kernel scheduling and actual input delivery remain shimmed by that oracle.
 */
#define main codec_reference_main
#include "../../rtl8710bu-usb-hid/mce/build-offline/linux_oracle.c"
#undef main
#include "mce_input.h"

static unsigned queue_calls, rejected_calls, adapter_cases, chunk_size=7;
static int blocked;
#if MCE_NEUTRAL_RETRY
static unsigned drop_batches;
#endif
static int enqueue_batch(void *user,const uint8_t *bytes,size_t n)
{
    (void)user;
    assert(n && n<=MCE_INPUT_BATCH_BYTES);
    if (blocked) {rejected_calls++;return MCE_INPUT_EBUSY;}
    queue_calls++;
#if MCE_NEUTRAL_RETRY
    if (drop_batches) {drop_batches--;return 0;}
#endif
    feed(bytes,n,chunk_size,false);
    return 0;
}

static void begin(mce_input *s)
{
    reset();blocked=0;queue_calls=rejected_calls=0;
#if MCE_NEUTRAL_RETRY
    drop_batches=0;
#endif
    mce_input_init(s,enqueue_batch,NULL);
}

int main(void)
{
    static const int moves[]={-127,-64,-63,-1,0,1,63,64,127};
    static const unsigned chunks[]={1,7,64};
    mce_input s;
    for (unsigned c=0;c<3;c++) for (unsigned x=0;x<9;x++) for (unsigned y=0;y<9;y++)
    for (unsigned b=0;b<4;b++) {
        uint8_t report[3]={(uint8_t)b,(uint8_t)moves[x],(uint8_t)moves[y]};
        chunk_size=chunks[c];begin(&s);
        assert(mce_input_mouse(&s,report,3)==0 && queue_calls==1);
        assert(decode_errors==0 && decoded>=1 && decoded<=3);
        assert(input.rel[REL_X]==moves[x] && input.rel[REL_Y]==moves[y]);
        assert(input.keys[BTN_LEFT]==!!(b&1) && input.keys[BTN_RIGHT]==!!(b&2));
        unsigned count=queue_calls;
        assert(mce_input_poll(&s,79)==0 && queue_calls==count);
#if MCE_NEUTRAL_RETRY == 2
        assert(mce_input_poll(&s,80)==0 && queue_calls==count+1u);
#else
        assert(mce_input_poll(&s,80)==0 && queue_calls==count+(b?1u:0u));
#endif
        assert(input.rel[REL_X]==moves[x] && input.rel[REL_Y]==moves[y]);
        adapter_cases++;
    }
    chunk_size=7;
    for (unsigned mods=0;mods<256;mods++) {
        uint8_t report[8]={(uint8_t)mods,0,4,(uint8_t)(5+mods%140),0,0,0,0};
        begin(&s);assert(mce_input_keyboard(&s,report,8)==0 && queue_calls==1);
        assert(decoded==1 && decode_errors==0);
        assert(last.rc_proto==RC_PROTO_MCIR2_KBD);
        assert(last.scancode==((uint32_t)report[3]<<16|4u<<8|mods));
        assert(mce_input_poll(&s,80)==0 && queue_calls==2);
        assert(mce_input_release(&s)==0 && !s.release_pending);
        assert(!input.keys[kbd_keycodes[4]] && !input.keys[kbd_keycodes[report[3]]]);
        for (unsigned m=0;m<8;m++) assert(!input.keys[kbd_keycodes[0xe0+m]]);
        adapter_cases++;
    }
    /* A queued release must survive backpressure and precede a later press. */
    uint8_t key[8]={0,0,4,0,0,0,0,0},mouse[3]={1,10,20};
    begin(&s);assert(!mce_input_keyboard(&s,key,8));
    blocked=1;assert(mce_input_release(&s)==MCE_INPUT_EBUSY && s.release_pending);
    assert(mce_input_poll(&s,100)==MCE_INPUT_EBUSY && s.release_pending);
    assert(mce_input_mouse(&s,mouse,3)==MCE_INPUT_EBUSY && queue_calls==1 && !s.buttons);
    blocked=0;assert(!mce_input_poll(&s,101) && !s.release_pending && queue_calls==2);
    assert(!input.keys[kbd_keycodes[4]]);
    assert(!mce_input_mouse(&s,mouse,3) && queue_calls==3);adapter_cases++;
    /* Queue rejection does not acquire a hold or apply any partial movement. */
    begin(&s);blocked=1;
    assert(mce_input_keyboard(&s,key,8)==MCE_INPUT_EBUSY && !s.first && !s.modifiers);
    assert(mce_input_mouse(&s,mouse,3)==MCE_INPUT_EBUSY && !s.buttons);
    assert(!queue_calls && !input.rel[REL_X] && !input.rel[REL_Y]);adapter_cases++;
    /* Frequent mouse traffic cannot starve refresh of an independently held key. */
    begin(&s);assert(!mce_input_keyboard(&s,key,8));
    for (unsigned now=10;now<=80;now+=10) {
        assert(!mce_input_poll(&s,now));assert(!mce_input_mouse(&s,mouse,3));
    }
    assert(s.keyboard_refreshed==80 && s.mouse_refreshed==80);
    assert(input.rel[REL_X]==80 && input.rel[REL_Y]==160);adapter_cases++;
    /* Symmetric timer ownership: keyboard changes do not starve mouse buttons. */
    begin(&s);assert(!mce_input_mouse(&s,mouse,3));
    for (unsigned now=10;now<=80;now+=10) {
        assert(!mce_input_poll(&s,now));assert(!mce_input_keyboard(&s,key,8));
    }
    assert(s.keyboard_refreshed==80 && s.mouse_refreshed==80);
    assert(input.rel[REL_X]==10 && input.rel[REL_Y]==20);adapter_cases++;
    /* Wrapping the millisecond counter preserves the exact refresh deadline. */
    begin(&s);assert(!mce_input_poll(&s,0xfffffff0u));assert(!mce_input_keyboard(&s,key,8));
    assert(!mce_input_poll(&s,0x3fu) && queue_calls==1);
    assert(!mce_input_poll(&s,0x40u) && queue_calls==2);adapter_cases++;
    /* Convert explicit modifier usages, rather than truncating them to key slots. */
    uint8_t modkeys[8]={0,0,0xe0,0xe7,4,5,0,0};
    begin(&s);assert(!mce_input_keyboard(&s,modkeys,8));
    assert(last.scancode==(5u<<16|4u<<8|0x81u));adapter_cases++;
    /* Unsupported functions and malformed reports produce no queue side effects. */
    uint8_t too_many[8]={0,0,4,5,6,0,0,0},unknown[8]={0,0,0x92,0,0,0,0,0};
    uint8_t rollover[8]={0,0,1,0,0,0,0,0},duplicate[8]={0,0,4,4,0,0,0,0};
    uint8_t middle[3]={4,0,0},minus128[3]={0,0x80,0};
    begin(&s);
    assert(mce_input_keyboard(&s,too_many,8)==MCE_INPUT_ENOTSUP);
    assert(mce_input_keyboard(&s,unknown,8)==MCE_INPUT_ENOTSUP);
    assert(mce_input_keyboard(&s,rollover,8)==MCE_INPUT_EINVAL);
    assert(mce_input_keyboard(&s,duplicate,8)==MCE_INPUT_EINVAL);
    assert(mce_input_mouse(&s,middle,3)==MCE_INPUT_ENOTSUP);
    assert(mce_input_mouse(&s,minus128,3)==MCE_INPUT_EINVAL);
    assert(!queue_calls);adapter_cases++;
    mce_input_init(&s,NULL,NULL);
    assert(mce_input_keyboard(&s,key,8)==MCE_INPUT_ENOTSUP);
    assert(mce_input_release(&s)==MCE_INPUT_ENOTSUP && s.release_pending);adapter_cases++;
#if MCE_NEUTRAL_RETRY
    /* A receiving host may omit complete neutral batches. The fifth attempt
     * must still clear the actual Linux decoder's key/button state. */
    for (unsigned lost=1;lost<=4;lost++) {
        begin(&s);assert(!mce_input_keyboard(&s,key,8));assert(input.keys[kbd_keycodes[4]]);
        drop_batches=lost;assert(!mce_input_release(&s));
        assert(input.keys[kbd_keycodes[4]]);
        for (unsigned now=1;now<=400;now++) assert(!mce_input_poll(&s,now));
        assert(!input.keys[kbd_keycodes[4]] && !s.release_pending);
#if MCE_NEUTRAL_RETRY == 2
        assert(!s.keyboard_neutral_retries && !s.mouse_neutral_retries);
#else
        assert(!s.neutral_retries);
#endif
        assert(!input.rel[REL_X] && !input.rel[REL_Y]);adapter_cases++;
    }
    /* Backpressure preserves a scheduled retry instead of using it up. */
    begin(&s);assert(!mce_input_keyboard(&s,key,8));drop_batches=1;assert(!mce_input_release(&s));
    blocked=1;assert(mce_input_poll(&s,80)==MCE_INPUT_EBUSY && s.release_pending);
    assert(mce_input_poll(&s,240)==MCE_INPUT_EBUSY && s.release_pending);
    blocked=0;assert(!mce_input_poll(&s,241) && !input.keys[kbd_keycodes[4]]);adapter_cases++;
    /* Old neutral retries cannot release a newer successfully accepted key. */
    uint8_t next_key[8]={0,0,5,0,0,0,0,0};
    begin(&s);assert(!mce_input_keyboard(&s,key,8));assert(!mce_input_release(&s));
    assert(!mce_input_poll(&s,40));assert(!mce_input_keyboard(&s,next_key,8));
    for (unsigned now=41;now<=500;now++) assert(!mce_input_poll(&s,now));
    assert(input.keys[kbd_keycodes[5]] && !input.keys[kbd_keycodes[4]]);adapter_cases++;
    /* A rejected new press leaves the pending neutral-delivery work intact. */
    begin(&s);assert(!mce_input_keyboard(&s,key,8));drop_batches=1;assert(!mce_input_release(&s));
    blocked=1;assert(mce_input_keyboard(&s,next_key,8)==MCE_INPUT_EBUSY);
    blocked=0;assert(!mce_input_poll(&s,80) && !input.keys[kbd_keycodes[4]]);adapter_cases++;
    /* Neutral retries release buttons without duplicating relative motion. */
    begin(&s);assert(!mce_input_mouse(&s,mouse,3));drop_batches=4;assert(!mce_input_release(&s));
    for (unsigned now=1;now<=400;now++) assert(!mce_input_poll(&s,now));
    assert(!input.keys[BTN_LEFT] && input.rel[REL_X]==10 && input.rel[REL_Y]==20);adapter_cases++;
    /* The resend interval remains valid across the32-bit clock wrap. */
    begin(&s);assert(!mce_input_poll(&s,0xfffffff0u));assert(!mce_input_keyboard(&s,key,8));
    drop_batches=1;assert(!mce_input_release(&s));assert(!mce_input_poll(&s,0x3fu));
    assert(input.keys[kbd_keycodes[4]]);assert(!mce_input_poll(&s,0x40u));
    assert(!input.keys[kbd_keycodes[4]]);adapter_cases++;
#endif
#ifdef MCE_CROSS_CHANNEL_LOSS
    /* A mouse action must not cancel delivery of a lost keyboard release. */
    begin(&s);assert(!mce_input_keyboard(&s,key,8));drop_batches=1;assert(!mce_input_release(&s));
    assert(!mce_input_poll(&s,40));assert(!mce_input_mouse(&s,mouse,3));
    for(unsigned now=41;now<=400;now++)assert(!mce_input_poll(&s,now));
    assert(!input.keys[kbd_keycodes[4]] && input.keys[BTN_LEFT]);
    assert(input.rel[REL_X]==10 && input.rel[REL_Y]==20);adapter_cases++;
    /* Symmetric loss: a new key must not cancel an old mouse release. */
    begin(&s);assert(!mce_input_mouse(&s,mouse,3));drop_batches=1;assert(!mce_input_release(&s));
    assert(!mce_input_poll(&s,40));assert(!mce_input_keyboard(&s,key,8));
    for(unsigned now=41;now<=400;now++)assert(!mce_input_poll(&s,now));
    assert(input.keys[kbd_keycodes[4]] && !input.keys[BTN_LEFT]);
    assert(input.rel[REL_X]==10 && input.rel[REL_Y]==20);adapter_cases++;
    /* Direct zero keyboard reports also own a bounded neutral retry train. */
    uint8_t zero_key[8]={0},zero_mouse[3]={0,3,4};
    begin(&s);assert(!mce_input_keyboard(&s,key,8));drop_batches=1;
    assert(!mce_input_keyboard(&s,zero_key,8));
    for(unsigned now=1;now<=400;now++)assert(!mce_input_poll(&s,now));
    assert(!input.keys[kbd_keycodes[4]]);adapter_cases++;
    /* A dropped button-release movement is not replayed by the neutral retry. */
    begin(&s);assert(!mce_input_mouse(&s,mouse,3));drop_batches=1;
    assert(!mce_input_mouse(&s,zero_mouse,3));
    for(unsigned now=1;now<=400;now++)assert(!mce_input_poll(&s,now));
    assert(!input.keys[BTN_LEFT] && input.rel[REL_X]==10 && input.rel[REL_Y]==20);adapter_cases++;
#endif
    printf("{\"passed\":true,\"adapter_cases\":%u,\"linux_reference\":true,\"actual_input\":false}\n",adapter_cases);
    return 0;
}
