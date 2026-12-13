/* SPDX-License-Identifier: MIT */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "mce_service.h"

struct sink {int credits;uint8_t bytes[65536];size_t used,packets;};
static const uint8_t key[8]={3,0,0x45,0,0,0,0,0};
static unsigned checks;
#define CHECK(x) do {assert(x);checks++;} while(0)

static int send_packet(void *context,const uint8_t *bytes,size_t length)
{
    struct sink *out=context;
    CHECK(length && length<=31);
    if (!out->credits) return MCE_INPUT_EBUSY;
    if (out->credits>0) out->credits--;
    CHECK(out->used+length<=sizeof(out->bytes));
    memcpy(out->bytes+out->used,bytes,length);out->used+=length;out->packets++;
    return 0;
}

static void fresh(mce_service *s,struct sink *out,int enable)
{
    memset(s,0,sizeof(*s));memset(out,0,sizeof(*out));out->credits=-1;
    mce_service_init(s,send_packet,out);mce_service_set_transport(s,1);
    if (enable) CHECK(!mce_service_set_input_enabled(s,1));
}

static void drain(mce_service *s,uint32_t now)
{
    unsigned rounds=0;
    do {
        CHECK(!mce_service_poll(s,now));
        CHECK(++rounds<2048);
    } while(s->used || s->close_pending || s->input.release_pending || s->engine.pending_length);
}

static size_t neutral(uint8_t *out)
{
    int a=mce_mcir2_keyboard2(0,0,0,out,384);
    int b=mce_mcir2_mouse(0,0,0,out+a,384-(size_t)a);
    CHECK(a>0 && b>0);return (size_t)(a+b);
}

int main(void)
{
    mce_service s;struct sink out;uint8_t expected[384],zeros[384];
    int encoded=mce_mcir2_keyboard2(3,0x45,0,expected,sizeof(expected));
    size_t zero_length=neutral(zeros);CHECK(encoded>31);

    /* Disabled by default; a held report is refreshed after80ms, not79ms. */
    fresh(&s,&out,0);CHECK(mce_service_keyboard(&s,key,8)==MCE_INPUT_ENOTSUP);
    CHECK(!mce_service_poll(&s,0) && !out.used);
    CHECK(!mce_service_set_input_enabled(&s,1));CHECK(!mce_service_keyboard(&s,key,8));
    drain(&s,0);CHECK(out.used==(size_t)encoded && !memcmp(out.bytes,expected,out.used));
    CHECK(!mce_service_poll(&s,79) && out.used==(size_t)encoded);
    drain(&s,80);CHECK(out.used==(size_t)encoded*2 && !memcmp(out.bytes+encoded,expected,(size_t)encoded));

    /* A full queue rejects the whole batch; a blocked USB packet consumes0. */
    fresh(&s,&out,1);out.credits=0;unsigned accepted=0;
    for (;;) {
        uint8_t before[1024];memcpy(before,s.bytes,sizeof(before));
        uint16_t used=s.used,head=s.head,tail=s.tail;
        int result=mce_service_keyboard(&s,key,8);
        if (result) {
            CHECK(result==MCE_INPUT_EBUSY && s.used==used && s.head==head && s.tail==tail);
            CHECK(!memcmp(before,s.bytes,sizeof(before)));break;
        }
        accepted++;CHECK(accepted<32);
    }
    uint16_t used=s.used,head=s.head;
    CHECK(mce_service_poll(&s,0)==MCE_INPUT_EBUSY && s.used==used && s.head==head && !out.used);
    out.credits=-1;drain(&s,0);CHECK(out.used==(size_t)encoded*accepted);
    for(unsigned n=0;n<accepted;n++)CHECK(!memcmp(out.bytes+n*(size_t)encoded,expected,(size_t)encoded));
    /* Exercise both queue wrap points with real encoder data. */
    for(unsigned n=0;n<256;n++) {
        size_t before=out.used;CHECK(!mce_service_keyboard(&s,key,8));drain(&s,0);
        CHECK(out.used-before==(size_t)encoded && !memcmp(out.bytes+before,expected,(size_t)encoded));
    }

    /* Pending command responses take precedence and are never swallowed. */
    fresh(&s,&out,1);CHECK(!mce_service_keyboard(&s,key,8));out.credits=0;used=s.used;
    const uint8_t version[2]={0xff,0x22};
    CHECK(mce_service_receive(&s,version,2)==2 && s.engine.pending_length==3);
    CHECK(mce_service_poll(&s,0)==MCE_INPUT_EBUSY && s.used==used && !out.used);
    out.credits=1;CHECK(mce_service_poll(&s,0)==MCE_INPUT_EBUSY && s.used==used);
    CHECK(out.used==3 && !memcmp(out.bytes,"\xff\x22\x01",3));
    out.credits=-1;drain(&s,0);CHECK(out.used==(size_t)encoded+3 && !memcmp(out.bytes+3,expected,(size_t)encoded));

    /* Release cancels unsent presses and remains first during BUSY. */
    fresh(&s,&out,1);out.credits=0;
    while (!mce_service_keyboard(&s,key,8)) {}
    CHECK(!mce_service_release(&s) && s.used==zero_length && !s.input.first && !s.input.modifiers);
    CHECK(mce_service_poll(&s,0)==MCE_INPUT_EBUSY && s.used==zero_length);
    CHECK(!mce_service_set_input_enabled(&s,0));used=s.used;head=s.head;
    CHECK(!mce_service_set_input_enabled(&s,0) && s.used==used && s.head==head);
    CHECK(mce_service_keyboard(&s,key,8)==MCE_INPUT_ENOTSUP);
    out.credits=-1;drain(&s,0);CHECK(out.used==zero_length && !memcmp(out.bytes,zeros,zero_length));

    /* RX-off cannot discard an accepted-but-unsent release. */
    fresh(&s,&out,1);CHECK(!mce_service_keyboard(&s,key,8));CHECK(!mce_service_release(&s));
    CHECK(s.used && !s.input.release_pending);
    const uint8_t rx_off[3]={0x9f,0x14,0},rx_on[3]={0x9f,0x14,1};
    CHECK(mce_service_receive(&s,rx_off,3)==3 && !s.used && s.input.release_pending && !s.input_enabled);
    CHECK(mce_service_poll(&s,0)==MCE_INPUT_ENOTSUP && out.used==3);
    CHECK(mce_service_receive(&s,rx_on,3)==3 && !s.input_enabled);
    drain(&s,0);CHECK(out.used==6+zero_length && !memcmp(out.bytes+6,zeros,zero_length));
    CHECK(mce_service_keyboard(&s,key,8)==MCE_INPUT_ENOTSUP);

    /* Off+on inside one host transfer must not hide the release transition. */
    fresh(&s,&out,1);CHECK(!mce_service_keyboard(&s,key,8));
    const uint8_t both[6]={0x9f,0x14,0,0x9f,0x14,1};
    CHECK(mce_service_receive(&s,both,6)==6 && s.input.release_pending && !s.input_enabled && !s.used);
    drain(&s,0);CHECK(out.used==6+zero_length && !memcmp(out.bytes+6,zeros,zero_length));

    /* End an already-started raw stream before prioritizing neutral state. */
    fresh(&s,&out,1);CHECK(!mce_service_keyboard(&s,key,8));CHECK(!mce_service_poll(&s,0));
    CHECK(s.frame_open && s.used);size_t first=out.used;
    CHECK(!mce_service_release(&s) && s.close_pending);
    CHECK(!mce_service_poll(&s,0) && out.used==first+1 && out.bytes[first]==0x80);
    drain(&s,0);CHECK(out.used==first+1+zero_length && !memcmp(out.bytes+first+1,zeros,zero_length));

    /* Disconnect preserves release intent; reconnect never re-enables press. */
    fresh(&s,&out,1);CHECK(!mce_service_keyboard(&s,key,8));drain(&s,0);
    mce_service_set_transport(&s,0);CHECK(s.input.release_pending && !s.input_enabled && !s.used);
    CHECK(mce_service_poll(&s,0)==MCE_INPUT_ENOTSUP);first=out.used;
    mce_service_set_transport(&s,1);CHECK(!s.input_enabled && s.input.release_pending);
    CHECK(mce_service_keyboard(&s,key,8)==MCE_INPUT_ENOTSUP);drain(&s,0);
    CHECK(out.used==first+zero_length && !memcmp(out.bytes+first,zeros,zero_length));

    /* ±127 movement is accepted atomically as three MCIR2 mouse frames. */
    fresh(&s,&out,1);const uint8_t mouse[3]={1,127,127};
    CHECK(!mce_service_mouse(&s,mouse,3));size_t total=0;
    int n=mce_mcir2_mouse(63,63,1,expected,sizeof(expected));CHECK(n>0);total=(size_t)n;
    n=mce_mcir2_mouse(63,63,1,expected+total,sizeof(expected)-total);CHECK(n>0);total+=(size_t)n;
    n=mce_mcir2_mouse(1,1,1,expected+total,sizeof(expected)-total);CHECK(n>0);total+=(size_t)n;
    drain(&s,0);CHECK(out.used==total && !memcmp(out.bytes,expected,total));

    printf("PASS:9 service scenarios,%u assertions,256 ring-wrap reports; no hardware\n",checks);
    return 0;
}
