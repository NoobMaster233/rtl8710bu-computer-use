/* SPDX-License-Identifier: MIT */
#include "mce_input.h"
#include "mce_codec.h"

static int queue(mce_input *s, const uint8_t *bytes, size_t length)
{
    if (!s || !s->enqueue) return MCE_INPUT_ENOTSUP;
    return s->enqueue(s->user, bytes, length);
}

void mce_input_init(mce_input *s, mce_input_enqueue enqueue, void *user)
{
    if (!s) return;
    s->enqueue=enqueue;s->user=user;s->now=0;s->keyboard_refreshed=0;s->mouse_refreshed=0;
    s->modifiers=0;s->first=0;s->second=0;s->buttons=0;s->release_pending=0;
#if MCE_NEUTRAL_RETRY == 2
    s->keyboard_neutral_retries=0;s->mouse_neutral_retries=0;
#elif MCE_NEUTRAL_RETRY == 1
    s->neutral_retries=0;
#endif
}

static int flush_release(mce_input *s)
{
    uint8_t bytes[MCE_INPUT_BATCH_BYTES];
    int first,second,result;
    if (!s) return MCE_INPUT_EINVAL;
    if (!s->release_pending) return 0;
#if MCE_NEUTRAL_RETRY == 2
    first=second=0;
    if (s->release_pending&1u) {
        first=mce_mcir2_keyboard2(0,0,0,bytes,sizeof(bytes));
        if (first<0) return MCE_INPUT_EINVAL;
    }
    if (s->release_pending&2u) {
        second=mce_mcir2_mouse(0,0,0,bytes+first,sizeof(bytes)-(size_t)first);
        if (second<0) return MCE_INPUT_EINVAL;
    }
    result=queue(s,bytes,(size_t)(first+second));
    if (!result) {
        if (s->release_pending&1u) s->keyboard_refreshed=s->now;
        if (s->release_pending&2u) s->mouse_refreshed=s->now;
        s->release_pending=0;
    }
#else
    first=mce_mcir2_keyboard2(0,0,0,bytes,sizeof(bytes));
    if (first<0) return MCE_INPUT_EINVAL;
    second=mce_mcir2_mouse(0,0,0,bytes+first,sizeof(bytes)-(size_t)first);
    if (second<0) return MCE_INPUT_EINVAL;
    result=queue(s,bytes,(size_t)(first+second));
    if (!result) {s->release_pending=0;s->keyboard_refreshed=s->now;s->mouse_refreshed=s->now;}
#endif
    return result;
}

int mce_input_release(mce_input *s)
{
    if (!s) return MCE_INPUT_EINVAL;
    s->modifiers=0;s->first=0;s->second=0;s->buttons=0;s->release_pending=1;
#if MCE_NEUTRAL_RETRY == 2
    s->release_pending=3;
    s->keyboard_neutral_retries=4;s->mouse_neutral_retries=4;
#elif MCE_NEUTRAL_RETRY == 1
    s->neutral_retries=4;
#endif
    return flush_release(s);
}

int mce_input_keyboard(mce_input *s,const uint8_t *report,size_t length)
{
    uint8_t bytes[MCE_INPUT_BATCH_BYTES],mods,first=0,second=0;
    int encoded,result;
    if (!s || !report || length!=8 || report[1]) return MCE_INPUT_EINVAL;
    mods=report[0];
    for (size_t n=2;n<8;n++) {
        uint8_t key=report[n];
        if (!key) continue;
        if (key>=0xe0 && key<=0xe7) {mods|=(uint8_t)(1u<<(key-0xe0));continue;}
        if (key<4) return MCE_INPUT_EINVAL;
        if (key>0x91) return MCE_INPUT_ENOTSUP;
        if (key==first || key==second) return MCE_INPUT_EINVAL;
        if (!first) first=key;
        else if (!second) second=key;
        else return MCE_INPUT_ENOTSUP;
    }
    result=flush_release(s);
    if (result) return result;
    encoded=mce_mcir2_keyboard2(mods,first,second,bytes,sizeof(bytes));
    if (encoded<0) return MCE_INPUT_EINVAL;
    result=queue(s,bytes,(size_t)encoded);
    if (!result) {
        s->modifiers=mods;s->first=first;s->second=second;s->keyboard_refreshed=s->now;
#if MCE_NEUTRAL_RETRY == 2
        s->keyboard_neutral_retries=(mods || first || second)?0:4;
#elif MCE_NEUTRAL_RETRY == 1
        s->neutral_retries=0;
#endif
    }
    return result;
}

static int step(int value) {return value>63?63:value < -63?-63:value;}

int mce_input_mouse(mce_input *s,const uint8_t *report,size_t length)
{
    uint8_t bytes[MCE_INPUT_BATCH_BYTES];
    size_t used=0;
    int dx,dy,result;
    if (!s || !report || length!=3 || report[1]==0x80 || report[2]==0x80) return MCE_INPUT_EINVAL;
    if (report[0]&~3u) return MCE_INPUT_ENOTSUP;
    dx=(int)(int8_t)report[1];dy=(int)(int8_t)report[2];
    do {
        int x=step(dx),y=step(dy);
        int encoded=mce_mcir2_mouse(x,y,report[0],bytes+used,sizeof(bytes)-used);
        if (encoded<0) return MCE_INPUT_EINVAL;
        used+=(size_t)encoded;dx-=x;dy-=y;
    } while(dx || dy);
    result=flush_release(s);
    if (result) return result;
    result=queue(s,bytes,used);
    if (!result) {
        s->buttons=report[0];s->mouse_refreshed=s->now;
#if MCE_NEUTRAL_RETRY == 2
        s->mouse_neutral_retries=report[0]?0:4;
#elif MCE_NEUTRAL_RETRY == 1
        s->neutral_retries=0;
#endif
    }
    return result;
}

int mce_input_poll(mce_input *s,uint32_t now_ms)
{
    uint8_t bytes[MCE_INPUT_BATCH_BYTES];
    size_t used=0;
    int encoded,result,keyboard_due,mouse_due;
    if (!s) return MCE_INPUT_EINVAL;
    s->now=now_ms;
#if MCE_NEUTRAL_RETRY == 2
    if (!(s->release_pending&1u) && s->keyboard_neutral_retries &&
            (uint32_t)(now_ms-s->keyboard_refreshed)>=MCE_INPUT_REFRESH_MS) {
        s->release_pending|=1u;s->keyboard_neutral_retries--;
    }
    if (!(s->release_pending&2u) && s->mouse_neutral_retries &&
            (uint32_t)(now_ms-s->mouse_refreshed)>=MCE_INPUT_REFRESH_MS) {
        s->release_pending|=2u;s->mouse_neutral_retries--;
    }
#elif MCE_NEUTRAL_RETRY == 1
    if (!s->release_pending && s->neutral_retries &&
            (uint32_t)(now_ms-s->keyboard_refreshed)>=MCE_INPUT_REFRESH_MS) {
        s->release_pending=1;
        s->neutral_retries--;
    }
#endif
    result=flush_release(s);
    if (result) return result;
    keyboard_due=(s->modifiers || s->first || s->second) &&
                 (uint32_t)(now_ms-s->keyboard_refreshed)>=MCE_INPUT_REFRESH_MS;
    mouse_due=s->buttons && (uint32_t)(now_ms-s->mouse_refreshed)>=MCE_INPUT_REFRESH_MS;
    if (!keyboard_due && !mouse_due) return 0;
    if (keyboard_due) {
        encoded=mce_mcir2_keyboard2(s->modifiers,s->first,s->second,bytes,sizeof(bytes));
        if (encoded<0) return MCE_INPUT_EINVAL;
        used=(size_t)encoded;
    }
    if (mouse_due) {
        encoded=mce_mcir2_mouse(0,0,s->buttons,bytes+used,sizeof(bytes)-used);
        if (encoded<0) return MCE_INPUT_EINVAL;
        used+=(size_t)encoded;
    }
    result=queue(s,bytes,used);
    if (!result) {
        if (keyboard_due) s->keyboard_refreshed=s->now;
        if (mouse_due) s->mouse_refreshed=s->now;
    }
    return result;
}
