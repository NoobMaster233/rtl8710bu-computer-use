/* SPDX-License-Identifier: MIT */
#include "mce_control.h"
#include <string.h>

static void wipe_key(uint8_t bytes[32])
{
    volatile uint8_t *p=bytes;
    for (unsigned i=0;i<32;i++) p[i]=0;
}
static int nonce(void *user,uint8_t *bytes,size_t length)
{
    rwk_mce_control *s=user;
    return s->nonce(s->nonce_user,bytes,length);
}
static int keyboard(void *user,const uint8_t *bytes,size_t length)
{
    rwk_mce_control *s=user;
    return mce_service_keyboard(s->service,bytes,length);
}
static int mouse(void *user,const uint8_t *bytes,size_t length)
{
    rwk_mce_control *s=user;
    return mce_service_mouse(s->service,bytes,length);
}
static void release(void *user)
{
    rwk_mce_control *s=user;
    (void)mce_service_release(s->service);
}
void rwk_mce_control_stop(rwk_mce_control *s)
{
    if (!s || !s->service) return;
    if (s->initialized) rwk_stop(&s->control);
    (void)mce_service_set_input_enabled(s->service,0);
    s->input_session=0;
}
static void reconcile_session(rwk_mce_control *s)
{
    if (s->input_session && (!s->service->active ||
            !s->service->engine.rx_mask || !s->service->input_enabled))
        rwk_mce_control_stop(s);
    if (!s->control.active && s->input_session)
        rwk_mce_control_stop(s);
}
int rwk_mce_control_init(rwk_mce_control *s,mce_service *service,
                         const uint8_t key[32],
                         int (*random)(void *,uint8_t *,size_t),void *random_user)
{
    if (!s) return RWK_INVALID;
    /* Zero initialization is an explicit API contract, so a prior service
     * pointer is safe to inspect. Keep it available for release draining if
     * new arguments fail; never leave an old authenticated session active. */
    mce_service *previous=s->service;
    uint8_t key_copy[32];
    if (key) memcpy(key_copy,key,sizeof(key_copy));
    rwk_mce_control_stop(s);
    memset(s,0,sizeof(*s));s->service=previous;
    if (service && service->send) {
        (void)mce_service_set_input_enabled(service,0);
        s->service=service;
    }
    if (!service || !service->send || !random || !key) {
        wipe_key(key_copy);
        return RWK_INVALID;
    }
    s->nonce=random;s->nonce_user=random_user;
    rwk_backend backend={nonce,mouse,keyboard,release,s};
    int result=rwk_init(&s->control,key_copy,&backend);
    wipe_key(key_copy);
    s->initialized=(uint8_t)(result==0);
    return result;
}
int rwk_mce_control_poll(rwk_mce_control *s,uint32_t now_ms)
{
    if (!s || !s->service) return RWK_INVALID;
    if (s->initialized) {
        reconcile_session(s);
        rwk_tick(&s->control,now_ms);
        reconcile_session(s);
    }
    return mce_service_poll(s->service,now_ms);
}
int rwk_mce_control_receive(rwk_mce_control *s,const uint8_t *request,
                            size_t length,uint32_t now_ms,uint8_t response[88])
{
    if (!s || !s->service || !s->initialized) return RWK_INVALID;
    (void)rwk_mce_control_poll(s,now_ms);
    uint8_t old_nonce[16];
    memcpy(old_nonce,s->control.nonce,sizeof(old_nonce));
    int result=rwk_receive(&s->control,request,length,now_ms,response);
    /* HELLO may succeed while USB is not ready, allowing status queries. Only
     * a NEW authenticated session may enable input. A repeated HELLO cannot
     * arm a newly reconnected USB receiver with its cached old response. */
    if (result==RWK_OK && request[5]==RWK_HELLO &&
            memcmp(old_nonce,s->control.nonce,sizeof(old_nonce))) {
        s->input_session=(uint8_t)(mce_service_set_input_enabled(s->service,1)==0);
    }
    return result;
}
