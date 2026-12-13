/* SPDX-License-Identifier: GPL-2.0-only
 * Offline integration only: original Linux parser/decoder, model input sink.
 */
#define main codec_reference_main
#include "../../rtl8710bu-usb-hid/mce/build-offline/linux_oracle.c"
#undef main
#include "mce_control.h"

static rwk_mce_control controller=RWK_MCE_CONTROL_INITIALIZER;
static mce_service service;
static unsigned nonce_count,blocked,packets;
static int nonce_fail;
static int test_nonce(void *user,uint8_t *out,size_t length)
{
    (void)user;
    if (nonce_fail) return -1;
    ++nonce_count;
    for (size_t i=0;i<length;i++) out[i]=(uint8_t)(nonce_count+i*13u);
    return 0;
}
static int emit(void *user,const uint8_t *bytes,size_t length)
{
    (void)user;
    if (blocked) return MCE_INPUT_EBUSY;
    packets++;
    feed(bytes,length,1,false);
    return 0;
}
int integration_init(const uint8_t key[32])
{
    rwk_mce_control_stop(&controller);
    reset();blocked=packets=nonce_count=0;nonce_fail=0;
    mce_service_init(&service,emit,NULL);
    mce_service_set_transport(&service,1);
    return rwk_mce_control_init(&controller,&service,key,test_nonce,NULL);
}
int integration_bad_reinit(unsigned kind)
{
    uint8_t key[32];memset(key,kind==2?0:0x72,sizeof(key));
    return rwk_mce_control_init(&controller,kind==1?NULL:&service,
                                kind==3?NULL:key,kind==0?NULL:test_nonce,NULL);
}
int integration_receive(const uint8_t *bytes,size_t length,uint32_t now,uint8_t out[88])
{
    return rwk_mce_control_receive(&controller,bytes,length,now,out);
}
void integration_poll(uint32_t now,unsigned count)
{
    while (count--) (void)rwk_mce_control_poll(&controller,now);
}
void integration_stop(void) { rwk_mce_control_stop(&controller); }
void integration_block(unsigned value) { blocked=value; }
void integration_nonce_fail(int value) { nonce_fail=value; }
void integration_transport(unsigned active) { mce_service_set_transport(&service,active); }
size_t integration_host(const uint8_t *bytes,size_t length)
{
    return mce_service_receive(&service,bytes,length);
}
int integration_metric(unsigned which)
{
    switch (which) {
    case 0:return service.used;
    case 1:return service.input_enabled;
    case 2:return input.rel[REL_X];
    case 3:return input.rel[REL_Y];
    case 4:return input.keys[kbd_keycodes[4]];
    case 5:return input.keys[BTN_LEFT];
    case 6:return service.input.release_pending;
    case 7:return controller.control.active;
    case 8:return packets;
    case 9:return decode_errors;
    case 10:return service.accepted_batches;
    default:return -1;
    }
}
