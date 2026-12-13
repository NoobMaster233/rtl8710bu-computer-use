/* SPDX-License-Identifier: MIT
 * Software-emulator fixture, NEVER a hardware payload. RPC here is an echo
 * stub: native tests separately exercise actual RWK1 control/crypto/Linux decoding.
 */
#include "mce_mailbox.h"
static mce_service service;
static mce_mailbox box;
static mce_mailbox_result result;
static uint32_t submitted,safety_id,packets,applies,rpcs;
static int32_t safety_status;
static int emit(void *unused,const uint8_t *bytes,size_t length)
{(void)unused;(void)bytes;(void)length;packets++;return 0;}
static int valid(void *unused,const uint8_t nonce[16],uint32_t now)
{(void)unused;return nonce[0]==0xa5u && (int32_t)(now-5000u)<0;}
static int apply(void *context,uint32_t op,const uint8_t *bytes,size_t length)
{applies++;return mce_mailbox_service_owner.apply(context,op,bytes,length);}
static int echo_rpc(void *unused,const uint8_t request[88],uint32_t now,uint8_t response[88],size_t *length)
{(void)unused;(void)now;rpcs++;for(size_t n=0;n<88;n++)response[n]=request[n];*length=88;return 0;}
int fixture_init(void)
{
    mce_service_init(&service,emit,0);mce_service_set_transport(&service,1);
    mce_mailbox_owner ports=mce_mailbox_service_owner;ports.valid_session=valid;ports.apply=apply;ports.rpc=echo_rpc;
    return mce_mailbox_init(&box,&mce_mailbox_oem_os,&ports,&service);
}
int fixture_submit(uint32_t op,uint32_t deadline,uint32_t wrong_nonce)
{
    uint8_t nonce[16]={0xa5},bytes[88]={0};
    if(wrong_nonce)nonce[0]=0;
    if(op==MCE_MAILBOX_RPC){for(size_t n=0;n<88;n++)bytes[n]=(uint8_t)(n^0xa5u);return mce_mailbox_submit_rpc(&box,bytes,deadline,&submitted);}
    size_t length=op==MCE_MAILBOX_KEYBOARD?8u:op==MCE_MAILBOX_MOUSE?3u:1u;
    if(op==MCE_MAILBOX_KEYBOARD)bytes[2]=4;
    else if(op==MCE_MAILBOX_MOUSE)bytes[1]=5;
    else bytes[0]=1;
    return mce_mailbox_submit(&box,op,nonce,bytes,length,deadline,&submitted);
}
int fixture_poll(uint32_t now){return mce_mailbox_owner_poll(&box,now);}
int fixture_take(void){return mce_mailbox_take_result(&box,&result);}
int fixture_release(void){return mce_mailbox_request_release(&box,1,&safety_id);}
int fixture_safety_status(void){return mce_mailbox_release_status(&box,safety_id,&safety_status);}
int fixture_close(void){return mce_mailbox_close(&box);}
uint32_t fixture_metric(uint32_t which)
{
    switch(which){case 0:return service.used;case 1:return service.input_enabled;case 2:return box.outstanding;
    case 3:return box.safety_pending;case 4:return packets;case 5:return applies;case 6:return rpcs;
    case 7:return (uint32_t)result.status;case 8:return result.length;case 9:return result.id;
    case 10:return submitted;case 11:return safety_id;case 12:return (uint32_t)safety_status;
    case 13:return (uint32_t)(uintptr_t)result.bytes;default:return 0;}
}
