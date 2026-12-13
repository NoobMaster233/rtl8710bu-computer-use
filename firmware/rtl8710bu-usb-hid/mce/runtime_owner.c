/* Bounded SRAM prototype. Persistent config/page journal must be installed
 * and independently proven first. No host-provided receipt or nonce fallback. */
#include "runtime_owner.h"
#include "mce_mailbox.h"
#include "mce_control.h"
#include "device_boot_pages.h"
#include "owner_rpc_abi.h"
#include <string.h>
extern int rwk_device_boot_begin(rwk_config_v2 *,rwk_nonce_page_receipt *);
mce_service mce_owner_service;
volatile mce_runtime_owner_status mce_owner_status={.magic=0x31534f42u,.version=1};
static rwk_mce_control control=RWK_MCE_CONTROL_INITIALIZER;
static mce_mailbox mailbox=MCE_MAILBOX_INITIALIZER;
static uint32_t ticks(void) {return ((uint32_t (*)(void))(uintptr_t)0x10007d39u)();}
static void delay(void) {((void (*)(uint32_t))(uintptr_t)0x10007f91u)(1u);}
static void wipe(void *p,size_t n) {volatile uint8_t *b=p;while(n--)*b++=0;}

static void release_from_network(void *context) {
    uint32_t ticket;(void)mce_mailbox_request_release(context,1,&ticket);
}
static int exchange_from_network(void *context,const uint8_t request[88],uint8_t response[88]) {
    mce_mailbox *box=context;mce_mailbox_result result;uint32_t id,deadline=ticks()+100u;
    ++mce_owner_status.rpc_requests;
    /* A prior timed-out request is never retried with a new identity. Drain
     * its completed/canceled result; it cannot become this request's ACK. */
    while(mce_mailbox_take_result(box,&result)==0)wipe(&result,sizeof(result));
    if(mce_mailbox_submit_rpc(box,request,deadline,&id)!=MCE_MAILBOX_PENDING)return -1;
    while((int32_t)(deadline-ticks())>0) {
        if(mce_mailbox_take_result(box,&result)==0) {
            if(result.id==id&&result.operation==MCE_MAILBOX_RPC) {
                int status=result.status;
                if(status==0&&result.length==88){memcpy(response,result.bytes,88);++mce_owner_status.rpc_results;}
                else status=-1;
                wipe(&result,sizeof(result));return status;
            }
            wipe(&result,sizeof(result));
        }
        delay(); /* USB owner is priority1; this producer is priority2. */
    }
    release_from_network(box);wipe(&result,sizeof(result));return -1;
}
void mce_owner_init_service(void) {
    mce_service_init(&mce_owner_service,mce_owner_send,0);
    mce_service_set_transport(&mce_owner_service,1);
}
int mce_owner_prepare(void) {
    rwk_config_v2 config;rwk_nonce_page_receipt receipt;int result;
    if(mce_owner_status.phase)return -1;
    mce_owner_status.phase=1;
    result=rwk_device_boot_begin(&config,&receipt);
    if(result)goto failed;
    mce_owner_status.boot_slot=receipt.slot;mce_owner_status.boot_capacity=receipt.capacity;
    result=rwk_nonce_page_counter_init(config.network.key,config.generation_tag,&receipt);
    if(result)goto failed;
    mce_owner_status.nonce_ready=1;
    result=rwk_mce_control_init(&control,&mce_owner_service,config.network.key,rwk_nonce_counter_random,0);
    if(result)goto failed;
    result=mce_mailbox_init(&mailbox,&mce_mailbox_oem_os,&mce_mailbox_control_owner,&control);
    if(result)goto failed;
    mce_owner_status.queues_ready=1;mce_owner_status.phase=2;
    wipe(&config,sizeof(config));wipe(&receipt,sizeof(receipt));return 0;
failed:
    mce_owner_status.error=(uint32_t)result;mce_owner_status.phase=0xe001;
    wipe(&config,sizeof(config));wipe(&receipt,sizeof(receipt));return -1;
}
int mce_owner_publish(void) {
    volatile rwk_owner_rpc_interface *out=(volatile rwk_owner_rpc_interface *)(uintptr_t)MCE_NETWORK_OWNER_INTERFACE;
    volatile uint8_t *provision=(volatile uint8_t *)(uintptr_t)MCE_NETWORK_PROVISION;
    if(mce_owner_status.phase!=2||!mce_owner_status.nonce_ready||!mce_owner_status.queues_ready)return -1;
    out->magic=0;out->version=1;out->bytes=sizeof(*out);out->context=&mailbox;
    out->exchange=exchange_from_network;out->release=release_from_network;out->capabilities=RWK_OWNER_RPC_REQUIRED_CAPS;
    __asm volatile("dmb":::"memory");out->magic=RWK_OWNER_RPC_MAGIC;
    for(unsigned i=0;i<4;i++)provision[i]=0;
    for(unsigned i=4;i<164;i++)provision[i]=*(const volatile uint8_t *)(uintptr_t)(0x08000000u+RWK_BOOT_CONFIG_START+(i/12)*256u+i%12);
    __asm volatile("dmb":::"memory");
    for(unsigned i=0;i<4;i++)provision[i]=*(const volatile uint8_t *)(uintptr_t)(0x08000000u+RWK_BOOT_CONFIG_START+i);
    __asm volatile("dmb":::"memory");
    mce_owner_status.published=1;mce_owner_status.phase=3;return 0;
}
void mce_owner_poll(void) {
    if(mce_owner_status.queues_ready)(void)mce_mailbox_owner_poll(&mailbox,ticks());
    else (void)mce_service_poll(&mce_owner_service,ticks());
    mce_owner_status.input_packets=mce_owner_service.input_packets;
    mce_owner_status.release_pending=mce_owner_service.input.release_pending;
    mce_owner_status.queue_high_water=mce_owner_service.high_water;
}
void mce_owner_release(void) {
    if(mce_owner_status.queues_ready)release_from_network(&mailbox);
}
