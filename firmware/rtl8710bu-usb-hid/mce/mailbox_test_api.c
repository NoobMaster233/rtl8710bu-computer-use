/* SPDX-License-Identifier: GPL-2.0-only
 * Offline fixture: original Linux parser/decoder and a modeled RTOS/input sink.
 */
#define main codec_reference_main
#include "build-offline/linux_oracle.c"
#undef main
#include <stdlib.h>
#include <string.h>
#include "mce_mailbox.h"
#include "mce_control.h"

struct fake_queue {uint32_t length,item,head,tail,used;uint8_t data[];};
static rwk_mce_control controller=RWK_MCE_CONTROL_INITIALIZER;
static mce_service service;
static mce_mailbox mailbox=MCE_MAILBOX_INITIALIZER;
static uintptr_t current=0x1111;
static unsigned interrupt,critical,scheduler=2,allocations,create_count,fail_create;
static unsigned blocked,packets,nonce_count,fail_result_send,wrong_owner;

static void *create(uint32_t length,uint32_t item,uint8_t type)
{
    assert(!interrupt && type==0);create_count++;
    if(fail_create && create_count==fail_create)return NULL;
    struct fake_queue *q=calloc(1,sizeof(*q)+(size_t)length*item);assert(q);
    q->length=length;q->item=item;allocations++;return q;
}
static void destroy(void *handle) {assert(handle);free(handle);allocations--;}
static int32_t send(void *handle,const void *bytes,uint32_t ticks,int32_t position)
{
    assert(!interrupt && !ticks && !position);struct fake_queue *q=handle;
    if(handle==mailbox.results && fail_result_send){fail_result_send--;return 0;}
    if(q->used==q->length)return 0;
    memcpy(q->data+q->tail*q->item,bytes,q->item);q->tail=(q->tail+1)%q->length;q->used++;return 1;
}
static int32_t receive(void *handle,void *bytes,uint32_t ticks,int32_t peek)
{
    assert(!interrupt && !ticks && !peek);struct fake_queue *q=handle;
    if(!q->used)return 0;
    memcpy(bytes,q->data+q->head*q->item,q->item);q->head=(q->head+1)%q->length;q->used--;return 1;
}
static void enter(void){assert(!interrupt);critical++;}
static void leave(void){assert(critical);critical--;}
static void *task(void){return (void *)current;}
static int32_t state(void){return (int32_t)scheduler;}
static uint32_t ipsr(void){return interrupt;}
static const mce_mailbox_os fake_os={create,send,receive,destroy,enter,leave,task,state,ipsr};
static int nonce(void *unused,uint8_t *bytes,size_t length)
{
    (void)unused;if(current!=0x1111)wrong_owner++;
    ++nonce_count;for(size_t n=0;n<length;n++)bytes[n]=(uint8_t)(nonce_count+n*13u);return 0;
}
static int emit(void *unused,const uint8_t *bytes,size_t length)
{
    (void)unused;if(current!=0x1111)wrong_owner++;
    if(blocked)return MCE_INPUT_EBUSY;
    packets++;feed(bytes,length,1,false);return 0;
}
static int optional_valid(void *unused,const uint8_t value[16],uint32_t now)
{
    (void)unused;if(current!=0x1111)wrong_owner++;
    uint8_t difference=0;for(size_t n=0;n<16;n++)difference|=(uint8_t)(value[n]^(n+1u));
    return !difference && (int32_t)(now-5000u)<0;
}

int mailbox_test_init(const uint8_t key[32],unsigned optional,unsigned allocation_failure)
{
    if(mailbox.requests)destroy(mailbox.requests);
    if(mailbox.results)destroy(mailbox.results);
    memset(&mailbox,0,sizeof(mailbox));reset();
    /* Every native test starts an entirely new modeled device/input sink.
     * Production reconfiguration instead uses the real stop/drain contract. */
    memset(&controller,0,sizeof(controller));
    current=0x1111;interrupt=critical=0;scheduler=2;
    blocked=packets=nonce_count=wrong_owner=fail_result_send=create_count=0;fail_create=allocation_failure;
    mce_service_init(&service,emit,NULL);mce_service_set_transport(&service,1);
    int result=rwk_mce_control_init(&controller,&service,key,nonce,NULL);
    if(result)return result;
    mce_mailbox_owner ports=optional?mce_mailbox_service_owner:mce_mailbox_control_owner;
    if(optional)ports.valid_session=optional_valid;
    result=mce_mailbox_init(&mailbox,&fake_os,&ports,optional?(void *)&service:(void *)&controller);
    current=0x2222;return result;
}
int mailbox_test_rpc(const uint8_t *bytes,uint32_t deadline,uint32_t *id)
{return mce_mailbox_submit_rpc(&mailbox,bytes,deadline,id);}
int mailbox_test_internal(unsigned op,const uint8_t nonce_value[16],const uint8_t *bytes,size_t length,uint32_t deadline,uint32_t *id)
{return mce_mailbox_submit(&mailbox,op,nonce_value,bytes,length,deadline,id);}
int mailbox_test_take(uint8_t out[88],uint32_t meta[5])
{
    mce_mailbox_result result;int status=mce_mailbox_take_result(&mailbox,&result);
    if(!status){meta[0]=result.id;meta[1]=result.generation;meta[2]=result.operation;meta[3]=(uint32_t)result.status;meta[4]=result.length;if(result.length)memcpy(out,result.bytes,result.length);}
    return status;
}
int mailbox_test_poll(uint32_t now,unsigned count)
{
    current=0x1111;int result=0;while(count--)result=mce_mailbox_owner_poll(&mailbox,now);current=0x2222;return result;
}
int mailbox_test_wrong_owner_poll(uint32_t now){return mce_mailbox_owner_poll(&mailbox,now);}
int mailbox_test_release(unsigned disable,uint32_t *id){return mce_mailbox_request_release(&mailbox,(int)disable,id);}
int mailbox_test_release_status(uint32_t id,int32_t *status){return mce_mailbox_release_status(&mailbox,id,status);}
void mailbox_test_block(unsigned value){blocked=value;}
void mailbox_test_fail_result(unsigned value){fail_result_send=value;}
void mailbox_test_interrupt(unsigned value){interrupt=value;}
int mailbox_test_transport(unsigned active)
{current=0x1111;int result=mce_mailbox_owner_transport(&mailbox,(int)active);current=0x2222;return result;}
size_t mailbox_test_host(const uint8_t *bytes,size_t length)
{current=0x1111;size_t n=mce_service_receive(&service,bytes,length);current=0x2222;return n;}
int mailbox_test_close(void)
{current=0x1111;int result=mce_mailbox_close(&mailbox);current=0x2222;return result;}
int mailbox_test_reinit(void)
{return mce_mailbox_init(&mailbox,&fake_os,&mce_mailbox_control_owner,&controller);}
int mailbox_test_metric(unsigned which)
{
    switch(which){
    case 0:return service.used;case 1:return service.input_enabled;
    case 2:return input.rel[REL_X];case 3:return input.rel[REL_Y];
    case 4:return input.keys[kbd_keycodes[4]];case 5:return input.keys[BTN_LEFT];
    case 6:return service.input.release_pending;case 7:return controller.control.active;
    case 8:return packets;case 9:return decode_errors;case 10:return service.accepted_batches;
    case 11:return mailbox.outstanding;case 12:return mailbox.safety_pending;
    case 13:return nonce_count;case 14:return wrong_owner;case 15:return allocations;
    case 16:return mailbox.has_request;case 17:return critical;
    default:return -1;}
}
