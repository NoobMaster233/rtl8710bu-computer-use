/* SPDX-License-Identifier: MIT
 * Optional portable glue; no actual SDK network/USB backend is overridden.
 */
#include "mce_mailbox.h"
#include "mce_control.h"

static int apply(void *context,uint32_t operation,const uint8_t *bytes,size_t length)
{
    (void)context;(void)operation;(void)bytes;(void)length;
    /* RWK control must own held/lease bookkeeping as well as authentication. An8B
     * shortcut would bypass that bookkeeping even after a valid HELLO. */
    return MCE_INPUT_ENOTSUP;
}
static int safety(void *context,int first,int disable)
{
    rwk_mce_control *c=context;
    if(first) {
        if(disable)rwk_mce_control_stop(c);
        else (void)mce_service_release(c->service);
    }
    return c->service->input.release_pending?MCE_INPUT_EBUSY:0;
}
static int poll(void *context,uint32_t now) {return rwk_mce_control_poll(context,now);}
static void transport(void *context,int active)
{
    rwk_mce_control *c=context;
    if(!active)rwk_mce_control_stop(c);
    mce_service_set_transport(c->service,active);
}
static int valid_session(void *context,const uint8_t nonce[16],uint32_t now)
{
    (void)context;(void)nonce;(void)now;
    return 0; /* This coordinator accepts the authenticated88B path ONLY. */
}
static int rpc(void *context,const uint8_t request[88],uint32_t now,uint8_t response[88],size_t *length)
{
    int result=rwk_mce_control_receive(context,request,88,now,response);
    *length=result==RWK_OK?88u:0u;return result;
}
const mce_mailbox_owner mce_mailbox_control_owner={apply,safety,poll,transport,valid_session,rpc};
