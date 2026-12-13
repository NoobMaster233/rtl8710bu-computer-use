/* SPDX-License-Identifier: MIT */
#include "mce_mailbox.h"

static int thread(mce_mailbox *m)
{return m && m->os && !m->os->ipsr();}
static int owner(mce_mailbox *m)
{return thread(m) && !m->closed && m->os->current_task()==m->task;}
static uint32_t ticket(mce_mailbox *m)
{if (!++m->next_id) ++m->next_id;return m->next_id;}

int mce_mailbox_init(mce_mailbox *m,const mce_mailbox_os *os,const mce_mailbox_owner *ports,void *context)
{
    if (m && m->os && (!m->closed || m->requests || m->results)) return MCE_INPUT_EBUSY;
    if (!m || !os || !ports || !os->create || !os->send || !os->receive || !os->destroy ||
        !os->enter || !os->leave || !os->current_task || !os->scheduler_state || !os->ipsr ||
        !ports->apply || !ports->safety || !ports->poll || !ports->transport || !ports->valid_session ||
        os->ipsr() || os->scheduler_state()!=2 || !os->current_task()) return MCE_INPUT_EINVAL;
    for(size_t n=0;n<sizeof(*m);n++)((volatile uint8_t *)m)[n]=0;
    m->os=os;m->owner=*ports;m->context=context;m->task=os->current_task();m->closed=1;
    m->requests=os->create(MCE_MAILBOX_DEPTH,sizeof(mce_mailbox_request),0);
    if (!m->requests) return MCE_MAILBOX_ENOMEM;
    m->results=os->create(MCE_MAILBOX_DEPTH,sizeof(mce_mailbox_result),0);
    if (!m->results) {os->destroy(m->requests);m->requests=0;return MCE_MAILBOX_ENOMEM;}
    m->closed=0;return 0;
}

int mce_mailbox_submit(mce_mailbox *m,uint32_t operation,const uint8_t nonce[16],const uint8_t *bytes,size_t length,uint32_t deadline,uint32_t *id)
{
    if (!thread(m) || !bytes || !id ||
        !((operation==MCE_MAILBOX_KEYBOARD && length==8) ||
          (operation==MCE_MAILBOX_MOUSE && length==3) ||
          (operation==MCE_MAILBOX_ENABLE && length==1 && bytes[0]==1) ||
          (operation==MCE_MAILBOX_RPC && length==MCE_MAILBOX_RPC_BYTES)) ||
        (operation!=MCE_MAILBOX_RPC && !nonce)) return MCE_INPUT_EINVAL;
    mce_mailbox_request request={0};
    request.operation=(uint8_t)operation;request.length=(uint8_t)length;request.deadline=deadline;
    if(nonce)for(size_t n=0;n<16;n++)request.nonce[n]=nonce[n];
    for(size_t n=0;n<length;n++)request.bytes[n]=bytes[n];
    m->os->enter();
    int result=MCE_INPUT_EBUSY;
    if (m->closed) result=MCE_MAILBOX_ESHUTDOWN;
    else if (!m->safety_pending && m->outstanding<MCE_MAILBOX_DEPTH) {
        request.id=ticket(m);request.generation=m->generation;
        if (m->os->send(m->requests,&request,0,0)==1) {
            m->outstanding++;*id=request.id;result=MCE_MAILBOX_PENDING;
        }
    }
    m->os->leave();return result;
}

int mce_mailbox_submit_rpc(mce_mailbox *m,const uint8_t bytes[88],uint32_t deadline,uint32_t *id)
{return mce_mailbox_submit(m,MCE_MAILBOX_RPC,0,bytes,MCE_MAILBOX_RPC_BYTES,deadline,id);}

int mce_mailbox_take_result(mce_mailbox *m,mce_mailbox_result *out)
{
    if (!thread(m) || !out) return MCE_INPUT_EINVAL;
    m->os->enter();
    int result=MCE_INPUT_EBUSY;
    if (m->closed) result=MCE_MAILBOX_ESHUTDOWN;
    else if (m->os->receive(m->results,out,0,0)==1) {m->outstanding--;result=0;}
    m->os->leave();return result;
}

int mce_mailbox_request_release(mce_mailbox *m,int disable,uint32_t *out)
{
    if (!thread(m) || !out) return MCE_INPUT_EINVAL;
    m->os->enter();
    if (m->closed) {m->os->leave();return MCE_MAILBOX_ESHUTDOWN;}
    if (!m->safety_pending) {
        m->safety_pending=1;m->safety_disable=0;m->generation++;
        m->safety_ticket=ticket(m);
    }
    if (disable) m->safety_disable=1;
    *out=m->safety_ticket;
    m->os->leave();return MCE_MAILBOX_PENDING;
}

int mce_mailbox_release_status(mce_mailbox *m,uint32_t id,int32_t *status)
{
    if (!thread(m) || !status || !id) return MCE_INPUT_EINVAL;
    m->os->enter();
    int result=MCE_INPUT_EINVAL;
    if (m->closed) result=MCE_MAILBOX_ESHUTDOWN;
    else if (m->safety_pending && id==m->safety_ticket) result=MCE_MAILBOX_PENDING;
    else if (id==m->safety_done_ticket) {*status=m->safety_done_status;result=0;}
    m->os->leave();return result;
}

static void start_safety(mce_mailbox *m)
{
    m->os->enter();
    uint32_t id=m->safety_pending?m->safety_ticket:0;
    int disable=m->safety_disable;
    m->os->leave();
    if (id && (id!=m->started_ticket || (disable && !m->started_disable))) {
        m->started_ticket=id;m->started_disable=(uint8_t)disable;
        (void)m->owner.safety(m->context,1,disable);
    }
}

int mce_mailbox_owner_poll(mce_mailbox *m,uint32_t now_ms)
{
    if (!owner(m)) return MCE_MAILBOX_EOWNER;
    start_safety(m);
    /* Reconcile lease/RX/disconnect BEFORE inspecting an old queued request. */
    int polled=m->owner.poll(m->context,now_ms);
    start_safety(m);
    if (!m->has_request && !m->has_result && m->os->receive(m->requests,&m->current,0,0)==1)
        m->has_request=1;
    if (m->has_request && !m->has_result) {
        m->os->enter();
        int stale=m->current.generation!=m->generation || m->safety_pending;
        m->os->leave();
        int expired=(int32_t)(now_ms-m->current.deadline)>=0;
        int rpc=m->current.operation==MCE_MAILBOX_RPC;
        int valid=rpc || m->owner.valid_session(m->context,m->current.nonce,now_ms);
        int result;
        m->result.length=0;
        if (stale || !valid) result=MCE_MAILBOX_ECANCELED;
        else if (expired) result=MCE_MAILBOX_ETIMEDOUT;
        else if (rpc) {
            size_t length=0;
            for(size_t n=0;n<MCE_MAILBOX_RPC_BYTES;n++)m->result.bytes[n]=0;
            result=m->owner.rpc?m->owner.rpc(m->context,m->current.bytes,now_ms,m->result.bytes,&length):MCE_INPUT_ENOTSUP;
            if(length>MCE_MAILBOX_RPC_BYTES){length=0;result=MCE_INPUT_EINVAL;}
            m->result.length=(uint32_t)length;
        }
        else result=m->owner.apply(m->context,m->current.operation,m->current.bytes,m->current.length);
        if (rpc || result!=MCE_INPUT_EBUSY) {
            m->result.id=m->current.id;m->result.generation=m->current.generation;
            m->result.operation=m->current.operation;m->result.status=result;
            m->has_request=0;m->has_result=1;
            if (!result) m->safe_to_close=0;
        }
    }
    /* A producer could request release while apply() was executing. Handle it
     * again before draining software input. Genuine task preemption remains a
     * separate hardware validation item; no service call runs in a critical. */
    start_safety(m);
    polled=m->owner.poll(m->context,now_ms);
    m->os->enter();
    uint32_t safety=m->safety_pending?m->safety_ticket:0;
    int disable=m->safety_disable;
    m->os->leave();
    if (safety && safety==m->started_ticket && disable==m->started_disable) {
        int result=m->owner.safety(m->context,0,disable);
        if (result!=MCE_INPUT_EBUSY) {
            m->os->enter();
            if (m->safety_pending && m->safety_ticket==safety && m->safety_disable==disable) {
                m->safety_done_ticket=safety;m->safety_done_status=result;m->safety_pending=0;
                if (disable && !result) m->safe_to_close=1;
            }
            m->os->leave();
        }
    }
    if (m->has_result) {
        if (m->os->send(m->results,&m->result,0,0)==1) m->has_result=0;
        else return MCE_INPUT_EBUSY; /* Never invoke apply() again for this ID. */
    }
    return polled;
}

int mce_mailbox_owner_transport(mce_mailbox *m,int active)
{
    if (!owner(m)) return MCE_MAILBOX_EOWNER;
    if (!active) {uint32_t ignored;(void)mce_mailbox_request_release(m,1,&ignored);}
    m->owner.transport(m->context,active);return 0;
}

int mce_mailbox_close(mce_mailbox *m)
{
    if (!owner(m)) return MCE_MAILBOX_EOWNER;
    m->os->enter();
    if (m->outstanding || m->safety_pending || !m->safe_to_close) {
        m->os->leave();return MCE_INPUT_EBUSY;
    }
    m->closed=1;void *requests=m->requests,*results=m->results;
    m->requests=0;m->results=0;m->os->leave();
    m->os->destroy(results);m->os->destroy(requests);return 0;
}

static int service_apply(void *context,uint32_t operation,const uint8_t *bytes,size_t length)
{
    mce_service *s=context;
    if (operation==MCE_MAILBOX_KEYBOARD) return mce_service_keyboard(s,bytes,length);
    if (operation==MCE_MAILBOX_MOUSE) return mce_service_mouse(s,bytes,length);
    if (operation==MCE_MAILBOX_ENABLE && length==1 && bytes[0]==1) return mce_service_set_input_enabled(s,1);
    return MCE_INPUT_EINVAL;
}
static int service_safety(void *context,int first,int disable)
{
    mce_service *s=context;
    if (first) {
        if (disable) (void)mce_service_set_input_enabled(s,0);
        else (void)mce_service_release(s);
    }
    return s->input.release_pending?MCE_INPUT_EBUSY:0;
}
static int service_poll(void *context,uint32_t now) {return mce_service_poll(context,now);}
static void service_transport(void *context,int active) {mce_service_set_transport(context,active);}
static int no_session(void *context,const uint8_t nonce[16],uint32_t now)
{(void)context;(void)nonce;(void)now;return 0;}
/* This bare service binding deliberately authorizes NO producer by itself. */
const mce_mailbox_owner mce_mailbox_service_owner={service_apply,service_safety,service_poll,service_transport,no_session,0};
