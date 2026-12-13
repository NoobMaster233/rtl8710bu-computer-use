/* SPDX-License-Identifier: MIT */
#ifndef RTL8710BU_MCE_MAILBOX_H
#define RTL8710BU_MCE_MAILBOX_H
#include <stddef.h>
#include <stdint.h>
#include "mce_service.h"

#ifndef MCE_MAILBOX_DEPTH
#define MCE_MAILBOX_DEPTH 2u
#endif
#if MCE_MAILBOX_DEPTH < 1 || MCE_MAILBOX_DEPTH > 8
#error MCE_MAILBOX_DEPTH_must_be_1_to_8
#endif
#define MCE_MAILBOX_PENDING 1
#define MCE_MAILBOX_EOWNER (-1)
#define MCE_MAILBOX_ENOMEM (-12)
#define MCE_MAILBOX_ECANCELED (-125)
#define MCE_MAILBOX_ESHUTDOWN (-108)
#define MCE_MAILBOX_ETIMEDOUT (-110)
#define MCE_MAILBOX_RPC_BYTES 88u
enum mce_mailbox_operation {MCE_MAILBOX_KEYBOARD=1,MCE_MAILBOX_MOUSE=2,MCE_MAILBOX_ENABLE=3,MCE_MAILBOX_RPC=4};

/* Exact signatures of the captured OEM FreeRTOS nonblocking functions.
 * Queues remain opaque. No SDK Queue_t/TCB layouts or allocator are imported. */
typedef struct {
    void *(*create)(uint32_t,uint32_t,uint8_t);
    int32_t (*send)(void *,const void *,uint32_t,int32_t);
    int32_t (*receive)(void *,void *,uint32_t,int32_t);
    void (*destroy)(void *);
    void (*enter)(void);
    void (*leave)(void);
    void *(*current_task)(void);
    int32_t (*scheduler_state)(void);
    uint32_t (*ipsr)(void);
} mce_mailbox_os;

/* All callbacks run ONLY in the recorded USB owner. apply() returning BUSY
 * means no request was accepted; it may be retried. Other results complete it.
 * safety(first=1) initiates release; first=0 observes/retries pending intent.
 * It returns BUSY until the actual adapter/service has accepted neutral state.
 * poll() must progress USB/held refresh without network involvement. */
typedef struct {
    int (*apply)(void *,uint32_t,const uint8_t *,size_t);
    int (*safety)(void *,int first,int disable);
    int (*poll)(void *,uint32_t);
    void (*transport)(void *,int);
    /* Owner-owned authenticated lease check for OPTIONAL internal8B requests.
     * Never read a control object belonging to a different task. */
    int (*valid_session)(void *,const uint8_t nonce[16],uint32_t now_ms);
    /* Preferred network path: owner authenticates/deduplicates the complete
     *88B RPC and produces the real response once. Never retry this callback. */
    int (*rpc)(void *,const uint8_t request[88],uint32_t now_ms,uint8_t response[88],size_t *response_length);
} mce_mailbox_owner;

typedef struct {uint32_t id,generation,deadline;uint8_t nonce[16],operation,length,bytes[88],reserved[2];} mce_mailbox_request;
typedef struct {uint32_t id,generation,operation;int32_t status;uint32_t length;uint8_t bytes[88];} mce_mailbox_result;
typedef struct {
    const mce_mailbox_os *os;
    mce_mailbox_owner owner;
    void *context,*task,*requests,*results;
    uint32_t generation,next_id,outstanding;
    uint32_t safety_ticket,safety_done_ticket,started_ticket;
    int32_t safety_done_status;
    uint8_t safety_pending,safety_disable,started_disable,closed;
    uint8_t has_request,has_result,safe_to_close;
    mce_mailbox_request current;
    mce_mailbox_result result;
} mce_mailbox;
#define MCE_MAILBOX_INITIALIZER {0}

/* Initialize in the USB owner after scheduler start. Callbacks must begin with
 * input disabled. Two bounded OEM queues (default2 each) are allocated;
 * failed init frees them. Start zero-initialized or previously closed. Reinit
 * of an open mailbox is refused without losing queues or existing results.
 * A control connection normally has one RPC in flight. */
int mce_mailbox_init(mce_mailbox *,const mce_mailbox_os *,const mce_mailbox_owner *,void *);
/* Producer-side, task-context only. Authentication/lease checks are the
 * caller's job. PENDING means admitted, NEVER successful input or an ACK.
 * ACK only after take_result returns the owner's actual status. */
/* Optional already-authenticated producer path; it is NOT a network wire API.
 * Deadline uses the SAME wrapping32-bit-ms clock as owner_poll, within2^31ms.
 * Every timeout/disconnect must also call request_release(disable=1); owner
 * cancels old generations. Owner rechecks absolute deadline/session first. */
int mce_mailbox_submit(mce_mailbox *,uint32_t,const uint8_t nonce[16],const uint8_t *,size_t,uint32_t deadline,uint32_t *id);
/* Opaque88B network RPC. No HMAC/sequence/control access occurs in producer. */
int mce_mailbox_submit_rpc(mce_mailbox *,const uint8_t request[88],uint32_t deadline,uint32_t *id);
int mce_mailbox_take_result(mce_mailbox *,mce_mailbox_result *);
/* Independent priority flag: ordinary request/result saturation cannot block
 * timeout/disconnect release. Concurrent pending requests coalesce to one
 * ticket; disable dominates. Earlier queued requests become ECANCELED.
 * Status retains the most recently completed safety ticket only. */
int mce_mailbox_request_release(mce_mailbox *,int disable,uint32_t *ticket);
int mce_mailbox_release_status(mce_mailbox *,uint32_t ticket,int32_t *status);
/* Owner-only. Handles at most one ordinary request per call, but always polls
 * the service and prioritizes release. No ISR functions are used here. */
int mce_mailbox_owner_poll(mce_mailbox *,uint32_t now_ms);
int mce_mailbox_owner_transport(mce_mailbox *,int active);
/* Stop producers, drain results, complete disable/release, then owner closes.
 * Static-stack USB tasks are NOT deleted. Only these OEM-created queues free. */
int mce_mailbox_close(mce_mailbox *);

extern const mce_mailbox_owner mce_mailbox_service_owner;
/* Preferred coordinator, defined in mce_mailbox_control.c; control+service
 * stay entirely in the owner. No real network backend is selected by it. */
extern const mce_mailbox_owner mce_mailbox_control_owner;
/* Actual UMC ROM2/e63ffe9c OEM bindings; use only after target ABI preflight.
 * Merely referencing this const table performs no calls or hardware access. */
extern const mce_mailbox_os mce_mailbox_oem_os;
#endif
