#ifndef MCE_RUNTIME_OWNER_H
#define MCE_RUNTIME_OWNER_H
#include "mce_service.h"
extern mce_service mce_owner_service;
/* Nonsecret diagnostics. No key/config/nonce or authenticated frame bytes. */
typedef struct {
    uint32_t magic,version,phase,error,boot_slot,boot_capacity;
    uint32_t nonce_ready,queues_ready,published,rpc_requests,rpc_results;
    uint32_t input_packets,release_pending,queue_high_water;
} mce_runtime_owner_status;
extern volatile mce_runtime_owner_status mce_owner_status;
int mce_owner_send(void *,const uint8_t *,size_t);
void mce_owner_init_service(void);
int mce_owner_prepare(void);
int mce_owner_publish(void);
void mce_owner_poll(void);
void mce_owner_release(void);
#endif
