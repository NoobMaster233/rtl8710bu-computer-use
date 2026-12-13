#ifndef RWK_SDK_NETWORK_V2_H
#define RWK_SDK_NETWORK_V2_H
#include "provision_v2.h"
#include "nonce_counter.h"
extern volatile uint8_t rwk_runtime_provision_v2[RWK_PROVISION_V2_SIZE];
typedef struct {
    uint32_t magic,version,state,progress,last_error,uptime_ms;
    uint8_t ip[4];
    uint32_t config_source,nonce_ready,input_backend_ready;
    uint32_t h2c_commands,h2c_denied,last_h2c,last_h2c_length,denied_nvm;
} rwk_network_health_v2;
extern volatile rwk_network_health_v2 rwk_network_health;
/* Only a trusted boot adapter can supply evidence. The default is unavailable. */
int rwk_boot_receipt_get(rwk_nonce_boot_receipt *receipt);
int rwk_input_backend_available(void);
void rwk_network_task_v2(void *);
#endif
