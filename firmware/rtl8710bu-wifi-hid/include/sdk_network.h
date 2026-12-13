#ifndef RWK_SDK_NETWORK_H
#define RWK_SDK_NETWORK_H
#include "provision.h"
#include "hardware_backend.h"
#include <stdint.h>

/* No Flash location is selected. The installer may fill this BSS object by USB. */
extern volatile uint8_t rwk_runtime_provision[RWK_PROVISION_SIZE];
typedef struct {
    uint32_t magic,version,state,progress,last_error,uptime_ms;
    uint8_t ip[4];
} rwk_health_record;
extern volatile rwk_health_record rwk_health;

int rwk_network_start(void);
#endif
