#ifndef RWK_PROVISION_H
#define RWK_PROVISION_H
#include <stdint.h>
#define RWK_PROVISION_SIZE 148u
typedef struct {
    uint8_t key[32];
    char ssid[33], password[65];
    uint8_t ssid_length,password_length;
    uint16_t port;
} rwk_config;
int rwk_config_decode(const uint8_t blob[RWK_PROVISION_SIZE],rwk_config *out);
#endif
