#ifndef RWK_OWNER_RPC_ABI_H
#define RWK_OWNER_RPC_ABI_H
#include <stdint.h>
/* Published by the USB owner after real boot-page commit, nonce initialization
 * and OEM queue creation. Only the owner authenticates/decrypts/applies input.
 * The higher-priority network producer waits with Delay(1), never spins.
 * This is a private in-process ABI, not a remotely writable network object. */
#define RWK_OWNER_RPC_MAGIC 0x3150524fu
#define RWK_OWNER_RPC_VERSION 1u
#define RWK_OWNER_RPC_DURABLE_NONCE 1u
#define RWK_OWNER_RPC_INPUT_BACKEND 2u
#define RWK_OWNER_RPC_REQUIRED_CAPS 3u
typedef struct {
    uint32_t magic,version,bytes;
    void *context;
    int (*exchange)(void *,const uint8_t[88],uint8_t[88]);
    void (*release)(void *);
    uint32_t capabilities;
} rwk_owner_rpc_interface;
extern volatile rwk_owner_rpc_interface rwk_owner_rpc;
#endif
