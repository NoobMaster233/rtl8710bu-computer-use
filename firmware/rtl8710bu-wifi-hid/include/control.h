#ifndef RWK_CONTROL_H
#define RWK_CONTROL_H
#include <stddef.h>
#include <stdint.h>

#define RWK_FRAME_SIZE 88u
#define RWK_BODY_SIZE 16u
#define RWK_KEY_SIZE 32u
#define RWK_SESSION_MS 30000u
#define RWK_LEASE_MS 750u
enum rwk_op { RWK_HELLO=1, RWK_MOUSE=2, RWK_KEYBOARD=3, RWK_RELEASE=4, RWK_STATUS=5 };
enum rwk_result { RWK_OK=0, RWK_INVALID=-1, RWK_AUTH=-2, RWK_REPLAY=-3,
    RWK_EXPIRED=-4, RWK_UNAVAILABLE=-5, RWK_RNG=-6 };

typedef struct {
    int (*random)(void *, uint8_t *, size_t);
    int (*mouse)(void *, const uint8_t *, size_t);
    int (*keyboard)(void *, const uint8_t *, size_t);
    void (*release)(void *);
    void *user;
} rwk_backend;

typedef struct {
    uint8_t master[32], enc[32], mac[32];
    uint8_t nonce[16], client_nonce[16];
    uint8_t last_request_mac[32], last_response[RWK_FRAME_SIZE];
    uint8_t hello_mac[32], hello_response[RWK_FRAME_SIZE];
    uint64_t sequence;
    uint32_t expires, mouse_lease, keyboard_lease;
    unsigned active, held, have_sequence;
    rwk_backend backend;
} rwk_control;

int rwk_init(rwk_control *ctx, const uint8_t key[RWK_KEY_SIZE], const rwk_backend *backend);
int rwk_receive(rwk_control *ctx, const uint8_t *request, size_t length,
                uint32_t now_ms, uint8_t response[RWK_FRAME_SIZE]);
void rwk_tick(rwk_control *ctx, uint32_t now_ms);
void rwk_stop(rwk_control *ctx);
void rwk_hmac(const uint8_t key[32], const uint8_t *data, size_t n, uint8_t out[32]);
#endif
