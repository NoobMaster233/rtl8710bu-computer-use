#ifndef RWK_NONCE_COUNTER_H
#define RWK_NONCE_COUNTER_H
#include <stddef.h>
#include <stdint.h>

/* HELLO-specific keyed counter construction, NOT a general random source.
 * No SDK, MMIO, Flash programming, provisioning or secure_random override.
 */
#define RWK_NONCE_BYTES 16u
#define RWK_NONCE_DEVICE_TAG_BYTES 16u
#define RWK_NONCE_COUNTER_WORDS 512u
#define RWK_NONCE_BOOT_CAPACITY (RWK_NONCE_COUNTER_WORDS * 32u)
#define RWK_NONCE_DOMAIN "RWK1/HELLO/nonce-counter/v1"
#define RWK_NONCE_BOOT_PROOF_V1 1u

enum rwk_nonce_result {
    RWK_NONCE_OK=0, RWK_NONCE_NOT_READY=-1, RWK_NONCE_BAD_PROOF=-2,
    RWK_NONCE_DUPLICATE_INIT=-3, RWK_NONCE_EXHAUSTED=-4,
    RWK_NONCE_BUSY=-5, RWK_NONCE_BAD_ARGUMENT=-6, RWK_NONCE_CRYPTO_FAILED=-7
};
enum rwk_nonce_boot_evidence {
    RWK_NONCE_CANONICAL_A_AND_S=1u,
    RWK_NONCE_FLASH_PROGRAM_READBACK=2u,
    RWK_NONCE_FRESH_INCREMENT_THIS_BOOT=4u,
    RWK_NONCE_ORIGINAL_APP_READY=8u,
    RWK_NONCE_BOOT_CONFIG_HARDWARE_ACCEPTED=16u,
    RWK_NONCE_SAME_KEY_TAG_COUNTER_NEVER_ERASED=32u
};
#define RWK_NONCE_REQUIRED_EVIDENCE 63u

/* A TRUSTED BOOT ADAPTER's receipt, not cryptographic attestation. All flags
 * must have actually been established. No such live adapter is supplied here.
 * Never generate this receipt from a zeroed RAM witness, a user request, an
 * old success log, or counter values whose erase/provisioning history is lost.
 */
typedef struct {
    uint32_t format, evidence;
    uint64_t previous_starts, durable_starts, durable_successes;
    uint8_t provisioning_generation_tag[RWK_NONCE_DEVICE_TAG_BYTES];
    uint32_t stage2_policy, capacity;
} rwk_nonce_boot_receipt;

/* Distinct proof for an independently provisioned, never-erased page journal.
 * No A/S unary or original-App-ready evidence is inferred from this format.
 * The trusted adapter establishes config commit/provenance, scans the whole
 * journal, consumes a fresh page with one PP, and verifies the full page.
 * It runs once per CPU boot before any networking/control object exists. */
#define RWK_NONCE_PAGE_PROOF_V1 0x31504a42u
#define RWK_NONCE_PAGE_REQUIRED_EVIDENCE 31u
enum rwk_nonce_page_evidence {
    RWK_NONCE_PAGE_PERSISTENT_KEY_TAG=1u,
    RWK_NONCE_PAGE_NEVER_ERASED_NAMESPACE=2u,
    RWK_NONCE_PAGE_WHOLE_JOURNAL_SCANNED=4u,
    RWK_NONCE_PAGE_FRESH_SINGLE_PP_THIS_BOOT=8u,
    RWK_NONCE_PAGE_FULL_PAGE_READBACK=16u
};
typedef struct {
    uint32_t format,evidence,capacity,slot;
    uint64_t durable_boot;
    uint8_t provisioning_generation_tag[16];
} rwk_nonce_page_receipt;
int rwk_nonce_page_counter_init(const uint8_t key[32],const uint8_t tag[16],
                                const rwk_nonce_page_receipt *);

/* Full unary shape parser, accepting precisely512numeric32bit words. Output
 * includes saturation16384; initialization below rejects a saturated source.
 */
int rwk_nonce_unary_count(const uint32_t *words,size_t word_count,uint64_t *count);

/* Exactly once in one CPU boot, after real provisioning+boot acceptance.
 * Both key and generation tag must come from provisioned persistent state.
 * A bad/duplicate initializer that acquires the lock disables this boot;
 * a concurrent BUSY call returns failure without changing an active source.
 * Wi-Fi reconnect/control-context reset MUST NOT reinitialize module state.
 */
int rwk_nonce_counter_init(const uint8_t key[32],const uint8_t device_tag[16],
                           const rwk_nonce_boot_receipt *receipt);
/* Serialized, nonspinning; BUSY is failure. Output is cleared on failure.
 * Session inputs1..UINT64_MAX are consumed once, never wrapped or rewound.
 */
int rwk_nonce_counter_next(uint8_t nonce[RWK_NONCE_BYTES]);
/* Future RWK1 backend adapter only: requires length==16, ignores user.
 * This module deliberately does NOT define/override rwk_secure_random.
 */
int rwk_nonce_counter_random(void *user,uint8_t *nonce,size_t length);
#endif
