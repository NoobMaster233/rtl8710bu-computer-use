#ifndef RWK_DEVICE_BOOT_PAGES_H
#define RWK_DEVICE_BOOT_PAGES_H
#include <stddef.h>
#include <stdint.h>
#include "provision_v2.h"
#include "nonce_counter.h"

/* Allocation PROPOSAL only until the storage installer independently proves
 * the exact original ISO extents. One12B PP per256B page, never a second PP
 * to a previously used page. No erase/rollover API exists in the runtime.
 * The actual ROM2 PP primitive accepts at most12B, in multiples of4. */
#define RWK_BOOT_CONFIG_START 0x001dd000u
#define RWK_BOOT_CONFIG_BYTES 4096u
#define RWK_BOOT_PAGES_START 0x001e0000u
#define RWK_BOOT_PAGES_END 0x001ff000u
#define RWK_BOOT_PAGE_BYTES 256u
#define RWK_BOOT_PAGE_RECORD_BYTES 12u
#define RWK_BOOT_PAGE_CAPACITY ((RWK_BOOT_PAGES_END-RWK_BOOT_PAGES_START)/RWK_BOOT_PAGE_BYTES)
#define RWK_BOOT_CONFIG_COMMIT (RWK_BOOT_CONFIG_START+15u*RWK_BOOT_PAGE_BYTES)

enum {RWK_BOOT_PAGE_OK=0,RWK_BOOT_PAGE_INVALID=-1,RWK_BOOT_PAGE_IO=-2,
      RWK_BOOT_PAGE_EXHAUSTED=-3,RWK_BOOT_PAGE_REUSED=-4};
typedef struct {
    int (*read)(void *,uint32_t,uint8_t *,size_t);
    /* Exactly one physical PP of12B. Must not split this into three word
     * programs or retry a failed PP. Caller checks the whole page was FF. */
    int (*program12)(void *,uint32_t,const uint8_t[12]);
    void *user;
} rwk_boot_page_io;
typedef struct {unsigned attempted;} rwk_boot_page_state;
#define RWK_BOOT_PAGE_STATE_INITIALIZER {0}

/* Pure provision-layout encoder, for the separately reviewed installer.
 * out4096 contains14 data pages, one unused FF page, and the commit page.
 * Installer must program commit LAST, only after all data/readbacks and the
 * full fresh FF journal have passed. Credentials must never enter logs. */
int rwk_boot_config_encode(const uint8_t blob[164],uint8_t out4096[4096]);
/* Once per CPU boot, in a trusted pre-network adapter. Requires a genuinely
 * installed config committed after journal erasure. Never reconstruct that
 * provenance from old logs/RAM/host claims. Runtime never erases either area.
 * Any torn nonempty record consumes its whole page. Holes and writes beyond
 * the first12B fail closed. Full capacity requires explicit reprovisioning
 * with a NEW key and generation tag, not erasing/reusing an old namespace. */
int rwk_boot_pages_begin(rwk_boot_page_state *,const rwk_boot_page_io *,
                         rwk_config_v2 *,rwk_nonce_page_receipt *);
#endif
