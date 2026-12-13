#ifndef RWK_HARDWARE_BACKEND_H
#define RWK_HARDWARE_BACKEND_H
#include <stddef.h>
#include <stdint.h>

/* Supply a reviewed entropy source or unique persisted boot/session counters.
 * The default returns -ENOTSUP; it does not seed a PRNG from uptime or MAC. */
int rwk_secure_random(uint8_t *out, size_t length);

/* A zero send result means the real USB endpoint accepted the report.
 * These defaults return -ENOTSUP. An interrupt IN endpoint alone is not HID. */
int rtl_hid_send_mouse(const uint8_t *report, size_t length);
int rtl_hid_send_keyboard(const uint8_t *report, size_t length);
void rtl_hid_release_all(void);
#endif
