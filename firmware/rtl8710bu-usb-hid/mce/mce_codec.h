/* SPDX-License-Identifier: MIT */
#ifndef RTL8710BU_MCE_CODEC_H
#define RTL8710BU_MCE_CODEC_H

#include <stddef.h>
#include <stdint.h>

/* Pure protocol code: no USB, MMIO, radio, flash, or host input operations. */
#define MCE_CODEC_ENOSPC (-28)
#define MCE_CODEC_EINVAL (-22)
#define MCE_CODEC_MAX_IR 104u

/* Complete raw MCE byte stream, including 0x80 end marker, without Gen1's
 * per-USB-transfer 2-byte status prefix.  body includes checksum bits, if any.
 * unit_us must be 300 (IRP database) or 333 (Linux encoder).
 * Keyboard: header 00100 + 32 body bits. Mouse: header 00001 + 29 body bits.
 * Returns byte count, or a negative errno. No output changes on ENOSPC.
 */
int mce_mcir2_raw(int mouse, uint32_t body, unsigned unit_us,
                  uint8_t *out, size_t capacity);

/* One or two ordinary USB HID usages plus the 8 standard modifier bits.
 * Hamming checksum matches the Windows hidir.sys algorithm/registry profile.
 */
uint32_t mce_keyboard_body(uint8_t modifiers, uint8_t usage);
uint32_t mce_keyboard_body2(uint8_t modifiers, uint8_t first, uint8_t second);
int mce_mcir2_keyboard(uint8_t modifiers, uint8_t usage,
                      uint8_t *out, size_t capacity);
int mce_mcir2_keyboard2(uint8_t modifiers, uint8_t first, uint8_t second,
                       uint8_t *out, size_t capacity);

/* Relative signed 7-bit motion (-64..63), left=bit0/right=bit1. Both checksum
 * fields are filled as required by the Windows hidir.sys registry profile.
 * Returns UINT32_MAX for invalid motion/buttons; this is not a valid body.
 */
uint32_t mce_mouse_body(int dx, int dy, uint8_t buttons);
int mce_mcir2_mouse(int dx, int dy, uint8_t buttons,
                   uint8_t *out, size_t capacity);

/* A bounded command parser for a receive-only V1 emulator profile: one RX
 * sensor, zero IR transmitters, 100ms default receive timeout. Transport sends
 * each response atomically (<=7 bytes) because Linux drops split responses.
 * emit must return zero on successful queueing; otherwise the response remains
 * pending and the caller retries mce_engine_consume() with the unconsumed data.
 */
typedef int (*mce_emit_fn)(void *context, const uint8_t *data, size_t length);
struct mce_engine {
    uint16_t timeout_ticks;
    uint8_t carrier[2];
    uint8_t tx_mask;
    uint8_t rx_mask;
    uint8_t command[4];
    uint8_t command_used;
    uint8_t command_need;
    uint8_t discard_raw;
    uint8_t pending[7];
    uint8_t pending_length;
    uint32_t commands;
    uint32_t unknown_commands;
    uint32_t raw_tx_bytes_discarded;
};
void mce_engine_init(struct mce_engine *engine);
size_t mce_engine_consume(struct mce_engine *engine, const uint8_t *data,
                         size_t length, mce_emit_fn emit, void *context);

#endif
