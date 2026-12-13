/* SPDX-License-Identifier: MIT
 * Protocol implementation based on public MCE command definitions, Linux v6.8
 * MCIR2 timing/bit layout, and the actual Windows hidir checksum/profile facts.
 * This file is independent, freestanding C; it does not contain Linux source.
 */
#include "mce_codec.h"

/* MCIR payload bits29..31 are outside the standard keyboard DataMask.
 * A nonzero neutral code survives circlass's equality filter after its
 * end-of-stream reset; HidIr validates the checksum and emits zero payload.
 * Legacy firmware builds explicitly select0 to retain identical binaries. */
#ifndef MCE_NEUTRAL_MARKER
#define MCE_NEUTRAL_MARKER 1
#endif

struct ir_writer {
    uint8_t *out;
    size_t used;
    size_t header;
    unsigned samples;
    unsigned level;
    unsigned duration;
    unsigned total_us;
    unsigned total_ticks;
};

static void put(struct ir_writer *w, uint8_t value)
{
    if (w->out)
        w->out[w->used] = value;
    w->used++;
}

static void sample(struct ir_writer *w, uint8_t value)
{
    if (!w->samples) {
        w->header = w->used;
        put(w, 0x80);
    }
    put(w, value);
    w->samples++;
    if (w->out)
        w->out[w->header] = (uint8_t)(0x80u + w->samples);
    if (w->samples == 30)
        w->samples = 0;
}

static void flush_duration(struct ir_writer *w)
{
    unsigned target, ticks;
    if (!w->duration)
        return;
    w->total_us += w->duration;
    target = (w->total_us + 25u) / 50u;
    ticks = target - w->total_ticks;
    w->total_ticks = target;
    while (ticks) {
        unsigned part = ticks > 127u ? 127u : ticks;
        sample(w, (uint8_t)(part | (w->level ? 0x80u : 0u)));
        ticks -= part;
    }
    w->duration = 0;
}

static void phase(struct ir_writer *w, unsigned level, unsigned duration)
{
    if (w->duration && w->level != level)
        flush_duration(w);
    w->level = level;
    w->duration += duration;
}

static size_t make_raw(int mouse, uint32_t body, unsigned unit, uint8_t *out)
{
    struct ir_writer w;
    unsigned body_bits = mouse ? 29u : 32u;
    unsigned header = mouse ? 1u : 4u;
    unsigned i;
    /* Volatile byte initialization prevents an implicit libc memset call in
     * freestanding CM4 builds; the codec carries no external ROM dependencies. */
    volatile uint8_t *zero = (volatile uint8_t *)&w;
    for (i = 0; i < sizeof(w); i++)
        zero[i] = 0;
    w.out = out;
    phase(&w, 1, 8u * unit);
    for (i = 5; i; --i) {
        unsigned bit = (header >> (i - 1u)) & 1u;
        phase(&w, bit, unit);
        phase(&w, bit ^ 1u, unit);
    }
    for (i = body_bits; i; --i) {
        unsigned bit = (body >> (i - 1u)) & 1u;
        phase(&w, bit, unit);
        phase(&w, bit ^ 1u, unit);
    }
    phase(&w, 0, 10u * unit);
    flush_duration(&w);
    put(&w, 0x80);
    return w.used;
}

int mce_mcir2_raw(int mouse, uint32_t body, unsigned unit_us,
                  uint8_t *out, size_t capacity)
{
    size_t required;
    if ((mouse != 0 && mouse != 1) ||
        (unit_us != 300 && unit_us != 333) ||
        (mouse && (body & 0xe0000000u)))
        return MCE_CODEC_EINVAL;
    required = make_raw(mouse, body, unit_us, NULL);
    if (!out || required > capacity)
        return MCE_CODEC_ENOSPC;
    (void)make_raw(mouse, body, unit_us, out);
    return (int)required;
}

static unsigned hamming(uint32_t data, uint32_t mask)
{
    unsigned bit, position = 3, check = 0;
    for (bit = 0; bit < 32; bit++) {
        if (!(mask & (1u << bit)))
            continue;
        if (data & (1u << bit))
            check ^= position;
        /* The driver table is 3,5,6,7,9..15,17..31, then repeated 31. */
        if (position < 31) {
            position++;
            if (!(position & (position - 1u)))
                position++;
        }
    }
    return check;
}

uint32_t mce_keyboard_body2(uint8_t modifiers, uint8_t first, uint8_t second)
{
    uint32_t data = (uint32_t)second << 16 | (uint32_t)first << 8 | modifiers;
#if MCE_NEUTRAL_MARKER
    if (!data) data=0x20000000u;
#endif
    return data | (uint32_t)hamming(data, 0xe0ffffffu) << 24;
}

uint32_t mce_keyboard_body(uint8_t modifiers, uint8_t usage)
{
    return mce_keyboard_body2(modifiers, usage, 0);
}

int mce_mcir2_keyboard(uint8_t modifiers, uint8_t usage,
                      uint8_t *out, size_t capacity)
{
    return mce_mcir2_raw(0, mce_keyboard_body(modifiers, usage), 333,
                        out, capacity);
}

int mce_mcir2_keyboard2(uint8_t modifiers, uint8_t first, uint8_t second,
                       uint8_t *out, size_t capacity)
{
    return mce_mcir2_raw(0, mce_keyboard_body2(modifiers, first, second), 333,
                        out, capacity);
}

uint32_t mce_mouse_body(int dx, int dy, uint8_t buttons)
{
    uint32_t body;
    unsigned check;
    if (dx < -64 || dx > 63 || dy < -64 || dy > 63 ||
        (buttons & ~3u))
        return UINT32_MAX;
    body = ((uint32_t)dy & 0x7fu) << 14 |
           ((uint32_t)dx & 0x7fu) << 7 |
           (uint32_t)(buttons & 2u) << 5 |
           (uint32_t)(buttons & 1u) << 5;
    check = hamming(body, 0x1c1fffe0u);
    return body | (uint32_t)check << 21 | (check ^ 31u);
}

int mce_mcir2_mouse(int dx, int dy, uint8_t buttons,
                   uint8_t *out, size_t capacity)
{
    uint32_t body = mce_mouse_body(dx, dy, buttons);
    if (body == UINT32_MAX)
        return MCE_CODEC_EINVAL;
    return mce_mcir2_raw(1, body, 333, out, capacity);
}

void mce_engine_init(struct mce_engine *e)
{
    uint8_t *p = (uint8_t *)e;
    size_t i;
    for (i = 0; i < sizeof(*e); i++)
        p[i] = 0;
    e->timeout_ticks = 2000;
    e->rx_mask = 1;
}

static uint8_t command_length(uint8_t port, uint8_t op)
{
    if (port == 0xff)
        return op == 0x11 ? 3 : 2;
    if (port == 0x9f) {
        if (op == 0x06 || op == 0x0c)
            return 4;
        if (op == 0x08 || op == 0x14 || op == 0x01)
            return 3;
    }
    return 2;
}

static void reply(struct mce_engine *e, uint8_t port, uint8_t op,
                  uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t f,
                  uint8_t length)
{
    e->pending[0] = port;
    e->pending[1] = op;
    e->pending[2] = a;
    e->pending[3] = b;
    e->pending[4] = c;
    e->pending[5] = d;
    e->pending[6] = f;
    e->pending_length = length;
}

static void execute(struct mce_engine *e)
{
    uint8_t port = e->command[0], op = e->command[1];
    e->commands++;
    if (port == 0xff) {
        switch (op) {
        case 0xaa: /* resume and reset do not queue an extra acknowledgement */
        case 0xfe:
            return;
        case 0x22:
            reply(e, 0xff, 0x22, 1, 0, 0, 0, 0, 3);
            return;
        case 0x0b:
            reply(e, 0xff, 0x0b, 1, 0, 2, 0, 0, 6);
            return;
        case 0x11: /* query any absent TX port: disconnected */
            reply(e, 0xff, 0x11, e->command[2], 0, 0, 1, 0, 7);
            return;
        case 0x18: /* no configured wake pattern */
            reply(e, 0xff, 0x18, 0, 0, 0, 0, 0, 6);
            return;
        case 0x23:
            reply(e, 0xff, 0x23, 0, 0, 0, 0, 0, 2);
            return;
        }
    } else if (port == 0x9f) {
        switch (op) {
        case 0x16:
            reply(e, 0x9f, 0x16, 0, 1, 0, 0, 0, 4);
            return;
        case 0x06:
            e->carrier[0] = e->command[2];
            e->carrier[1] = e->command[3];
            /* fall through */
        case 0x07:
            reply(e, 0x9f, 0x06, e->carrier[0], e->carrier[1], 0, 0, 0, 4);
            return;
        case 0x0c:
            e->timeout_ticks = (uint16_t)((uint16_t)e->command[2] << 8 |
                                        e->command[3]);
            /* fall through */
        case 0x0d:
            reply(e, 0x9f, 0x0c, (uint8_t)(e->timeout_ticks >> 8),
                  (uint8_t)e->timeout_ticks, 0, 0, 0, 4);
            return;
        case 0x08:
            e->tx_mask = 0; /* receive-only, no external IR transmitters */
            /* fall through */
        case 0x13:
            reply(e, 0x9f, 0x08, e->tx_mask, 0, 0, 0, 0, 3);
            return;
        case 0x14:
            e->rx_mask = e->command[2] & 1u;
            /* fall through */
        case 0x15:
            reply(e, 0x9f, 0x14, e->rx_mask, 0, 0, 0, 0, 3);
            return;
        case 0x17:
            reply(e, 0x9f, 0x17, 0, 0, 0, 0, 0, 3);
            return;
        case 0x01: /* host TX end: receive-only profile discards IR samples */
        case 0x03: /* ping */
        case 0x05: /* unspecified GEN2 initialization query */
            return;
        }
    }
    e->unknown_commands++;
    reply(e, port, 0xfe, 0, 0, 0, 0, 0, 2);
}

size_t mce_engine_consume(struct mce_engine *e, const uint8_t *data,
                         size_t length, mce_emit_fn emit, void *context)
{
    size_t used = 0;
    if (!e || (!data && length) || !emit)
        return 0;
    for (;;) {
        if (e->pending_length) {
            if (emit(context, e->pending, e->pending_length))
                return used;
            e->pending_length = 0;
        }
        if (used == length)
            return used;
        if (e->discard_raw) {
            e->discard_raw--;
            e->raw_tx_bytes_discarded++;
            used++;
            continue;
        }
        if (!e->command_used) {
            uint8_t lead = data[used++];
            if ((lead & 0xe0u) == 0x80u && lead != 0x9f) {
                e->discard_raw = lead & 0x1fu;
                continue;
            }
            /* Native initialization includes a 0x00 padding byte before FFAA.
             * Unrecognized port prefixes are skipped; no variable allocation. */
            if (lead != 0xff && lead != 0x9f)
                continue;
            e->command[0] = lead;
            e->command_used = 1;
            e->command_need = 2;
            continue;
        }
        e->command[e->command_used++] = data[used++];
        if (e->command_used == 2)
            e->command_need = command_length(e->command[0], e->command[1]);
        if (e->command_used == e->command_need) {
            execute(e);
            e->command_used = 0;
        }
    }
}
