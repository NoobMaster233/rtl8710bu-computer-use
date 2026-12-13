#!/usr/bin/env python3
"""Offline only: run the original Linux USB parser and MCIR2 decoder in a shim.

The generated translation unit contains GPL-2.0 Linux code; no USB, input-device,
or network handles are opened. Kernel timers/locks and event delivery are modeled.
The actual parser/decoder/timing helper bodies are extracted without rewriting.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCES = ROOT / "research/realtek-usb-wifi/usb-hid/deep-pass/sources"


def function(source: str, signature: str) -> str:
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 1
    end = opening + 1
    # Selected function bodies have no braces inside quoted strings/comments.
    while depth:
        if source[end] == "{":
            depth += 1
        elif source[end] == "}":
            depth -= 1
        end += 1
    return source[start:end] + "\n"


PRELUDE = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/input-event-codes.h>
#include "mce_codec.h"
typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64;
typedef int spinlock_t;
struct timer_list { unsigned long expires; };
struct device { int unused; };
struct ir_raw_event {
  u32 duration, carrier;
  bool pulse, timeout, overflow, carrier_report;
};
struct ir_raw_timings_manchester {
  unsigned leader_pulse, leader_space, clock, trailer_space;
  bool invert;
};
struct mce_kbd_dec {
  spinlock_t keylock;
  struct timer_list rx_timeout;
  int state;
  u8 header;
  u32 body;
  unsigned count, wanted_bits;
};
struct rc_dev;
struct ir_raw_event_ctrl { struct rc_dev *dev; struct mce_kbd_dec mce_kbd; };
struct input_dev { unsigned keys[768]; int rel[16]; unsigned syncs; };
struct rc_dev {
  struct ir_raw_event_ctrl *raw;
  struct input_dev *input_dev;
  struct device dev;
  u32 timeout;
};
enum rc_proto { RC_PROTO_MCIR2_KBD = 17, RC_PROTO_MCIR2_MSE = 18 };
struct lirc_scancode { enum rc_proto rc_proto; u64 scancode; };
static unsigned decoded, decode_errors;
static struct lirc_scancode last;
static unsigned long jiffies;
#define dev_dbg(...) ((void)0)
#define dev_info(...) ((void)0)
#define unlikely(x) (x)
#define BIT_ULL(x) (1ULL << (x))
#define from_timer(var, p, field) ((__typeof__(var))((char *)(p) - offsetof(__typeof__(*(var)), field)))
#define spin_lock_irqsave(p, f) do { (void)(p); (f) = 0; } while (0)
#define spin_unlock_irqrestore(p, f) do { (void)(p); (void)(f); } while (0)
#define spin_lock(p) ((void)(p))
#define spin_unlock(p) ((void)(p))
#define TO_STR(x) ((x) ? "pulse" : "space")
static unsigned long usecs_to_jiffies(unsigned v) { return v / 1000; }
static unsigned long msecs_to_jiffies(unsigned v) { return v; }
static bool time_is_before_eq_jiffies(unsigned long v) { return v <= jiffies; }
static void mod_timer(struct timer_list *t, unsigned long v) { t->expires = v; }
static void del_timer(struct timer_list *t) { t->expires = 0; }
static void input_report_key(struct input_dev *d, unsigned code, unsigned value)
{ assert(code < 768); d->keys[code] = value; }
static void input_report_rel(struct input_dev *d, unsigned code, int value)
{ assert(code < 16); d->rel[code] += value; }
static void input_sync(struct input_dev *d) { d->syncs++; }
static void input_event(struct input_dev *d, int t, int c, int v)
{ (void)d; (void)t; (void)c; (void)v; }
static void lirc_scancode_event(struct rc_dev *d, struct lirc_scancode *v)
{ (void)d; last = *v; decoded++; }
'''

PARSER_SHIM = r'''
struct mceusb_dev {
 struct rc_dev *rc; struct device *dev; unsigned char *buf_in;
 enum { CMD_HEADER, SUBCMD, CMD_DATA, PARSE_IRDATA } parser_state;
 u8 cmd, rem;
 struct { unsigned microsoft_gen1, rx2; } flags;
 bool need_reset, learning_active, carrier_report_enabled;
 u8 emver, num_txports, num_rxports, txports_cabled, rxports_active, tx_mask;
 u32 pulse_tunit, pulse_count;
};
static void mceusb_dev_printdata(struct mceusb_dev *i, u8 *b, int n,
                               int off, int len, bool out)
{ (void)i; (void)b; (void)n; (void)off; (void)len; (void)out; }
static bool ir_raw_event_store_with_filter(struct rc_dev *d, struct ir_raw_event *v)
{
 if (v->timeout) return false; /* final timing space is already in our samples */
 if (ir_mce_kbd_decode(d, *v) < 0) decode_errors++;
 return true;
}
static void ir_raw_event_store(struct rc_dev *d, struct ir_raw_event *v)
{ (void)d; (void)v; }
static void ir_raw_event_handle(struct rc_dev *d) { (void)d; }
'''

TESTS = r'''
static struct ir_raw_event_ctrl raw;
static struct input_dev input;
static struct rc_dev rc = { .raw=&raw, .input_dev=&input, .timeout=100000 };
static struct mceusb_dev ir = { .rc=&rc };
static unsigned cases, fragments, command_responses;

static void reset(void)
{
 memset(&raw,0,sizeof(raw)); raw.dev = &rc;
 memset(&input,0,sizeof(input)); memset(&ir,0,sizeof(ir)); ir.rc=&rc;
 decoded=decode_errors=0; memset(&last,0,sizeof(last));
}

static void feed(const uint8_t *bytes, size_t length, unsigned chunk, bool gen1)
{
 uint8_t packet[130];
 ir.flags.microsoft_gen1 = gen1;
 while (length) {
  size_t n = length > chunk ? chunk : length;
  if (gen1) { packet[0]=0xb1; packet[1]=0x60; memcpy(packet+2,bytes,n); }
  ir.buf_in=gen1 ? packet : (uint8_t *)bytes;
  mceusb_process_ir_data(&ir,(int)n+(gen1 ? 2 : 0));
  bytes+=n; length-=n; fragments++;
 }
}

static void one(int mouse, uint32_t body, unsigned unit, unsigned chunk, bool gen1)
{
 uint8_t bytes[MCE_CODEC_MAX_IR];
 int n=mce_mcir2_raw(mouse,body,unit,bytes,sizeof(bytes));
 assert(n>0 && n <= (int)sizeof(bytes)); reset(); feed(bytes,(size_t)n,chunk,gen1);
 assert(decoded==1 && decode_errors==0);
 assert(last.rc_proto==(mouse ? RC_PROTO_MCIR2_MSE : RC_PROTO_MCIR2_KBD));
 assert(last.scancode==(body & (mouse ? 0x1fffffu : 0xffffffu)));
 if (mouse) {
  int x=(body>>7)&127, y=(body>>14)&127;
  if (x&64) x-=128; if (y&64) y-=128;
  assert(input.rel[REL_X]==x && input.rel[REL_Y]==y);
  assert(input.keys[BTN_LEFT]==!!(body&0x20));
  assert(input.keys[BTN_RIGHT]==!!(body&0x40));
 } else {
  unsigned key=(body>>8)&255;
  for (unsigned i=0;i<7;i++)
   assert(input.keys[kbd_keycodes[0xe0+i]]==
          (!!(body&(1u<<i)) || (key && kbd_keycodes[key]==kbd_keycodes[0xe0+i])));
  if (key && kbd_keycodes[key]) assert(input.keys[kbd_keycodes[key]]==1);
 }
 cases++;
}

static int host_response(void *ctx,const uint8_t *data,size_t n)
{
 (void)ctx; assert(n>=2 && n<=7); command_responses++;
 ir.buf_in=(uint8_t *)data; mceusb_process_ir_data(&ir,(int)n); return 0;
}
static int block_response(void *ctx,const uint8_t *data,size_t n)
{ (void)ctx; (void)data; (void)n; return -1; }

int main(void)
{
 static const unsigned chunks[]={1,2,3,7,16,31,32,64,104};
 for (unsigned u=0;u<256;u++)
  for (unsigned m=0;m<128;m+=17)
   for (unsigned k=0;k<sizeof(chunks)/sizeof(chunks[0]);k++)
    one(0,mce_keyboard_body((uint8_t)m,(uint8_t)u),333,chunks[k],false);
 for (int x=-64;x<=63;x++)
  for (int y=-64;y<=63;y+=17)
   for (unsigned b=0;b<4;b++) {
    uint32_t v=mce_mouse_body(x,y,(uint8_t)b);
    one(1,v,333,7,false);
   }
 for (unsigned check=0;check<32;check++) {
  one(1,(check<<21)|0x1fffc0u,300,1,false);
  one(0,mce_keyboard_body(2,4),333,3,true);
 }
 /* Real Linux parameter parser must consume our responses with correct opcode
  * lengths, especially GET_RX_SENSOR => 9f14+one byte (not 9f15+one). */
 struct mce_engine e; mce_engine_init(&e); reset();
 static const uint8_t init[]={0,0xff,0xaa,0xff,0x22,0xff,0x0b,0x9f,0x16,
  0x9f,0x07,0x9f,0x13,0x9f,0x0d,0x9f,0x15,0xff,0x18,0x9f,0x05,
  0xff,0x23,0x9f,0x0c,0x03,0xe8,0x9f,0x0d};
 for (size_t i=0;i<sizeof(init);i++)
  assert(mce_engine_consume(&e,init+i,1,host_response,NULL)==1);
 assert(ir.emver==1 && ir.num_txports==0 && ir.num_rxports==1);
 assert(ir.rxports_active==1 && rc.timeout==50000 && ir.tx_mask==0);
 assert(!ir.need_reset && ir.parser_state==CMD_HEADER && !e.pending_length);
 assert(e.commands==13 && command_responses==11 && e.unknown_commands==0);
 cases++;
 /* A full USB transmit queue must retain its response without consuming the
  * subsequent command. Fragmentation and retries cannot duplicate responses. */
 static const uint8_t two[]={0xff,0x22,0x9f,0x16};
 mce_engine_init(&e);
 assert(mce_engine_consume(&e,two,sizeof(two),block_response,NULL)==2);
 assert(e.pending_length==3 && e.commands==1);
 assert(mce_engine_consume(&e,two+2,2,block_response,NULL)==0);
 command_responses=0;
 assert(mce_engine_consume(&e,two+2,2,host_response,NULL)==2);
 assert(command_responses==2 && !e.pending_length && e.commands==2); cases++;
 /* Discard outbound raw IR samples as bytes, even if they equal command leads. */
 static const uint8_t tx[]={0x84,0xff,0x9f,0x06,0x0c,0x80,0xff,0x22};
 mce_engine_init(&e); command_responses=0;
 assert(mce_engine_consume(&e,tx,sizeof(tx),host_response,NULL)==sizeof(tx));
 assert(e.raw_tx_bytes_discarded==4 && e.commands==1 && command_responses==1); cases++;
 uint8_t out[104], before[104]; memset(out,0xa5,sizeof(out)); memcpy(before,out,sizeof(out));
 assert(mce_mcir2_keyboard(0,4,out,1)==MCE_CODEC_ENOSPC);
 assert(!memcmp(out,before,sizeof(out)));
 assert(mce_mcir2_raw(1,0x20000000,333,out,sizeof(out))==MCE_CODEC_EINVAL);
 assert(mce_mcir2_mouse(-65,0,0,out,sizeof(out))==MCE_CODEC_EINVAL);
 assert(mce_mcir2_mouse(0,64,0,out,sizeof(out))==MCE_CODEC_EINVAL); cases++;
 printf("{\"cases\":%u,\"usb_fragments\":%u,\"decoder\":\"Linux v6.8 original MCIR2\","
        "\"usb_parser\":\"Linux v6.8 original mceusb\",\"passed\":true}\n",cases,fragments);
 return 0;
}
'''


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", nargs="?", type=pathlib.Path, default=HERE / "build-offline")
    ap.add_argument("--host-only", action="store_true", help="Run portable decoder checks without the Cortex-M toolchain")
    args = ap.parse_args()
    build = args.build.resolve()
    build.mkdir(parents=True, exist_ok=True)
    decoder = (SOURCES / "ir-mce_kbd-decoder.c").read_text()
    parser = (SOURCES / "mceusb.c").read_text()
    raw = (SOURCES / "linux-ir-raw.c").read_text()
    core = (SOURCES / "rc-core-priv.h").read_text()
    # Keep the original key table, timing macros, and all decoder functions.
    decoder_part = decoder[decoder.index("/*\n * This decoder currently supports:"):
                           decoder.index("static int ir_mce_kbd_register")]
    defs = parser[parser.index("#define MCE_TIME_UNIT"):parser.index("#define VENDOR_PHILIPS")]
    helpers = "\n".join(function(core, sig) for sig in (
        "static inline bool geq_margin", "static inline bool eq_margin",
        "static inline void decrease_duration", "static inline bool is_timing_event",
        "static inline void init_ir_raw_event_duration"))
    original_encoder = function(raw, "int ir_raw_gen_manchester")
    c = PRELUDE + helpers + decoder_part + defs + PARSER_SHIM
    c += function(parser, "static int mceusb_cmd_datasize")
    c += function(parser, "static void mceusb_handle_command")
    c += function(parser, "static void mceusb_process_ir_data")
    c += original_encoder + TESTS
    harness = build / "linux_oracle.c"
    harness.write_text(c)
    binary = build / "verify_codec"
    cmd = ["cc", "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra",
           "-Wno-unused-function", "-Wno-misleading-indentation", "-Wno-unused-but-set-variable",
           "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-no-pie", "-I", str(HERE),
           str(harness), str(HERE / "mce_codec.c"), "-o", str(binary)]
    subprocess.run(cmd, check=True)
    result = json.loads(subprocess.check_output([str(binary)], text=True))
    # Build the exact same pure protocol code for CM4 without a vendor SDK.
    if not args.host_only:
        obj = build / "mce_codec.arm.o"
        subprocess.run(["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft",
                        "-ffreestanding", "-fno-builtin", "-Os", "-Wall", "-Wextra", "-Werror",
                        "-c", str(HERE / "mce_codec.c"), "-o", str(obj)], check=True)
        undefined = subprocess.check_output(["arm-none-eabi-nm", "-u", str(obj)], text=True).strip()
        assert not undefined, undefined
        result["arm_object_sha256"] = hashlib.sha256(obj.read_bytes()).hexdigest()
        result["arm_size"] = subprocess.check_output(["arm-none-eabi-size", str(obj)], text=True).strip()
    subprocess.run(["cc", "-std=c11", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
                    str(HERE / "mce_codec.c"), "-o", str(build / "libmce_codec.so")], check=True)
    result["source_sha256"] = {p: hashlib.sha256((SOURCES / p).read_bytes()).hexdigest()
                               for p in ("mceusb.c", "ir-mce_kbd-decoder.c", "linux-ir-raw.c", "rc-core-priv.h")}
    result["limits"] = ["Offline protocol model only; no real USB receiver or Windows input tested",
                        "Kernel scheduling, locking, input delivery, and timeout filtering are shimmed",
                        "Windows checksum/profile implementation requires independent Windows-machine-code verification"]
    (build / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
