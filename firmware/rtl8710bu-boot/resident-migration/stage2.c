/* Original implementation for the captured RTL8710BU UMC ROM2 factory image.
 * Offline build only. Root owns all hardware writes and activation decisions.
 * No SDK ROM1 symbol table, no erase, status write, OTP or eFuse programming.
 */
#include <stdint.h>
#include <stddef.h>

#ifndef STAGE2_POLICY
#define STAGE2_POLICY 0 /* 0 one-shot; 1 resident trial (disarm first); 2 resident */
#endif
#ifndef OEM_APP_CRC32
#error OEM_APP_CRC32 must come from the identified factory image
#endif

#define R32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define R16(a) (*(volatile uint16_t *)(uintptr_t)(a))
#define R8(a) (*(volatile uint8_t *)(uintptr_t)(a))
#define FLASH_BASE 0x08000000u
#define CANDIDATE_OFFSET 0x2000u
#define COUNTER_OFFSET 0x3000u
#define COUNTER_WORDS 512u
#define COUNTER_FULL (COUNTER_WORDS * 32u)
#define SELECT_OFFSET 0x5004u
#define OEM_RAM 0x10005000u
#define OEM_BYTES 0x64d0u
#define OEM_FLASH 0x08008040u
#define ORIGINAL_IRQ 0x1000acedu
#define IRQ_SLOT 0x100001a0u
#define SBRK_SLOT 0x1000106cu
#define SBRK_INITIAL 0x10016550u
#define SBRK_LIMIT 0x10020000u
#define SBRK_GLOBAL 0x1000b508u
#define WDG_CONTROL 0x40002800u
#define HOST_STATUS 0x4008007cu
#define HOST_CONTROL 0x4008006cu
#define HOST_ADDRESS 0x400800f8u
#define HOST_DATA 0x4008009cu
#define MANAGEMENT_PREFIX 0x53320000u
#define MUTATION_KEY 0x53325752u
#define LIVE_MODE 3u

typedef void (*fn_void)(void);
typedef void (*fn_irq)(void *);
typedef void (*fn_program)(uint32_t, uint32_t, const void *);
typedef uint32_t (*fn_u32)(void);

enum { PHASE_BOOT=1, PHASE_COPIED=2, PHASE_READY=3, PHASE_FALLBACK=4, PHASE_DETACHED=5 };
enum { ERR_METADATA=1, ERR_COUNTER=2, ERR_PROGRAM=4, ERR_ORIGINAL=8, ERR_HOOK=16, ERR_MEMORY=32, ERR_WATCHDOG=64 };

struct stage2_witness {
    uint32_t magic, version, policy, phase;
    uint32_t error, incoming_primask, entry_sp, entry_lr;
    uint32_t starts, successes, selection_before, selection_after;
    uint32_t watchdog_before, watchdog_owned, watchdog_after, calls;
    uint32_t last_operation, last_result, pending_reset, oem_crc32;
    uint32_t original_irq, original_sbrk, sbrk_break, max_sbrk;
    uint32_t candidate_pointer, ram_patch_count, healthy_marked, reserved;
    char build[16];
};
__attribute__((section(".state"), used)) volatile struct stage2_witness stage2_state;
__attribute__((used)) const char stage2_version_tag[16] = "R871S2-ROM2-v002";
void stage2_irq(void *data);

static inline void barriers(void) { __asm__ volatile("dsb\n\tisb" ::: "memory"); }
static inline uint32_t lock_irq(void) {
    uint32_t p; __asm__ volatile("mrs %0, primask\n\tcpsid i":"=r"(p)::"memory");return p;
}
static inline void unlock_irq(uint32_t p) { __asm__ volatile("msr primask, %0"::"r"(p):"memory"); }

static uint32_t crc32(const volatile uint8_t *p, uint32_t length) {
    uint32_t crc=~0u;
    for(uint32_t n=0;n<length;n++) {
        crc^=p[n];
        for(uint32_t bit=0;bit<8;bit++) crc=(crc>>1) ^ (0xedb88320u & (0u-(crc&1u)));
    }
    return ~crc;
}

static uint32_t first_bit(uint32_t word) { return word ? (uint32_t)__builtin_ctz(word) : 32u; }
static int canonical(uint32_t word) { return word==0 || (word | (word-1u))==~0u; }

/* A normal-array word program, whitelisted before invoking the actual ROM.
 * The ROM's busy loops are unbounded: hardware failure in this already-proven
 * storage primitive is outside the candidate application rollback guarantee.
 */
/* Keep its alignment guard in the real machine code even when all current C
 * callers happen to supply aligned constants (GCC IPA otherwise removes it). */
static __attribute__((noipa)) int program_word(uint32_t offset, uint32_t next) {
    if((offset&3u) || !(offset==SELECT_OFFSET ||
       (offset>=COUNTER_OFFSET && offset<COUNTER_OFFSET+0x1000u))) return 0;
    uint32_t old=R32(FLASH_BASE+offset);
    if((old & next)!=next) return 0;
    if(old==next) return 1;
    uint32_t p=lock_irq();
    ((fn_program)(uintptr_t)0x00008165u)(offset,4u,&next);
    ((fn_void)(uintptr_t)0x00006029u)();
    barriers();
    int ok=R32(FLASH_BASE+offset)==next;
    unlock_irq(p);
    if(!ok) stage2_state.error|=ERR_PROGRAM;
    return ok;
}

static int metadata_active(void) {
    uint32_t pointer=R32(FLASH_BASE+0x5000u), select=R32(FLASH_BASE+SELECT_OFFSET);
    stage2_state.candidate_pointer=pointer;
    stage2_state.selection_before=select;
    return pointer==FLASH_BASE+CANDIDATE_OFFSET && canonical(select) && (first_bit(select)&1u);
}

static int select_original(void) {
    uint32_t word=R32(FLASH_BASE+SELECT_OFFSET);
    if(!(first_bit(word)&1u)) { stage2_state.selection_after=word;return 1; }
    if(R32(FLASH_BASE+0x5000u)!=FLASH_BASE+CANDIDATE_OFFSET || !canonical(word)) return 0;
    uint32_t next=word & (word-1u);
    if(first_bit(next)&1u) return 0;
    int ok=program_word(SELECT_OFFSET,next);
    stage2_state.selection_after=R32(FLASH_BASE+SELECT_OFFSET);
    return ok;
}

/* Full unary-shape validation, not only the first nonzero word. */
static uint32_t counter_count(uint32_t offset) {
    uint32_t count=COUNTER_FULL;
    for(uint32_t n=0;n<COUNTER_WORDS;n++) {
        uint32_t word=R32(FLASH_BASE+offset+n*4u);
        if(count==COUNTER_FULL) {
            if(!word) continue;
            if(!canonical(word)) return ~0u;
            count=n*32u+first_bit(word);
        } else if(word!=~0u) return ~0u;
    }
    return count;
}

static int start_counted(void) {
    uint32_t a=counter_count(COUNTER_OFFSET), s=counter_count(COUNTER_OFFSET+0x800u);
    stage2_state.starts=a; stage2_state.successes=s;
    if(a==~0u || s==~0u || s>a || a==COUNTER_FULL || a-s>=3u) {
        stage2_state.error|=ERR_COUNTER;return 0;
    }
    uint32_t offset=COUNTER_OFFSET+(a/32u)*4u;
    uint32_t old=R32(FLASH_BASE+offset);
    if(!program_word(offset,old&(old-1u))) return 0;
    stage2_state.starts=a+1u;
    return 1;
}

static int acknowledge_healthy(void) {
    if(stage2_state.healthy_marked || stage2_state.policy==LIVE_MODE || STAGE2_POLICY==0) return 1;
    uint32_t a=counter_count(COUNTER_OFFSET), s=counter_count(COUNTER_OFFSET+0x800u);
    if(a!=stage2_state.starts || s==~0u || s>a || a-s>3u) return 0;
    while(s<a) {
        uint32_t boundary=(s/32u+1u)*32u, end=a<boundary?a:boundary;
        uint32_t next=(end==boundary)?0u:(~0u << (end&31u));
        if(!program_word(COUNTER_OFFSET+0x800u+(s/32u)*4u,next)) return 0;
        s=end;
    }
    stage2_state.successes=s;stage2_state.healthy_marked=1;return 1;
}

static int watchdog_arm(uint32_t short_reset) {
    uint32_t old=R32(WDG_CONTROL);
    if(((old>>16)&255u)==0xa5u) { stage2_state.error|=ERR_WATCHDOG;return 0; }
    stage2_state.watchdog_before=old;
    /* v002 uses root's physically verified ~499ms (8,31), not the old
     * untested (7,31) short-reset setting retained in historical stage2. */
    uint32_t init[2]={short_reset?8u:11u,short_reset?31u:160u};
    ((void (*)(const uint32_t *))(uintptr_t)0x0000e3e5u)(init);
    ((void (*)(uint32_t))(uintptr_t)0x0000e441u)(1u);
    stage2_state.watchdog_owned=1;
    stage2_state.watchdog_after=R32(WDG_CONTROL);return 1;
}

static void watchdog_restore(void) {
    if(!stage2_state.watchdog_owned) return;
    ((void (*)(uint32_t))(uintptr_t)0x0000e441u)(0u);
    R32(WDG_CONTROL)=stage2_state.watchdog_before & ~((1u<<31)|(1u<<24));
    stage2_state.watchdog_owned=0;stage2_state.watchdog_after=R32(WDG_CONTROL);
}

void *stage2_bounded_sbrk(int32_t increment) {
    uint32_t current=R32(SBRK_GLOBAL);
    if(!current) current=SBRK_INITIAL;
    int64_t next=(int64_t)current+increment;
    if(current<SBRK_INITIAL || current>SBRK_LIMIT || next<SBRK_INITIAL || next>SBRK_LIMIT) {
        R32(0x100014b4u)=12u;return (void *)(uintptr_t)~0u;
    }
    R32(SBRK_GLOBAL)=(uint32_t)next;
    stage2_state.sbrk_break=(uint32_t)next;
    if((uint32_t)next>stage2_state.max_sbrk) stage2_state.max_sbrk=(uint32_t)next;
    return (void *)(uintptr_t)current;
}

static uint32_t branch_word(uint32_t site, uint32_t target) {
    uint32_t d=(target&~1u)-(site+4u), s=(d>>24)&1u;
    uint32_t j1=((d>>23)&1u)^s^1u, j2=((d>>22)&1u)^s^1u;
    uint32_t hi=0xf000u|(s<<10)|((d>>12)&1023u);
    uint32_t lo=0x9000u|(j1<<13)|(j2<<11)|((d>>1)&2047u);
    return hi|(lo<<16);
}

static void state_init(uint32_t policy) {
    for(uint32_t n=0;n<sizeof(stage2_state);n+=4u) R32((uintptr_t)&stage2_state+n)=0;
    stage2_state.magic=0x32533752u;stage2_state.version=0x00020000u;
    stage2_state.policy=policy;stage2_state.phase=PHASE_BOOT;
    for(uint32_t n=0;n<16;n++) stage2_state.build[n]=stage2_version_tag[n];
}

static uint32_t tail_branch_read(void) {
    return (uint32_t)R16(0x10008e56u)|((uint32_t)R16(0x10008e58u)<<16);
}
static void tail_branch_write(uint32_t word) {
    R16(0x10008e56u)=(uint16_t)word;R16(0x10008e58u)=(uint16_t)(word>>16);
}

uint32_t stage2_after_dongle_init(void) {
    uint32_t result=((fn_u32)(uintptr_t)0x1000add9u)();
    if(R32(IRQ_SLOT)!=(uint32_t)(uintptr_t)&stage2_irq || R32(SBRK_SLOT)!=(uint32_t)(uintptr_t)&stage2_bounded_sbrk) {
        stage2_state.error|=ERR_HOOK;
        select_original();
    } else if(!acknowledge_healthy()) {
        stage2_state.error|=ERR_COUNTER;
        select_original();
    } else {
        stage2_state.phase=PHASE_READY;
        watchdog_restore();
    }
    return result;
}

void stage2_irq(void *data) {
    uint32_t reset=0;
    if((R32(HOST_STATUS)&0x80u) && ((R32(HOST_CONTROL)>>24)&31u)==7u &&
       (R32(HOST_ADDRESS)&0xffff0000u)==MANAGEMENT_PREFIX) {
        uint32_t op=R32(HOST_ADDRESS)&65535u, key=R32(HOST_DATA), answer=~0u;
        stage2_state.calls++;stage2_state.last_operation=op;
        if(op==0u) answer=stage2_state.magic;
        else if(op==1u) answer=(uint32_t)(uintptr_t)&stage2_state;
        else if(op==2u) answer=stage2_state.version;
        else if(key==MUTATION_KEY) {
            if(op==3u) { /* select the original, then acknowledge before timed reset */
                answer=select_original()?0u:ERR_METADATA;
                if(!answer && ((R32(WDG_CONTROL)>>16)&255u)==0xa5u && !stage2_state.watchdog_owned)
                    answer=ERR_WATCHDOG;
                if(!answer) reset=1;
            } else if(op==4u && stage2_state.policy==LIVE_MODE) {
                R32(SBRK_SLOT)=stage2_state.original_sbrk;
                R32(IRQ_SLOT)=stage2_state.original_irq;
                barriers();stage2_state.phase=PHASE_DETACHED;answer=0;
            } else if(op==5u) {
                answer=acknowledge_healthy()?0u:ERR_COUNTER;
            }
        }
        stage2_state.last_result=answer;stage2_state.pending_reset=reset;
        R32(HOST_DATA)=answer;barriers();
    }
    ((fn_irq)(uintptr_t)ORIGINAL_IRQ)(data);
    if(reset) { watchdog_restore();watchdog_arm(1u); }
}

/* Root can first call this in an already running, separately backed-up RAM
 * trial. It changes only aligned callback pointers, never live instructions.
 */
uint32_t stage2_attach_live(void) {
    if(R32(IRQ_SLOT)!=ORIGINAL_IRQ || R32(SBRK_SLOT)!=0x100064c5u ||
       R32(SBRK_GLOBAL)>=SBRK_LIMIT || R32(0x1000b504u)!=1u) return ERR_MEMORY;
    uint32_t p=lock_irq();
    state_init(LIVE_MODE);stage2_state.original_irq=R32(IRQ_SLOT);
    stage2_state.original_sbrk=R32(SBRK_SLOT);stage2_state.sbrk_break=R32(SBRK_GLOBAL);
    R32(SBRK_SLOT)=(uint32_t)(uintptr_t)&stage2_bounded_sbrk;
    R32(IRQ_SLOT)=(uint32_t)(uintptr_t)&stage2_irq;
    barriers();stage2_state.phase=PHASE_READY;unlock_irq(p);return 0;
}

extern void stage2_launch_oem(uint32_t, uint32_t, uint32_t) __attribute__((noreturn));
void stage2_start(uint32_t primask, uint32_t sp, uint32_t lr) __attribute__((noreturn));
void stage2_start(uint32_t primask, uint32_t sp, uint32_t lr) {
    state_init(STAGE2_POLICY);
    stage2_state.incoming_primask=primask;stage2_state.entry_sp=sp;stage2_state.entry_lr=lr;
    int hooks=metadata_active();
    if(!hooks) stage2_state.error|=ERR_METADATA;
    if(hooks && STAGE2_POLICY!=2 && !select_original()) hooks=0;
    if(hooks && !watchdog_arm(0u)) { select_original();hooks=0; }
    if(hooks && STAGE2_POLICY!=0 && !start_counted()) { select_original();hooks=0; }
    stage2_state.oem_crc32=crc32((const volatile uint8_t *)(uintptr_t)OEM_FLASH,OEM_BYTES);
    if(stage2_state.oem_crc32!=OEM_APP_CRC32) { stage2_state.error|=ERR_ORIGINAL;select_original();hooks=0; }
    /* The factory image is only copied into its ordinary RAM destination. */
    for(uint32_t n=0;n<OEM_BYTES;n+=4u) R32(OEM_RAM+n)=R32(OEM_FLASH+n);
    stage2_state.phase=hooks?PHASE_COPIED:PHASE_FALLBACK;
    if(hooks) {
        if(R32(0x10006580u)!=0x100064c5u || R32(0x1000ae3cu)!=ORIGINAL_IRQ ||
           tail_branch_read()!=0xbfbff001u) {
            stage2_state.error|=ERR_HOOK;select_original();hooks=0;
        } else {
            R32(0x10006580u)=(uint32_t)(uintptr_t)&stage2_bounded_sbrk;
            R32(0x1000ae3cu)=(uint32_t)(uintptr_t)&stage2_irq;
            tail_branch_write(branch_word(0x10008e56u,(uint32_t)(uintptr_t)&stage2_after_dongle_init));
            stage2_state.ram_patch_count=3;
        }
    }
    if(!hooks) {
        /* Undo any partial RAM installation, retaining the original USB path. */
        R32(0x10006580u)=0x100064c5u;R32(0x1000ae3cu)=ORIGINAL_IRQ;
        tail_branch_write(0xbfbff001u);stage2_state.ram_patch_count=0;
        stage2_state.phase=PHASE_FALLBACK;watchdog_restore();
    }
    barriers();stage2_launch_oem(primask,sp,lr);
}
