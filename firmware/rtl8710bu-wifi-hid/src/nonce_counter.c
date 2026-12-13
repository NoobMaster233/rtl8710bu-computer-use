#include "nonce_counter.h"
#include <stdatomic.h>
#include "control.h" /* Existing portable rwk_hmac, backed by SHA256. */

enum { NEVER_INITIALIZED, ACTIVE, DISABLED, SATURATED };
static atomic_flag nonce_lock=ATOMIC_FLAG_INIT;
static struct {
    uint8_t key[32],tag[16],last_nonce[16];
    uint64_t boot,session;
    unsigned state,have_last;
} generator;

static void wipe(void *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
static void copy(uint8_t *to,const uint8_t *from,size_t n){while(n--)*to++=*from++;}
static int nonzero(const uint8_t *p,size_t n){uint8_t v=0;while(n--)v|=*p++;return v!=0;}
static int same(const uint8_t *a,const uint8_t *b,size_t n){uint8_t v=0;while(n--)v|=*a++^*b++;return v==0;}
static void put_be64(uint8_t out[8],uint64_t value){for(unsigned i=0;i<8;i++)out[7-i]=(uint8_t)(value>>(8u*i));}
static void disable(unsigned state){wipe(generator.key,32);wipe(generator.last_nonce,16);generator.have_last=0;generator.state=state;}
static int lock(void){return !atomic_flag_test_and_set_explicit(&nonce_lock,memory_order_acquire);}
static void unlock(void){atomic_flag_clear_explicit(&nonce_lock,memory_order_release);}

int rwk_nonce_unary_count(const uint32_t *words,size_t word_count,uint64_t *count){
    if(count)*count=0;
    if(!words||!count||word_count!=RWK_NONCE_COUNTER_WORDS)return RWK_NONCE_BAD_ARGUMENT;
    uint64_t answer=RWK_NONCE_BOOT_CAPACITY;
    for(size_t i=0;i<word_count;i++){
        uint32_t value=words[i];
        if(answer==RWK_NONCE_BOOT_CAPACITY){
            if(!value)continue;
            if((value|(value-1u))!=UINT32_MAX)return RWK_NONCE_BAD_PROOF;
            unsigned bits=0;while(!(value&1u)){value>>=1;bits++;}
            answer=(uint64_t)i*32u+bits;
        }else if(value!=UINT32_MAX)return RWK_NONCE_BAD_PROOF;
    }
    *count=answer;return RWK_NONCE_OK;
}

static int valid_receipt(const uint8_t tag[16],const rwk_nonce_boot_receipt *r){
    return r&&r->format==RWK_NONCE_BOOT_PROOF_V1&&r->evidence==RWK_NONCE_REQUIRED_EVIDENCE&&
        r->stage2_policy==2u&&r->capacity==RWK_NONCE_BOOT_CAPACITY&&
        r->durable_starts>0&&r->durable_starts<RWK_NONCE_BOOT_CAPACITY&&
        r->previous_starts<r->durable_starts&&r->durable_starts-r->previous_starts==1u&&
        r->durable_successes==r->durable_starts&&same(tag,r->provisioning_generation_tag,16);
}

int rwk_nonce_counter_init(const uint8_t key[32],const uint8_t tag[16],const rwk_nonce_boot_receipt *receipt){
    if(!lock())return RWK_NONCE_BUSY;
    int result;
    if(generator.state!=NEVER_INITIALIZED){disable(DISABLED);result=RWK_NONCE_DUPLICATE_INIT;}
    else if(!key||!tag||!nonzero(key,32)||!nonzero(tag,16)){
        disable(DISABLED);result=RWK_NONCE_BAD_ARGUMENT;
    }else if(!valid_receipt(tag,receipt)){
        disable(DISABLED);result=RWK_NONCE_BAD_PROOF;
    }else{
        copy(generator.key,key,32);copy(generator.tag,tag,16);
        generator.boot=receipt->durable_starts;generator.session=0;
        generator.have_last=0;generator.state=ACTIVE;result=RWK_NONCE_OK;
    }
    unlock();return result;
}

int rwk_nonce_page_counter_init(const uint8_t key[32],const uint8_t tag[16],const rwk_nonce_page_receipt *receipt){
    if(!lock())return RWK_NONCE_BUSY;
    int result;
    if(generator.state!=NEVER_INITIALIZED){disable(DISABLED);result=RWK_NONCE_DUPLICATE_INIT;}
    else if(!key||!tag||!nonzero(key,32)||!nonzero(tag,16)){
        disable(DISABLED);result=RWK_NONCE_BAD_ARGUMENT;
    }else if(!receipt||receipt->format!=RWK_NONCE_PAGE_PROOF_V1||
             receipt->evidence!=RWK_NONCE_PAGE_REQUIRED_EVIDENCE||
             receipt->capacity!=496u||receipt->slot>=receipt->capacity||
             receipt->durable_boot!=(uint64_t)receipt->slot+1u||
             !same(tag,receipt->provisioning_generation_tag,16)){
        disable(DISABLED);result=RWK_NONCE_BAD_PROOF;
    }else{
        copy(generator.key,key,32);copy(generator.tag,tag,16);
        generator.boot=receipt->durable_boot;generator.session=0;
        generator.have_last=0;generator.state=ACTIVE;result=RWK_NONCE_OK;
    }
    unlock();return result;
}

int rwk_nonce_counter_next(uint8_t nonce[RWK_NONCE_BYTES]){
    static const uint8_t domain[]=RWK_NONCE_DOMAIN;
    uint8_t material[sizeof(domain)-1u+16u+8u+8u],hash[32];
    if(!nonce)return RWK_NONCE_BAD_ARGUMENT;
    wipe(nonce,16);
    if(!lock())return RWK_NONCE_BUSY;
    int result=RWK_NONCE_NOT_READY;
    if(generator.state==SATURATED)result=RWK_NONCE_EXHAUSTED;
    else if(generator.state==ACTIVE){
        if(generator.session==UINT64_MAX){disable(SATURATED);result=RWK_NONCE_EXHAUSTED;}
        else{
            /* Consume before cryptography. Failure never returns the tuple
             * to the pool. A reconnect has no reset API or separate context.
             */
            uint64_t session=++generator.session;
            copy(material,domain,sizeof(domain)-1u);size_t at=sizeof(domain)-1u;
            copy(material+at,generator.tag,16);at+=16;
            put_be64(material+at,generator.boot);put_be64(material+at+8,session);
            wipe(hash,32);rwk_hmac(generator.key,material,sizeof(material),hash);
            if(!nonzero(hash,16)||(generator.have_last&&same(hash,generator.last_nonce,16))){
                disable(DISABLED);result=RWK_NONCE_CRYPTO_FAILED;
            }else{
                copy(nonce,hash,16);copy(generator.last_nonce,hash,16);
                generator.have_last=1;result=RWK_NONCE_OK;
            }
        }
    }
    wipe(material,sizeof(material));wipe(hash,sizeof(hash));unlock();return result;
}

int rwk_nonce_counter_random(void *user,uint8_t *nonce,size_t length){
    (void)user;
    if(length!=RWK_NONCE_BYTES){if(nonce&&length<RWK_NONCE_BYTES)wipe(nonce,length);return RWK_NONCE_BAD_ARGUMENT;}
    return rwk_nonce_counter_next(nonce);
}

/* Host tests only. Production builds must not contain a reset/rewind API. */
#ifdef RWK_NONCE_TEST_HOOKS
void rwk_nonce_test_boot_reset(void){wipe(&generator,sizeof(generator));atomic_flag_clear(&nonce_lock);}
void rwk_nonce_test_set_session(uint64_t value){generator.session=value;}
void rwk_nonce_test_hold_lock(int held){if(held)atomic_flag_test_and_set(&nonce_lock);else atomic_flag_clear(&nonce_lock);}
#endif
