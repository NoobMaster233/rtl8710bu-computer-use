#include "control.h"
#include <string.h>
#include "mbedtls/aes.h"
#include "mbedtls/sha256.h"

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static uint64_t get64(const uint8_t *p) { return get32(p)|(uint64_t)get32(p+4)<<32; }
static void put32(uint8_t *p,uint32_t n) { unsigned i; for(i=0;i<4;i++) p[i]=(uint8_t)(n>>(i*8)); }
static int different(const uint8_t *a,const uint8_t *b,size_t n) {
    uint8_t v=0; while(n--) v|=*a++^*b++; return v!=0;
}
static int nonzero(const uint8_t *a,size_t n) { uint8_t v=0; while(n--)v|=*a++; return v!=0; }
static int expired(uint32_t now,uint32_t deadline) { return (int32_t)(now-deadline)>0; }
static void wipe(void *p,size_t n) { volatile uint8_t *v=p; while(n--)*v++=0; }

void rwk_hmac(const uint8_t key[32],const uint8_t *data,size_t n,uint8_t out[32]) {
    uint8_t pad[64],inner[32]; unsigned i;
    mbedtls_sha256_context hash;
    memset(pad,0x36,sizeof(pad));for(i=0;i<32;i++)pad[i]^=key[i];
    mbedtls_sha256_init(&hash);mbedtls_sha256_starts(&hash,0);
    mbedtls_sha256_update(&hash,pad,64);mbedtls_sha256_update(&hash,data,n);
    mbedtls_sha256_finish(&hash,inner);
    memset(pad,0x5c,sizeof(pad));for(i=0;i<32;i++)pad[i]^=key[i];
    mbedtls_sha256_starts(&hash,0);mbedtls_sha256_update(&hash,pad,64);
    mbedtls_sha256_update(&hash,inner,32);mbedtls_sha256_finish(&hash,out);
    mbedtls_sha256_free(&hash);wipe(pad,sizeof(pad));wipe(inner,sizeof(inner));
}
static void derive(rwk_control *c) {
    uint8_t material[40];
    memcpy(material,"RWK1 enc",8);memcpy(material+8,c->client_nonce,16);
    memcpy(material+24,c->nonce,16);rwk_hmac(c->master,material,40,c->enc);
    memcpy(material,"RWK1 mac",8);rwk_hmac(c->master,material,40,c->mac);wipe(material,40);
}
static void crypt(rwk_control *c,uint8_t frame[RWK_FRAME_SIZE]) {
    uint8_t material[26],digest[32],counter[16],stream[16]={0},plain[16];size_t offset=0;
    mbedtls_aes_context aes;
    memcpy(material,c->nonce,16);memcpy(material+16,frame+8,8);
    material[24]=frame[5];material[25]=1;
    rwk_hmac(c->enc,material,sizeof(material),digest);memcpy(counter,digest,16);
    mbedtls_aes_init(&aes);mbedtls_aes_setkey_enc(&aes,c->enc,256);
    mbedtls_aes_crypt_ctr(&aes,16,&offset,counter,stream,frame+40,plain);
    memcpy(frame+40,plain,16);mbedtls_aes_free(&aes);
    wipe(digest,32);wipe(plain,16);wipe(counter,16);wipe(stream,16);
}
static void release(rwk_control *c) {
    if(c->held&&c->backend.release)c->backend.release(c->backend.user);
    c->held=0;
}
void rwk_stop(rwk_control *c) { release(c);c->active=0;wipe(c->enc,32);wipe(c->mac,32); }
void rwk_tick(rwk_control *c,uint32_t now) {
    if(((c->held&1)&&expired(now,c->mouse_lease))||
       ((c->held&2)&&expired(now,c->keyboard_lease)))release(c);
    if(c->active&&expired(now,c->expires))rwk_stop(c);
}
int rwk_init(rwk_control *c,const uint8_t key[32],const rwk_backend *backend) {
    if(!c||!key||!backend||!backend->random||!nonzero(key,32))return RWK_INVALID;
    memset(c,0,sizeof(*c));memcpy(c->master,key,32);c->backend=*backend;return 0;
}
static int valid_input(uint8_t op,const uint8_t *p,uint8_t n) {
    unsigned i,j;
    if(op==RWK_MOUSE)return n==3&&!(p[0]&0xf8)&&p[1]!=0x80&&p[2]!=0x80;
    if(op==RWK_KEYBOARD) {
        if(n!=8||p[1])return 0;
        for(i=2;i<8;i++) {
            if((p[i]&&p[i]<4)||p[i]>0xe7)return 0;
            for(j=2;j<i;j++)if(p[i]&&p[i]==p[j])return 0;
        }
        return 1;
    }
    return (op==RWK_RELEASE||op==RWK_STATUS)&&n==0;
}
int rwk_receive(rwk_control *c,const uint8_t *req,size_t length,uint32_t now,
                uint8_t out[RWK_FRAME_SIZE]) {
    uint8_t mac[32],f[RWK_FRAME_SIZE],next_nonce[16];uint64_t seq;uint32_t deadline;int result=0;
    if(!c||!req||!out||length!=RWK_FRAME_SIZE)return RWK_INVALID;
    rwk_tick(c,now);
    if(memcmp(req,"RWK1",4)||req[4]!=1||req[7]||req[6]>16||req[36]||req[37]||req[38]||req[39])return RWK_INVALID;
    seq=get64(req+8);if(!seq)return RWK_INVALID;
    if(req[5]==RWK_HELLO) {
        if(req[6]||get32(req+32)||!nonzero(req+16,16)||nonzero(req+40,16))return RWK_INVALID;
        rwk_hmac(c->master,req,56,mac);if(different(mac,req+56,32))return RWK_AUTH;
        if(c->active&&!different(req+56,c->hello_mac,32)) {
            memcpy(out,c->hello_response,RWK_FRAME_SIZE);return RWK_OK;
        }
        if(c->active&&c->held)return RWK_UNAVAILABLE;
        if(c->backend.random(c->backend.user,next_nonce,16)||!nonzero(next_nonce,16)||
                !different(next_nonce,c->nonce,16))return RWK_RNG;
        rwk_stop(c);memcpy(c->nonce,next_nonce,16);memcpy(c->client_nonce,req+16,16);
        derive(c);c->active=1;c->sequence=0;c->have_sequence=0;c->expires=now+RWK_SESSION_MS;
        memcpy(out,req,RWK_FRAME_SIZE);out[5]=0x81;out[6]=16;
        memcpy(out+16,c->nonce,16);put32(out+32,now);memcpy(out+40,c->client_nonce,16);
        rwk_hmac(c->master,out,56,out+56);memcpy(c->hello_mac,req+56,32);
        memcpy(c->hello_response,out,RWK_FRAME_SIZE);wipe(next_nonce,16);return RWK_OK;
    }
    if(!c->active||different(c->nonce,req+16,16))return RWK_EXPIRED;
    rwk_hmac(c->mac,req,56,mac);if(different(mac,req+56,32))return RWK_AUTH;
    if(c->have_sequence&&seq<=c->sequence) {
        if(seq==c->sequence&&!different(req+56,c->last_request_mac,32)) {
            memcpy(out,c->last_response,RWK_FRAME_SIZE);return RWK_OK;
        }
        return RWK_REPLAY;
    }
    deadline=get32(req+32);
    if(expired(now,deadline)||(uint32_t)(deadline-now)>RWK_LEASE_MS)return RWK_EXPIRED;
    memcpy(f,req,RWK_FRAME_SIZE);crypt(c,f);
    if(!valid_input(f[5],f+40,f[6])||nonzero(f+40+f[6],16-f[6]))return RWK_INVALID;
    if(f[5]==RWK_MOUSE) {
        result=c->backend.mouse?c->backend.mouse(c->backend.user,f+40,3):RWK_UNAVAILABLE;
        if(!result) {
            c->held=(c->held&~1u)|(f[40]?1u:0u);
            c->mouse_lease=deadline;
        }
    } else if(f[5]==RWK_KEYBOARD) {
        result=c->backend.keyboard?c->backend.keyboard(c->backend.user,f+40,8):RWK_UNAVAILABLE;
        if(!result) {
            c->held=(c->held&~2u)|(nonzero(f+40,8)?2u:0u);
            c->keyboard_lease=deadline;
        }
    } else if(f[5]==RWK_RELEASE) {
        if(c->backend.release)c->backend.release(c->backend.user);
        c->held=0;
    }
    memcpy(out,req,RWK_FRAME_SIZE);out[5]|=0x80;out[6]=0;
    put32(out+32,now);out[36]=(uint8_t)result;out[37]=(uint8_t)((unsigned)result>>8);
    memset(out+40,0,16);out[40]=(uint8_t)c->active;out[41]=(uint8_t)!!c->held;
    out[6]=2;crypt(c,out);rwk_hmac(c->mac,out,56,out+56);
    c->sequence=seq;c->have_sequence=1;memcpy(c->last_request_mac,req+56,32);
    memcpy(c->last_response,out,RWK_FRAME_SIZE);wipe(f,sizeof(f));return RWK_OK;
}
