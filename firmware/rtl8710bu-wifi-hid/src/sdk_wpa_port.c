/* Portable implementations of the typed WPA key-derivation/serialization ABI.
 * No ROM addresses, peripherals, random-number substitutions or USB. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "mbedtls/sha1.h"
#include "mbedtls/aes.h"

typedef struct { uint8_t *Octet;uint16_t Length; } rwk_octet_string;
typedef struct { uint32_t HighPart,LowPart; } rwk_large_integer;
#if defined(__arm__)
_Static_assert(sizeof(rwk_octet_string)==8,"SDK OCTET_STRING ABI");
_Static_assert(offsetof(rwk_octet_string,Length)==4,"SDK OCTET_STRING.Length ABI");
_Static_assert(sizeof(rwk_large_integer)==8,"SDK LARGE_INTEGER ABI");
#endif
static void wipe(void *p,size_t n) { volatile uint8_t *v=p;while(n--)*v++=0; }

static void hmac_sha1(const uint8_t *key,size_t keylen,const uint8_t *data,size_t length,uint8_t out[20]) {
    uint8_t pad[64],digest[20];size_t i;mbedtls_sha1_context ctx;
    if(keylen>64) { mbedtls_sha1_ret(key,keylen,digest);key=digest;keylen=20; }
    memset(pad,0x36,64);for(i=0;i<keylen;i++)pad[i]^=key[i];
    mbedtls_sha1_init(&ctx);mbedtls_sha1_starts_ret(&ctx);
    mbedtls_sha1_update_ret(&ctx,pad,64);mbedtls_sha1_update_ret(&ctx,data,length);
    mbedtls_sha1_finish_ret(&ctx,out);
    memset(pad,0x5c,64);for(i=0;i<keylen;i++)pad[i]^=key[i];
    mbedtls_sha1_starts_ret(&ctx);mbedtls_sha1_update_ret(&ctx,pad,64);
    mbedtls_sha1_update_ret(&ctx,out,20);mbedtls_sha1_finish_ret(&ctx,out);
    mbedtls_sha1_free(&ctx);wipe(pad,64);wipe(digest,20);
}

int rom_psk_PasswordHash(uint8_t *password,int password_length,uint8_t *ssid,int ssid_length,uint8_t *output) {
    uint8_t input[36],u[20],sum[20];unsigned block,iteration,i;
    if(!password||!ssid||!output||password_length<0||password_length>63||ssid_length<0||ssid_length>32)return 0;
    memcpy(input,ssid,(size_t)ssid_length);memset(input+ssid_length,0,4);
    for(block=1;block<=2;block++) {
        input[ssid_length+3]=(uint8_t)block;
        hmac_sha1(password,(size_t)password_length,input,(size_t)ssid_length+4,u);memcpy(sum,u,20);
        for(iteration=1;iteration<4096;iteration++) {
            hmac_sha1(password,(size_t)password_length,u,20,u);
            for(i=0;i<20;i++)sum[i]^=u[i];
        }
        memcpy(output+(block-1)*20,sum,20);
    }
    wipe(input,sizeof(input));wipe(u,sizeof(u));wipe(sum,sizeof(sum));return 1;
}

static void prf(const uint8_t *key,size_t keylen,const uint8_t *label,size_t label_len,
                const uint8_t *data,size_t length,uint8_t *out,size_t output_len) {
    uint8_t material[100],digest[20];size_t done=0,take;unsigned counter=0;
    if(label_len+length+2>sizeof(material))return;
    memcpy(material,label,label_len);material[label_len]=0;memcpy(material+label_len+1,data,length);
    while(done<output_len) {
        material[label_len+length+1]=(uint8_t)counter++;
        hmac_sha1(key,keylen,material,label_len+length+2,digest);
        take=output_len-done;if(take>20)take=20;memcpy(out+done,digest,take);done+=take;
    }
    wipe(material,sizeof(material));wipe(digest,sizeof(digest));
}
void rom_psk_CalcPTK(uint8_t *address1,uint8_t *address2,uint8_t *nonce1,uint8_t *nonce2,
                      uint8_t *key,int keylen,uint8_t *out,int outlen) {
    uint8_t data[76];const uint8_t *low,*high;
    if(!address1||!address2||!nonce1||!nonce2||!key||!out||keylen<0||outlen<0||outlen>80)return;
    low=memcmp(address1,address2,6)<=0?address1:address2;high=low==address1?address2:address1;
    memcpy(data,low,6);memcpy(data+6,high,6);
    low=memcmp(nonce1,nonce2,32)<=0?nonce1:nonce2;high=low==nonce1?nonce2:nonce1;
    memcpy(data+12,low,32);memcpy(data+44,high,32);
    prf(key,(size_t)keylen,(const uint8_t *)"Pairwise key expansion",22,data,sizeof(data),out,(size_t)outlen);
    wipe(data,sizeof(data));
}
void rom_psk_CalcGTK(uint8_t *address,uint8_t *nonce,uint8_t *key,int keylen,uint8_t *out,int outlen) {
    uint8_t data[38];if(!address||!nonce||!key||!out||keylen<0||outlen<0||outlen>64)return;
    memcpy(data,address,6);memcpy(data+6,nonce,32);
    prf(key,(size_t)keylen,(const uint8_t *)"Group key expansion",19,data,sizeof(data),out,(size_t)outlen);
    wipe(data,sizeof(data));
}

void AES_WRAP(uint8_t *plain,int length,uint8_t *iv,int iv_length,uint8_t *key,int key_length,
              uint8_t *cipher,uint16_t *cipher_length) {
    uint8_t a[8],block[16];mbedtls_aes_context aes;unsigned i,j,n;uint64_t t;
    if(!cipher_length)return;*cipher_length=0;
    if(!plain||!iv||!key||!cipher||length<16||length>65520||(length&7)||iv_length!=8||
       (key_length!=16&&key_length!=24&&key_length!=32))return;
    n=(unsigned)length/8;memcpy(a,iv,8);memmove(cipher+8,plain,(size_t)length);
    mbedtls_aes_init(&aes);mbedtls_aes_setkey_enc(&aes,key,(unsigned)key_length*8);
    for(j=0;j<6;j++)for(i=1;i<=n;i++) {
        memcpy(block,a,8);memcpy(block+8,cipher+i*8,8);
        mbedtls_aes_crypt_ecb(&aes,MBEDTLS_AES_ENCRYPT,block,block);
        t=(uint64_t)n*j+i;
        for(unsigned k=0;k<8;k++)a[k]=block[k]^(uint8_t)(t>>(56-k*8));
        memcpy(cipher+i*8,block+8,8);
    }
    memcpy(cipher,a,8);*cipher_length=(uint16_t)(length+8);
    mbedtls_aes_free(&aes);wipe(a,8);wipe(block,16);
}

void Message_ReplayCounter_OC2LI(rwk_octet_string message,rwk_large_integer *number) {
    uint8_t *p=message.Octet+5;
    number->HighPart=(uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];
    number->LowPart=(uint32_t)p[4]<<24|(uint32_t)p[5]<<16|(uint32_t)p[6]<<8|p[7];
}
int Message_EqualReplayCounter(rwk_large_integer number,rwk_octet_string message) {
    rwk_large_integer other;Message_ReplayCounter_OC2LI(message,&other);
    return number.HighPart==other.HighPart&&number.LowPart==other.LowPart;
}
int Message_SmallerEqualReplayCounter(rwk_large_integer number,rwk_octet_string message) {
    rwk_large_integer other;Message_ReplayCounter_OC2LI(message,&other);
    return other.HighPart<number.HighPart||(other.HighPart==number.HighPart&&other.LowPart<=number.LowPart);
}
void Message_setReplayCounter(rwk_octet_string message,uint32_t high,uint32_t low) {
    uint8_t *p=message.Octet+5;unsigned i;
    for(i=0;i<4;i++) { p[i]=(uint8_t)(high>>(24-i*8));p[4+i]=(uint8_t)(low>>(24-i*8)); }
}
void INCLargeInteger(rwk_large_integer *number) {
    ++number->LowPart;if(!number->LowPart)++number->HighPart;
}
void INCOctet32_INTEGER(rwk_octet_string value) {
    uint32_t words[8];int i;memcpy(words,value.Octet,32);
    for(i=7;i>=0;i--)if(++words[i])break;
    memcpy(value.Octet,words,32);wipe(words,sizeof(words));
}
