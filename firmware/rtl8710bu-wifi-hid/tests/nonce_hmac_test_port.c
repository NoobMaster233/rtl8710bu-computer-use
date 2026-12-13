/* Test-only fault injection around the existing control.c HMAC. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
void rwk_test_real_hmac(const uint8_t key[32],const uint8_t *data,size_t n,uint8_t out[32]);
static int fault;
void rwk_nonce_test_hmac_fault(int value){fault=value;}
void rwk_hmac(const uint8_t key[32],const uint8_t *data,size_t n,uint8_t out[32]){
    if(fault==1)memset(out,0,32);
    else if(fault==2)memset(out,0x55,32);
    else rwk_test_real_hmac(key,data,n,out);
}
