/* SPDX-License-Identifier: MIT */
#include "provision_v2.h"
#include <string.h>
static uint32_t get32(const uint8_t *p){
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static uint32_t crc32(const uint8_t *p,size_t n){
    uint32_t crc=~0u;
    while(n--){crc^=*p++;for(unsigned i=0;i<8;i++)crc=(crc>>1)^(0xedb88320u&(0u-(crc&1u)));}
    return ~crc;
}
static int nonzero(const uint8_t *p,size_t n){uint8_t v=0;while(n--)v|=*p++;return v!=0;}
int rwk_config_decode_v2(const uint8_t *b,size_t length,rwk_config_v2 *out){
    if(!b||!out||length!=RWK_PROVISION_V2_SIZE)return -1;
    if(memcmp(b,"RWC2",4)||get32(b+4)!=2||get32(b+8)!=RWK_PROVISION_V2_SIZE||
       crc32(b,160)!=get32(b+160)||!b[12]||b[12]>32||b[13]<8||b[13]>63||
       !(b[14]|b[15])||!nonzero(b+16,32)||!nonzero(b+48,16))return -1;
    for(unsigned i=b[12];i<32;i++)if(b[64+i])return -1;
    for(unsigned i=b[13];i<64;i++)if(b[96+i])return -1;
    if(memchr(b+64,0,b[12])||memchr(b+96,0,b[13]))return -1;
    memset(out,0,sizeof(*out));
    out->network.ssid_length=b[12];out->network.password_length=b[13];
    out->network.port=(uint16_t)(b[14]|(uint16_t)b[15]<<8);
    memcpy(out->network.key,b+16,32);memcpy(out->generation_tag,b+48,16);
    memcpy(out->network.ssid,b+64,b[12]);memcpy(out->network.password,b+96,b[13]);
    return 0;
}
