#include "provision.h"
#include <string.h>
static uint32_t u32(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static uint32_t crc32(const uint8_t *p,unsigned n) {
    uint32_t crc=~0u;unsigned k;
    while(n--) { crc^=*p++;for(k=0;k<8;k++)crc=(crc>>1)^(0xedb88320u&(0u-(crc&1))); }
    return ~crc;
}
int rwk_config_decode(const uint8_t b[148],rwk_config *out) {
    unsigned i;uint8_t any=0;
    if(!b||!out||memcmp(b,"RWC1",4)||u32(b+4)!=1||u32(b+8)!=148||
        crc32(b,144)!=u32(b+144)||!b[12]||b[12]>32||b[13]<8||b[13]>63)return -1;
    if(!(b[14]|b[15]))return -1;
    for(i=16;i<48;i++)any|=b[i];
    if(!any)return -1;
    for(i=b[12];i<32;i++)if(b[48+i])return -1;
    for(i=b[13];i<64;i++)if(b[80+i])return -1;
    if(memchr(b+48,0,b[12])||memchr(b+80,0,b[13]))return -1;
    memset(out,0,sizeof(*out));out->ssid_length=b[12];out->password_length=b[13];
    out->port=(uint16_t)(b[14]|(uint16_t)b[15]<<8);memcpy(out->key,b+16,32);
    memcpy(out->ssid,b+48,b[12]);memcpy(out->password,b+80,b[13]);return 0;
}
