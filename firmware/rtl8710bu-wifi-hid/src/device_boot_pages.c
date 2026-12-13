#include "device_boot_pages.h"
#include <string.h>

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static void put32(uint8_t *p,uint32_t n) {for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(n>>(8*i));}
static uint32_t crc32(const uint8_t *p,size_t n) {
    uint32_t c=~0u;while(n--){c^=*p++;for(unsigned b=0;b<8;b++)c=(c>>1)^((0u-(c&1u))&0xedb88320u);}return ~c;
}
static int blank(const uint8_t *p,size_t n) {while(n--)if(*p++!=255)return 0;return 1;}
static void wipe(void *p,size_t n) {volatile uint8_t *q=p;while(n--)*q++=0;}

int rwk_boot_config_encode(const uint8_t blob[164],uint8_t out[4096]) {
    rwk_config_v2 decoded;
    if(!blob||!out)return RWK_BOOT_PAGE_INVALID;
    if(rwk_config_decode_v2(blob,164,&decoded))return RWK_BOOT_PAGE_INVALID;
    wipe(&decoded,sizeof(decoded));memset(out,255,4096);
    for(unsigned n=0;n<164;n++)out[(n/12)*256+n%12]=blob[n];
    memcpy(out+15*256,"RPC3",4);put32(out+15*256+4,164);
    put32(out+15*256+8,crc32(blob,164));return RWK_BOOT_PAGE_OK;
}

int rwk_boot_pages_begin(rwk_boot_page_state *state,const rwk_boot_page_io *io,
                         rwk_config_v2 *config,rwk_nonce_page_receipt *receipt) {
    uint8_t page[256],blob[164],record[12],check[28];
    unsigned consumed=0,empty=0;int result=RWK_BOOT_PAGE_INVALID;
    if(config)wipe(config,sizeof(*config));if(receipt)wipe(receipt,sizeof(*receipt));
    if(!state||!io||!io->read||!io->program12||!config||!receipt)return result;
    if(state->attempted)return RWK_BOOT_PAGE_REUSED;
    state->attempted=1;memset(blob,0,sizeof(blob));
    for(unsigned n=0;n<16;n++) {
        if(io->read(io->user,RWK_BOOT_CONFIG_START+256*n,page,256)){result=RWK_BOOT_PAGE_IO;goto done;}
        if(n<14) {
            unsigned count=n==13?8:12;
            if(!blank(page+count,256-count))goto done;
            memcpy(blob+12*n,page,count);
        } else if(n==14) {if(!blank(page,256))goto done;}
        else if(memcmp(page,"RPC3",4)||get32(page+4)!=164||get32(page+8)!=crc32(blob,164)||!blank(page+12,244))goto done;
    }
    if(rwk_config_decode_v2(blob,164,config))goto done;
    for(unsigned n=0;n<RWK_BOOT_PAGE_CAPACITY;n++) {
        if(io->read(io->user,RWK_BOOT_PAGES_START+256*n,page,256)){result=RWK_BOOT_PAGE_IO;goto done;}
        if(!blank(page+12,244))goto done;
        if(blank(page,12))empty=1;
        else {if(empty)goto done;consumed=n+1;}
    }
    if(consumed==RWK_BOOT_PAGE_CAPACITY){result=RWK_BOOT_PAGE_EXHAUSTED;goto done;}
    memcpy(record,"BPJ1",4);put32(record+4,consumed+1);
    memcpy(check,record,8);memcpy(check+8,config->generation_tag,16);
    /* Include fixed format/capacity as well as generation in the checksum. */
    put32(check+24,RWK_BOOT_PAGE_CAPACITY);put32(record+8,crc32(check,sizeof(check)));
    uint32_t at=RWK_BOOT_PAGES_START+consumed*256;
    /* Recheck target immediately before the single PP. No busy retry. */
    if(io->read(io->user,at,page,256)){result=RWK_BOOT_PAGE_IO;goto done;}
    if(!blank(page,256))goto done;
    if(io->program12(io->user,at,record)){result=RWK_BOOT_PAGE_IO;goto done;}
    if(io->read(io->user,at,page,256)){result=RWK_BOOT_PAGE_IO;goto done;}
    if(memcmp(page,record,12)||!blank(page+12,244)){result=RWK_BOOT_PAGE_IO;goto done;}
    receipt->format=RWK_NONCE_PAGE_PROOF_V1;
    receipt->evidence=RWK_NONCE_PAGE_REQUIRED_EVIDENCE;
    receipt->capacity=RWK_BOOT_PAGE_CAPACITY;receipt->slot=consumed;
    receipt->durable_boot=consumed+1;
    memcpy(receipt->provisioning_generation_tag,config->generation_tag,16);
    result=RWK_BOOT_PAGE_OK;
done:
    wipe(page,sizeof(page));wipe(blob,sizeof(blob));wipe(record,sizeof(record));wipe(check,sizeof(check));
    if(result){wipe(config,sizeof(*config));wipe(receipt,sizeof(*receipt));}
    return result;
}
