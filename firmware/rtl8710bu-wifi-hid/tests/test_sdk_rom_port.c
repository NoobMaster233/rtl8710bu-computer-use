#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>

struct _reent;
void *pvPortReAalloc(void *,size_t);
void *_calloc_r(struct _reent *,size_t,size_t);
const char *_parse_integer_fixup_radix(const char *,unsigned int *);
int rtl_snprintf(char *,size_t,const char *,...);
uint32_t EFUSE_OneByteWriteROM(uint32_t,uint16_t,uint8_t,uint8_t);
void FLASH_Erase(uint32_t,uint32_t);
void FLASH_WriteEn(void);
void FLASH_TxData12B(uint32_t,uint8_t,const uint8_t *);

struct block_header { struct block_header *next;size_t size; };
static unsigned allocation_fail,live_blocks,denied;
static const size_t header_size=(sizeof(struct block_header)+7)&~(size_t)7;
static const size_t allocated=(size_t)1<<(sizeof(size_t)*8-1);
void *pvPortMalloc(size_t n) {
    struct block_header *header;size_t size;
    if(allocation_fail||n>SIZE_MAX-header_size-7)return 0;
    size=(header_size+n+7)&~(size_t)7;header=malloc(size);
    if(!header)return 0;
    header->next=0;header->size=size|allocated;++live_blocks;
    return (uint8_t *)header+header_size;
}
void vPortFree(void *pointer) {
    struct block_header *header;
    if(!pointer)return;
    header=(struct block_header *)((uint8_t *)pointer-header_size);
    assert(header->size&allocated);header->size&=~allocated;--live_blocks;free(header);
}
void *__wrap_realloc(void *p,size_t n) { return pvPortReAalloc(p,n); }
void rwk_scan_nvm_denied(void) { ++denied; }

int main(void) {
    uint8_t *p,*q;char out[32];unsigned int base;const char *text;
    p=pvPortReAalloc(0,8);assert(p);memcpy(p,"12345678",8);
    q=pvPortReAalloc(p,4);assert(q==p&&!memcmp(q,"1234",4));
    allocation_fail=1;q=pvPortReAalloc(p,128);
    assert(!q&&live_blocks==1&&!memcmp(p,"12345678",8));
    allocation_fail=0;q=pvPortReAalloc(p,128);
    assert(q&&q!=p&&live_blocks==1&&!memcmp(q,"12345678",8));
    assert(!pvPortReAalloc(q,0)&&live_blocks==0);
    assert(!_calloc_r(0,SIZE_MAX,2)&&live_blocks==0);
    p=_calloc_r(0,8,2);assert(p);
    for(unsigned i=0;i<16;i++)assert(p[i]==0);
    vPortFree(p);assert(!live_blocks);
    assert(rtl_snprintf(out,sizeof(out),"%02x:%02x",0x12,0xab)==5&&!strcmp(out,"12:ab"));
    base=0;text="0x1a";assert(_parse_integer_fixup_radix(text,&base)==text+2&&base==16);
    base=0;text="077";assert(_parse_integer_fixup_radix(text,&base)==text&&base==8);
    base=0;text="0xg";assert(_parse_integer_fixup_radix(text,&base)==text&&base==8);
    base=0;text="0";assert(_parse_integer_fixup_radix(text,&base)==text&&base==8);
    base=0;text="";assert(_parse_integer_fixup_radix(text,&base)==text&&base==10);
    assert(!EFUSE_OneByteWriteROM(0,0,0,0));FLASH_Erase(0,0);FLASH_WriteEn();FLASH_TxData12B(0,0,0);
    assert(denied==4);
    puts("SDK source-port allocation/failure/format/parser/NVM-denial checks passed");
    return 0;
}
