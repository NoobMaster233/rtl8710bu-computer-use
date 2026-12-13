/* Source replacements for portable ROM imports. No target USB or MMIO here. */
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct _reent;

/* Newlib formatting uses the same allocator as the WLAN/RTOS. No independent
 * sbrk heap is allowed to collide with the reserved ROM/boot/DMA regions. */
extern void *pvPortMalloc(size_t length);
extern void vPortFree(void *pointer);
extern void *__wrap_realloc(void *pointer,size_t length);
/* SDK gcc_wrap references this spelling, but its heap_5 omits the function.
 * Use the documented heap_5 block header and allocation bit from that source. */
void *pvPortReAalloc(void *pointer,size_t length) {
    struct block_header { struct block_header *next;size_t size; };
    const size_t header_size=(sizeof(struct block_header)+7)&~(size_t)7;
    const size_t allocated=(size_t)1<<(sizeof(size_t)*8-1);
    struct block_header *header;size_t old_size;void *replacement;
    if(!pointer)return pvPortMalloc(length);
    if(!length) { vPortFree(pointer);return 0; }
    header=(struct block_header *)((uint8_t *)pointer-header_size);
    if(!(header->size&allocated)||(header->size&~allocated)<header_size)return 0;
    old_size=(header->size&~allocated)-header_size;
    if(length<=old_size)return pointer;
    replacement=pvPortMalloc(length);
    if(!replacement)return 0;
    memcpy(replacement,pointer,old_size);vPortFree(pointer);return replacement;
}
void *_malloc_r(struct _reent *r,size_t n) { (void)r;return pvPortMalloc(n); }
void _free_r(struct _reent *r,void *p) { (void)r;vPortFree(p); }
void *_realloc_r(struct _reent *r,void *p,size_t n) { (void)r;return __wrap_realloc(p,n); }
void *_calloc_r(struct _reent *r,size_t n,size_t width) {
    void *p;(void)r;if(width&&n>SIZE_MAX/width)return 0;
    n*=width;p=pvPortMalloc(n);if(p)memset(p,0,n);return p;
}

void *_memcpy(void *dst,const void *src,size_t n) { return memcpy(dst,src,n); }
void *_memset(void *dst,int value,size_t n) { return memset(dst,value,n); }
int _memcmp(const void *a,const void *b,size_t n) { return memcmp(a,b,n); }
char *_strncpy(char *a,const char *b,size_t n) { return strncpy(a,b,n); }
char *_strcpy(char *a,const char *b) { return strcpy(a,b); }
int _strncmp(const char *a,const char *b,size_t n) { return strncmp(a,b,n); }
size_t prvStrLen(const unsigned char *s) { return strlen((const char *)s); }
uint8_t prvStrCmp(const unsigned char *a,const unsigned char *b) { return (uint8_t)strcmp((const char *)a,(const char *)b); }
char *_strsep(char **s,const char *delim) { return strsep(s,delim); }
char *skip_spaces(const char *text) {
    while(*text==' '||*text=='\t'||*text=='\n'||*text=='\r'||*text=='\f'||*text=='\v'||*text==',')++text;
    return (char *)text;
}
int skip_atoi(const char **text) {
    unsigned value=0;while(**text>='0'&&**text<='9')value=value*10+(unsigned)(*(*text)++-'0');return (int)value;
}
const char *_parse_integer_fixup_radix(const char *text,unsigned int *base) {
    if(!*base) {
        if(text[0]=='0') {
            *base=8;
            if(text[1]=='x'||text[1]=='X') {
                unsigned next=(unsigned char)text[2];
                if((next>='0'&&next<='9')||(next>='a'&&next<='f')||(next>='A'&&next<='F'))*base=16;
            }
        }
        else *base=10;
    }
    if(*base==16&&text[0]=='0'&&(text[1]=='x'||text[1]=='X'))text+=2;
    return text;
}
unsigned long Strtoul(const char *s,char **end,unsigned int base) { return strtoul(s,end,(int)base); }
unsigned long simple_strtoul(const char *s,char **end,unsigned int base) { return strtoul(s,end,(int)base); }
long simple_strtol(const char *s,char **end,unsigned int base) { return strtol(s,end,(int)base); }
unsigned long long simple_strtoull(const char *s,char **end,unsigned int base) { return strtoull(s,end,(int)base); }
long long simple_strtoll(const char *s,char **end,unsigned int base) { return strtoll(s,end,(int)base); }
uint64_t div_u64(uint64_t value,uint32_t divisor) { return value/divisor; }
int64_t div_s64(int64_t value,int32_t divisor) { return value/divisor; }

int DiagPrintf(const char *format,...) { (void)format;return 0; }
int rtl_printf(const char *format,...) { (void)format;return 0; }
int rtl_snprintf(char *out,size_t length,const char *format,...) {
    int result;va_list args;va_start(args,format);result=vsnprintf(out,length,format,args);va_end(args);return result;
}
int rtl_sprintf(char *out,const char *format,...) {
    int result;va_list args;va_start(args,format);result=vsprintf(out,format,args);va_end(args);return result;
}

extern void rwk_scan_nvm_denied(void);
void FLASH_Erase(uint32_t kind,uint32_t address) { (void)kind;(void)address;rwk_scan_nvm_denied(); }
void FLASH_WriteEn(void) { rwk_scan_nvm_denied(); }
void FLASH_TxData12B(uint32_t address,uint8_t length,const uint8_t *data) {
    (void)address;(void)length;(void)data;rwk_scan_nvm_denied();
}
void FLASH_SetStatus(uint8_t command,uint32_t length,const uint8_t *data) {
    (void)command;(void)length;(void)data;rwk_scan_nvm_denied();
}
void FLASH_SetStatusBits(uint32_t bits,uint32_t state) {
    (void)bits;(void)state;rwk_scan_nvm_denied();
}
uint32_t EFUSE_OneByteWriteROM(uint32_t ctrl,uint16_t address,uint8_t value,uint8_t ldovoltage) {
    (void)ctrl;(void)address;(void)value;(void)ldovoltage;rwk_scan_nvm_denied();return 0;
}

/* Protocol constants, consistent with the public Realtek driver's IEEE/OUI
 * tables. Keeping these in this image removes their ROM-version dependency. */
const uint8_t RTW_WPA_OUI_TYPE[4]={0,0x50,0xf2,1};
const uint8_t WPA_CIPHER_SUITE_TKIP[4]={0,0x50,0xf2,2};
const uint8_t RSN_CIPHER_SUITE_TKIP[4]={0,0x0f,0xac,2};
const uint8_t RSN_CIPHER_SUITE_CCMP[4]={0,0x0f,0xac,4};
const uint8_t RSN_AUTH_KEY_MGMT_PSK_OVER_802_1X[4]={0,0x0f,0xac,2};
const uint8_t rtw_basic_rate_cck[4]={0x82,0x84,0x8b,0x96};
const uint8_t rtw_basic_rate_ofdm[3]={0x8c,0x98,0xb0};
const uint8_t rtw_basic_rate_mix[7]={0x82,0x84,0x8b,0x96,0x8c,0x98,0xb0};
const uint8_t REALTEK_96B_IE[6]={0,0xe0,0x4c,2,1,0x20};
const uint8_t AIRGOCAP_OUI[3]={0,0x0a,0xf5};
const uint8_t REALTEK_OUI[3]={0,0xe0,0x4c};
const uint8_t RALINK_OUI[3]={0,0x0c,0x43};
const uint8_t MARVELL_OUI[3]={0,0x50,0x43};
const uint8_t CISCO_OUI[3]={0,0x40,0x96};
const uint8_t BROADCOM_OUI1[3]={0,0x10,0x18};
const uint8_t BROADCOM_OUI2[3]={0,0x0a,0xf7};
const uint8_t ARTHEROS_OUI1[3]={0,3,0x7f};
const uint8_t ARTHEROS_OUI2[3]={0,0x13,0x74};
