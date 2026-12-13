#include <stddef.h>
void *memcpy(void *out,const void *in,size_t n) {unsigned char *a=out;const unsigned char *b=in;while(n--)*a++=*b++;return out;}
void *memset(void *out,int c,size_t n) {unsigned char *a=out;while(n--)*a++=(unsigned char)c;return out;}
int memcmp(const void *a,const void *b,size_t n) {const unsigned char *x=a,*y=b;while(n--){if(*x!=*y)return *x-*y;x++;y++;}return 0;}
void *memchr(const void *p,int c,size_t n) {const unsigned char *q=p;while(n--){if(*q==(unsigned char)c)return (void *)q;q++;}return 0;}
