#include "control.h"
#include "provision.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned calls;
static int rng(void *p,uint8_t *b,size_t n) { (void)p;while(n--)*b++=0x42;return 0; }
static int input(void *p,const uint8_t *b,size_t n) { (void)p;(void)b;(void)n;calls++;return 0; }
static void release(void *p) { (void)p;calls++; }
int main(void) {
    rwk_control c;rwk_config cfg;rwk_backend backend={rng,input,input,release,0};
    uint8_t key[32]={1},packet[192],out[88];unsigned i,j;uint32_t state=0x91a43789;
    assert(!rwk_init(&c,key,&backend));
    for(i=0;i<20000;i++) {
        for(j=0;j<sizeof(packet);j++) { state=state*1664525u+1013904223u;packet[j]=(uint8_t)(state>>24); }
        if(i%3==0) { memcpy(packet,"RWK1",4);packet[4]=1;packet[5]=2;packet[6]=3; }
        rwk_receive(&c,packet,i%sizeof(packet),i*53u,out);
        rwk_tick(&c,i*53u);rwk_config_decode(packet,&cfg);
    }
    assert(!calls);rwk_stop(&c);puts("20000 malformed frames/configurations rejected without input");return 0;
}
