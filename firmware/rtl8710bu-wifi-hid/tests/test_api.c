#include "control.h"
#include "provision.h"
#include <string.h>
static rwk_control ctx;
static unsigned mouse_count, keyboard_count, release_count, rng_count, rng_fail;
static int backend_status;
static int random_bytes(void *p,uint8_t *out,size_t n) {
    unsigned i;(void)p;if(rng_fail)return -1;++rng_count;
    for(i=0;i<n;i++)out[i]=(uint8_t)(rng_count+i*13);
    return 0;
}
static int mouse(void *p,const uint8_t *b,size_t n) { (void)p;(void)b;(void)n;++mouse_count;return backend_status; }
static int keyboard(void *p,const uint8_t *b,size_t n) { (void)p;(void)b;(void)n;++keyboard_count;return backend_status; }
static void release(void *p) { (void)p;++release_count; }
int test_init(const uint8_t key[32]) {
    rwk_backend backend={random_bytes,mouse,keyboard,release,0};
    mouse_count=keyboard_count=release_count=rng_fail=0;backend_status=0;
    return rwk_init(&ctx,key,&backend);
}
int test_receive(const uint8_t *b,size_t n,uint32_t now,uint8_t *out) { return rwk_receive(&ctx,b,n,now,out); }
void test_tick(uint32_t now) { rwk_tick(&ctx,now); }
unsigned test_count(unsigned which) { return which==0?mouse_count:which==1?keyboard_count:release_count; }
void test_rng_fail(unsigned fail) { rng_fail=fail; }
void test_backend_status(int status) { backend_status=status; }
