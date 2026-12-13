/* GPL-2.0-only: offline original Linux parser/MCIR2 decoder fixture. */
#define main owner_reference_main
#include "build-offline/linux_oracle.c"
#undef main
void owner_oracle_reset(void) {reset();}
void owner_oracle_feed(const uint8_t *bytes,size_t length) {feed(bytes,length,(unsigned)length,false);}
int owner_oracle_metric(unsigned n) {
    switch(n){case 0:return input.rel[REL_X];case 1:return input.rel[REL_Y];
    case 2:return input.keys[KEY_LEFTSHIFT];case 3:return decode_errors;
    case 4:return decoded;case 5:return input.keys[KEY_F12];default:return -1;}
}
