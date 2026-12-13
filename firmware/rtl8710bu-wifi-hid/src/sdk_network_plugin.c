/* Separate candidate; the frozen scan image and launcher are unchanged. */
#include "FreeRTOS.h"
#include "task.h"
#include "sdk_network_v2.h"
extern uint8_t __plugin_ramtext_start[],__plugin_ramtext_end[],__plugin_ramtext_load[];
extern uint8_t __plugin_data_start[],__plugin_data_end[],__plugin_data_load[];
extern uint8_t __plugin_bss_start[],__plugin_bss_end[];
extern int rwk_rom2_fingerprints_match(void);
int rwk_network_plugin_start(void) {
    uint32_t ipsr;uint8_t *out,*in;
    __asm volatile("mrs %0,ipsr":"=r"(ipsr));if(ipsr)return -1;
    if(!rwk_rom2_fingerprints_match())return -3;
    for(out=__plugin_ramtext_start,in=__plugin_ramtext_load;out<__plugin_ramtext_end;)*out++=*in++;
    for(out=__plugin_data_start,in=__plugin_data_load;out<__plugin_data_end;)*out++=*in++;
    for(out=__plugin_bss_start;out<__plugin_bss_end;)*out++=0;
    /* No persistent configuration region is assigned. The task waits for a
     * private RAM RWC2 provision record; it never treats ISO data as config. */
    return xTaskCreate(rwk_network_task_v2,"rwk_lan2",1024,0,tskIDLE_PRIORITY+2,0)==pdPASS?0:-2;
}
