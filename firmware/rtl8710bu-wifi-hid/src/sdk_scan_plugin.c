/* Foreground addon entry: retain the factory FreeRTOS and USB maintenance. */
#include "FreeRTOS.h"
#include "task.h"
#include <stdint.h>
extern uint8_t __plugin_ramtext_start[],__plugin_ramtext_end[],__plugin_ramtext_load[];
extern uint8_t __plugin_data_start[],__plugin_data_end[],__plugin_data_load[];
extern uint8_t __plugin_bss_start[],__plugin_bss_end[];
extern void rwk_scan_task_entry(void *);
#ifdef RWK_ACTUAL_ROM2_BUILD
extern int rwk_rom2_fingerprints_match(void);
#endif

int rwk_scan_plugin_start(void) {
    uint32_t ipsr;uint8_t *out,*in;
    __asm volatile("mrs %0, ipsr":"=r"(ipsr));
    if(ipsr)return -1;
#ifdef RWK_ACTUAL_ROM2_BUILD
    if(!rwk_rom2_fingerprints_match())return -3;
#endif
    for(out=__plugin_ramtext_start,in=__plugin_ramtext_load;out<__plugin_ramtext_end;)*out++=*in++;
    for(out=__plugin_data_start,in=__plugin_data_load;out<__plugin_data_end;)*out++=*in++;
    for(out=__plugin_bss_start;out<__plugin_bss_end;)*out++=0;
    return xTaskCreate(rwk_scan_task_entry,"rwk_scan",1536,0,tskIDLE_PRIORITY+2,0)==pdPASS?0:-2;
}
