/* Wi-Fi-on/scan validation target. No AP, association, IP, HID or Flash writer. */
#include "platform_opts.h"
#include "FreeRTOS.h"
#include "task.h"
#include "wifi_conf.h"
#include <stdint.h>
#include <string.h>

typedef struct {
    uint8_t ssid[32],ssid_length,bssid[6],channel;
    int16_t rssi;
    uint32_t security;
} rwk_scan_item;
typedef struct {
    uint32_t magic,version,stage,error,progress,count,scan_complete,denied_nvm;
    uint32_t h2c_commands,h2c_denied,last_h2c,last_h2c_length;
    rwk_scan_item items[16];
} rwk_scan_record;
volatile rwk_scan_record rwk_scan_health={0x31535752,1};
rtw_mode_t wifi_mode=RTW_MODE_STA;

static rtw_result_t scanned(rtw_scan_handler_result_t *event) {
    unsigned index,length,i;
    if(event->scan_complete) { rwk_scan_health.scan_complete=1;return RTW_SUCCESS; }
    index=rwk_scan_health.count;
    if(index>=16)return RTW_SUCCESS;
    length=event->ap_details.SSID.len;if(length>32)length=32;
    for(i=0;i<length;i++)rwk_scan_health.items[index].ssid[i]=event->ap_details.SSID.val[i];
    rwk_scan_health.items[index].ssid_length=(uint8_t)length;
    for(i=0;i<6;i++)rwk_scan_health.items[index].bssid[i]=event->ap_details.BSSID.octet[i];
    rwk_scan_health.items[index].channel=event->ap_details.channel;
    rwk_scan_health.items[index].rssi=(int16_t)event->ap_details.signal_strength;
    rwk_scan_health.items[index].security=event->ap_details.security;
    rwk_scan_health.count=index+1;
    return RTW_SUCCESS;
}

void rwk_scan_task_entry(void *unused) {
    int result;unsigned wait;(void)unused;rwk_scan_health.stage=3;
    result=wifi_manager_init();
    if(result) { rwk_scan_health.error=(uint32_t)result;rwk_scan_health.stage=0xe001;goto idle; }
    rwk_scan_health.stage=4;result=wifi_on(RTW_MODE_STA);
    if(result<0) { rwk_scan_health.error=(uint32_t)result;rwk_scan_health.stage=0xe002;goto idle; }
    result=wifi_disable_powersave();
    if(result) { rwk_scan_health.error=(uint32_t)result;rwk_scan_health.stage=0xe012;goto idle; }
    rwk_scan_health.stage=5;result=wifi_scan_networks(scanned,0);
    if(result) { rwk_scan_health.error=(uint32_t)result;rwk_scan_health.stage=0xe003;goto idle; }
    for(wait=0;wait<200&&!rwk_scan_health.scan_complete;wait++) {
        ++rwk_scan_health.progress;vTaskDelay(100/portTICK_RATE_MS);
    }
    rwk_scan_health.stage=rwk_scan_health.scan_complete?6:0xe004;
idle:
    for(;;) { ++rwk_scan_health.progress;vTaskDelay(100/portTICK_RATE_MS); }
}

int main(void) {
    rwk_scan_health.stage=2;
    if(xTaskCreate(rwk_scan_task_entry,"rwk_scan",1536,0,tskIDLE_PRIORITY+2,0)!=pdPASS) {
        rwk_scan_health.stage=0xe000;for(;;);
    }
    vTaskStartScheduler();for(;;);
}
void _init(void) { }
void _fini(void) { }
void LOGUART_SetBaud_FromFlash(void) { }

/* No application path is allowed to program persistent storage in this target. */
void rwk_scan_nvm_denied(void) { ++rwk_scan_health.denied_nvm; }
void rwk_scan_h2c_observed(uint8_t id,uint32_t bytes,int allowed) {
    rwk_scan_health.last_h2c=id;rwk_scan_health.last_h2c_length=bytes;
    if(allowed)++rwk_scan_health.h2c_commands;else ++rwk_scan_health.h2c_denied;
}
void rwk_scan_unsupported_h2c(uint32_t detail) {
    uint32_t ipsr;__asm volatile("mrs %0, ipsr":"=r"(ipsr));
    rwk_scan_health.error=detail;rwk_scan_health.stage=0xe011;
    if(!ipsr)for(;;)vTaskDelay(100/portTICK_RATE_MS);
    for(;;);
}
void rwk_scan_unsupported_firmware(void) {
    uint32_t ipsr;__asm volatile("mrs %0, ipsr":"=r"(ipsr));
    rwk_scan_health.stage=0xe010;
    /* This target supports only the reviewed NIC image getter. Never return
     * success or an empty image for an unsupported firmware configuration. */
    if(!ipsr)vTaskDelete(0);
    for(;;);
}
