/* SDK integration only; actual ROM2 imports must be reconciled before execution. */
#include "platform_opts.h"
#include "FreeRTOS.h"
#include "task.h"
#include "wifi_conf.h"
#include "lwip_netconf.h"
#include "lwip/sockets.h"
#include "control.h"
#include "sdk_network_v2.h"
#include "hardware_backend.h"
#include <string.h>

volatile uint8_t rwk_runtime_provision_v2[RWK_PROVISION_V2_SIZE];
volatile rwk_network_health_v2 rwk_network_health={0x32485752,2};
rtw_mode_t wifi_mode=RTW_MODE_STA;

__attribute__((weak)) int rwk_secure_random(uint8_t *out,size_t length) {
    (void)out;(void)length;return -95;
}
__attribute__((weak)) int rtl_hid_send_mouse(const uint8_t *report,size_t length) {
    (void)report;(void)length;return -95;
}
__attribute__((weak)) int rtl_hid_send_keyboard(const uint8_t *report,size_t length) {
    (void)report;(void)length;return -95;
}
__attribute__((weak)) void rtl_hid_release_all(void) { }

__attribute__((weak)) int rwk_boot_receipt_get(rwk_nonce_boot_receipt *receipt) {(void)receipt;return -95;}
__attribute__((weak)) int rwk_input_backend_available(void) {return 0;}
static int random_bytes(void *p,uint8_t *out,size_t n) {
    (void)p;if(!rwk_network_health.nonce_ready) {memset(out,0,n);return -95;}
    return rwk_nonce_counter_random(0,out,n);
}
static int mouse(void *p,const uint8_t *b,size_t n) { (void)p;return rwk_input_backend_available()?rtl_hid_send_mouse(b,n):-95; }
static int keyboard(void *p,const uint8_t *b,size_t n) { (void)p;return rwk_input_backend_available()?rtl_hid_send_keyboard(b,n):-95; }
static void release(void *p) { (void)p;rtl_hid_release_all(); }
static uint32_t now_ms(void) { return (uint32_t)xTaskGetTickCount()*portTICK_RATE_MS; }
static void state(unsigned s,int error) { rwk_network_health.state=s;rwk_network_health.last_error=(uint32_t)error; }

static void serve(rwk_config *config) {
    rwk_control controller;
    rwk_backend backend={random_bytes,mouse,keyboard,release,0};
    int fd,result,receive_budget=2*RWK_FRAME_SIZE,timeout_ms=100;
    struct sockaddr_in local,peer,owner;unsigned owner_valid=0;
    uint8_t request[RWK_FRAME_SIZE+1],reply[RWK_FRAME_SIZE];
    if(rwk_init(&controller,config->key,&backend)) { state(0xe005,-1);return; }
    fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0) { state(0xe006,fd);return; }
    memset(&local,0,sizeof(local));local.sin_family=AF_INET;
    local.sin_addr.s_addr=INADDR_ANY;local.sin_port=htons(config->port);
    /* This vendor lwIP1.4 ABI takes int milliseconds, not struct timeval. */
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout_ms,sizeof(timeout_ms))||
            setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&receive_budget,sizeof(receive_budget))||
            bind(fd,(struct sockaddr *)&local,sizeof(local))) {
        state(0xe007,-1);closesocket(fd);return;
    }
    state(5,0);
    while(wifi_is_connected_to_ap()==RTW_SUCCESS) {
        socklen_t length=sizeof(peer);
        int n=recvfrom(fd,request,sizeof(request),0,(struct sockaddr *)&peer,&length);
        uint32_t now=now_ms();rwk_tick(&controller,now);
        ++rwk_network_health.progress;rwk_network_health.uptime_ms=now;
        rwk_network_health.input_backend_ready=rwk_input_backend_available()!=0;
        if(n<0)continue;
        if(n!=(int)RWK_FRAME_SIZE||length!=sizeof(peer)||peer.sin_family!=AF_INET)continue;
        if(owner_valid&&controller.active&&request[5]!=RWK_HELLO&&
           (owner.sin_addr.s_addr!=peer.sin_addr.s_addr||owner.sin_port!=peer.sin_port))continue;
        result=rwk_receive(&controller,request,(unsigned)n,now,reply);
        if(result==RWK_OK) {
            if(request[5]==RWK_HELLO) { owner=peer;owner_valid=1; }
            if(sendto(fd,reply,sizeof(reply),0,(struct sockaddr *)&peer,sizeof(peer))!=(int)sizeof(reply))break;
        }
    }
    rwk_stop(&controller);closesocket(fd);state(0xe008,-1);
}

void rwk_network_task_v2(void *unused) {
    uint8_t blob[RWK_PROVISION_V2_SIZE];rwk_config config;rwk_config_v2 provision;rwk_nonce_boot_receipt receipt;int result;unsigned i;
    (void)unused;state(1,0);
    for(;;) {
        for(i=0;i<RWK_PROVISION_V2_SIZE;i++)blob[i]=rwk_runtime_provision_v2[i];
        if(!rwk_config_decode_v2(blob,sizeof(blob),&provision)) {rwk_network_health.config_source=2;break;}
        ++rwk_network_health.progress;rwk_network_health.uptime_ms=now_ms();vTaskDelay(100/portTICK_RATE_MS);
    }
    memset(blob,0,sizeof(blob));config=provision.network;
    /* One attempt per CPU boot; reconnect never resets nonce state. */
    memset(&receipt,0,sizeof(receipt));
    if(!rwk_boot_receipt_get(&receipt)&&!rwk_nonce_counter_init(config.key,provision.generation_tag,&receipt))rwk_network_health.nonce_ready=1;
    memset(&receipt,0,sizeof(receipt));memset(&provision,0,sizeof(provision));
    LwIP_Init();state(2,0);
    /* SDK event delivery may use its own worker, depending on configuration. */
    result=wifi_manager_init();
    if(result!=RTW_SUCCESS) { state(0xe009,result);vTaskDelete(0);return; }
    result=wifi_on(RTW_MODE_STA);
    if(result<0) {state(0xe002,result);vTaskDelete(0);return;}
    result=wifi_disable_powersave();if(result) {state(0xe012,result);vTaskDelete(0);return;}
    for(;;) {
        state(3,0);
        result=wifi_connect(config.ssid,RTW_SECURITY_WPA2_AES_PSK,config.password,
                    config.ssid_length,config.password_length,-1,0);
        if(result==RTW_SUCCESS) {
            state(4,0);
            result=LwIP_DHCP(0,DHCP_START);
            if(result==DHCP_ADDRESS_ASSIGNED) {
                extern struct netif xnetif[];
                uint8_t *ip=LwIP_GetIP(&xnetif[0]);
                if(ip)for(i=0;i<4;i++)rwk_network_health.ip[i]=ip[i];
                serve(&config);
            } else state(0xe004,result);
        } else state(0xe003,result);
        rtl_hid_release_all();wifi_disconnect();vTaskDelay(5000/portTICK_RATE_MS);
    }
}

int rwk_network_start(void) {
    return xTaskCreate(rwk_network_task_v2,"rwk_lan",1024,0,tskIDLE_PRIORITY+2,0)==pdPASS?0:-1;
}

void rwk_scan_nvm_denied(void) {++rwk_network_health.denied_nvm;}
void rwk_scan_h2c_observed(uint8_t id,uint32_t n,int allowed) {
    rwk_network_health.last_h2c=id;rwk_network_health.last_h2c_length=n;
    if(allowed)++rwk_network_health.h2c_commands;else ++rwk_network_health.h2c_denied;
}
void rwk_scan_unsupported_h2c(uint32_t detail) {
    uint32_t ipsr;__asm volatile("mrs %0,ipsr":"=r"(ipsr));state(0xe011,(int)detail);
    if(!ipsr)for(;;)vTaskDelay(100/portTICK_RATE_MS);for(;;);
}
void rwk_scan_unsupported_firmware(void) {rwk_scan_unsupported_h2c(0xe010);}
void _init(void) {} void _fini(void) {} void LOGUART_SetBaud_FromFlash(void) {}
