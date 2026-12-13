/* SDK integration only; actual ROM2 imports must be reconciled before execution. */
#include "platform_opts.h"
#include "FreeRTOS.h"
#include "task.h"
#include "wifi_conf.h"
#include "lwip_netconf.h"
#include "lwip/sockets.h"
#include "control.h"
#include "sdk_network.h"
#include "hardware_backend.h"
#include <string.h>

volatile uint8_t rwk_runtime_provision[RWK_PROVISION_SIZE];
volatile rwk_health_record rwk_health={0x31485752,1,0,0,0,0,{0,0,0,0}};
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

static int random_bytes(void *p,uint8_t *out,size_t n) { (void)p;return rwk_secure_random(out,n); }
static int mouse(void *p,const uint8_t *b,size_t n) { (void)p;return rtl_hid_send_mouse(b,n); }
static int keyboard(void *p,const uint8_t *b,size_t n) { (void)p;return rtl_hid_send_keyboard(b,n); }
static void release(void *p) { (void)p;rtl_hid_release_all(); }
static uint32_t now_ms(void) { return (uint32_t)xTaskGetTickCount()*portTICK_RATE_MS; }
static void state(unsigned s,int error) { rwk_health.state=s;rwk_health.last_error=(uint32_t)error; }

static void serve(rwk_config *config) {
    rwk_control controller;
    rwk_backend backend={random_bytes,mouse,keyboard,release,0};
    int fd,result;struct sockaddr_in local,peer,owner;unsigned owner_valid=0;
    /* Vendor lwIP1.4 expects int milliseconds for SO_RCVTIMEO. */
    int timeout_ms=100;
    uint8_t request[RWK_FRAME_SIZE+1],reply[RWK_FRAME_SIZE];
    if(rwk_init(&controller,config->key,&backend)) { state(0xe005,-1);return; }
    fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0) { state(0xe006,fd);return; }
    memset(&local,0,sizeof(local));local.sin_family=AF_INET;
    local.sin_addr.s_addr=INADDR_ANY;local.sin_port=htons(config->port);
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout_ms,sizeof(timeout_ms))||
            bind(fd,(struct sockaddr *)&local,sizeof(local))) {
        state(0xe007,-1);closesocket(fd);return;
    }
    state(5,0);
    while(wifi_is_connected_to_ap()==RTW_SUCCESS) {
        socklen_t length=sizeof(peer);
        int n=recvfrom(fd,request,sizeof(request),0,(struct sockaddr *)&peer,&length);
        uint32_t now=now_ms();rwk_tick(&controller,now);
        ++rwk_health.progress;rwk_health.uptime_ms=now;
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

static void network_task(void *unused) {
    uint8_t blob[RWK_PROVISION_SIZE];rwk_config config;int result;unsigned i;
    (void)unused;state(1,0);
    for(;;) {
        for(i=0;i<RWK_PROVISION_SIZE;i++)blob[i]=rwk_runtime_provision[i];
        if(!rwk_config_decode(blob,&config))break;
        ++rwk_health.progress;rwk_health.uptime_ms=now_ms();vTaskDelay(100/portTICK_RATE_MS);
    }
    memset(blob,0,sizeof(blob));LwIP_Init();state(2,0);
    /* SDK event delivery may use its own worker, depending on configuration. */
    result=wifi_manager_init();
    if(result!=RTW_SUCCESS) { state(0xe009,result);vTaskDelete(0);return; }
    result=wifi_on(RTW_MODE_STA);
    if(result!=RTW_SUCCESS) { state(0xe002,result);vTaskDelete(0);return; }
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
                if(ip)for(i=0;i<4;i++)rwk_health.ip[i]=ip[i];
                serve(&config);
            } else state(0xe004,result);
        } else state(0xe003,result);
        rtl_hid_release_all();wifi_disconnect();vTaskDelay(5000/portTICK_RATE_MS);
    }
}

int rwk_network_start(void) {
    return xTaskCreate(network_task,"rwk_lan",1024,0,tskIDLE_PRIORITY+2,0)==pdPASS?0:-1;
}
