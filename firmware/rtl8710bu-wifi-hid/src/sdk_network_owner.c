/* Network producer for the real OEM mailbox owner. Separate review candidate.
 * No control context, nonce generator, USB service or NVM writer in this task. */
#include "platform_opts.h"
#include "FreeRTOS.h"
#include "task.h"
#include "wifi_conf.h"
#include "lwip_netconf.h"
#include "lwip/sockets.h"
#include "sdk_network_v2.h"
#include "owner_rpc_abi.h"
#include "mbedtls/aes.h"
#include "mbedtls/sha256.h"
#include <string.h>

volatile uint8_t rwk_runtime_provision_v2[RWK_PROVISION_V2_SIZE];
volatile rwk_network_health_v2 rwk_network_health={0x32485752,2};
volatile rwk_owner_rpc_interface rwk_owner_rpc;
rtw_mode_t wifi_mode=RTW_MODE_STA;
/* These immutable code exports let the SRAM owner share the reviewed XIP
 * crypto implementation. All contexts are caller-stack objects. No crypto
 * call is made before the child constructor or during boot-page PP. */
__attribute__((used)) const void *const rwk_owner_crypto_exports[]={
    mbedtls_aes_init,mbedtls_aes_free,mbedtls_aes_setkey_enc,mbedtls_aes_crypt_ctr,
    mbedtls_sha256_init,mbedtls_sha256_free,mbedtls_sha256_starts,
    mbedtls_sha256_update,mbedtls_sha256_finish
};
static uint32_t now_ms(void) {return (uint32_t)xTaskGetTickCount()*portTICK_RATE_MS;}
static void state(unsigned s,int e) {rwk_network_health.state=s;rwk_network_health.last_error=(uint32_t)e;}
static int code_pointer(uintptr_t p) {return (p&1u)&&p>=0x10032001u&&p<0x10039c00u;}
static int owner_snapshot(rwk_owner_rpc_interface *out) {
    if(rwk_owner_rpc.magic!=RWK_OWNER_RPC_MAGIC)return -1;
    __asm volatile("dmb":::"memory");
    memcpy(out,(const void *)&rwk_owner_rpc,sizeof(*out));
    if(out->magic!=RWK_OWNER_RPC_MAGIC||out->version!=1||out->bytes!=sizeof(*out)||
       out->capabilities!=RWK_OWNER_RPC_REQUIRED_CAPS||
       (uintptr_t)out->context<0x10032000u||(uintptr_t)out->context>=0x10039c00u||
       !code_pointer((uintptr_t)out->exchange)||!code_pointer((uintptr_t)out->release))return -1;
    return 0;
}
static void serve(const rwk_config *config,const rwk_owner_rpc_interface *owner) {
    int fd,receive_budget=176,timeout_ms=100;
    struct sockaddr_in local,peer,client;unsigned client_valid=0;
    uint8_t request[89],reply[88];
    fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0){state(0xe006,fd);return;}
    memset(&local,0,sizeof(local));local.sin_family=AF_INET;
    local.sin_addr.s_addr=INADDR_ANY;local.sin_port=htons(config->port);
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout_ms,sizeof(timeout_ms))||
       setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&receive_budget,sizeof(receive_budget))||
       bind(fd,(struct sockaddr *)&local,sizeof(local))) {
        state(0xe007,-1);closesocket(fd);return;
    }
    state(5,0);
    while(wifi_is_connected_to_ap()==RTW_SUCCESS) {
        socklen_t length=sizeof(peer);
        int n=recvfrom(fd,request,sizeof(request),0,(struct sockaddr *)&peer,&length);
        ++rwk_network_health.progress;rwk_network_health.uptime_ms=now_ms();
        if(n<0)continue;
        if(n!=88||length!=sizeof(peer)||peer.sin_family!=AF_INET)continue;
        if(client_valid&&request[5]!=1&&
          (client.sin_addr.s_addr!=peer.sin_addr.s_addr||client.sin_port!=peer.sin_port))continue;
        /* Synchronous reply is the actual owner's88B authenticated result,
         * not mere queue admission. The callback internally yields while
         * awaiting the lower-priority USB task and cancels on timeout. */
        if(owner->exchange(owner->context,request,reply)==0) {
            if(request[5]==1){client=peer;client_valid=1;}
            if(sendto(fd,reply,sizeof(reply),0,(struct sockaddr *)&peer,sizeof(peer))!=88)break;
        }
    }
    owner->release(owner->context);closesocket(fd);state(0xe008,-1);
}
void rwk_network_task_v2(void *unused) {
    uint8_t blob[164];rwk_config_v2 provision;rwk_config config;rwk_owner_rpc_interface owner;int result;
    (void)unused;state(1,0);
    for(;;) {
        for(unsigned i=0;i<164;i++)blob[i]=rwk_runtime_provision_v2[i];
        if(!rwk_config_decode_v2(blob,164,&provision)&&!owner_snapshot(&owner))break;
        ++rwk_network_health.progress;rwk_network_health.uptime_ms=now_ms();vTaskDelay(100/portTICK_RATE_MS);
    }
    memset(blob,0,sizeof(blob));config=provision.network;memset(&provision,0,sizeof(provision));
    rwk_network_health.config_source=3;
    rwk_network_health.nonce_ready=(owner.capabilities&RWK_OWNER_RPC_DURABLE_NONCE)!=0;
    rwk_network_health.input_backend_ready=(owner.capabilities&RWK_OWNER_RPC_INPUT_BACKEND)!=0;
    LwIP_Init();state(2,0);result=wifi_manager_init();
    if(result!=RTW_SUCCESS){state(0xe009,result);vTaskDelete(0);return;}
    if((result=wifi_on(RTW_MODE_STA))<0){state(0xe002,result);vTaskDelete(0);return;}
    if((result=wifi_disable_powersave())){state(0xe012,result);vTaskDelete(0);return;}
    for(;;) {
        state(3,0);
        result=wifi_connect(config.ssid,RTW_SECURITY_WPA2_AES_PSK,config.password,config.ssid_length,config.password_length,-1,0);
        if(result==RTW_SUCCESS) {
            state(4,0);result=LwIP_DHCP(0,DHCP_START);
            if(result==DHCP_ADDRESS_ASSIGNED) {
                extern struct netif xnetif[];uint8_t *ip=LwIP_GetIP(&xnetif[0]);
                if(ip)for(unsigned i=0;i<4;i++)rwk_network_health.ip[i]=ip[i];
                serve(&config,&owner);
            } else state(0xe004,result);
        } else state(0xe003,result);
        owner.release(owner.context);wifi_disconnect();vTaskDelay(5000/portTICK_RATE_MS);
    }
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
