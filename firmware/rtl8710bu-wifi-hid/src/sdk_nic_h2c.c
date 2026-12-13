/* UMC NIC mailbox contract. Offsets are pinned to lib_wlan.a DWARF/_ADAPTER
 * 6320B and checked against original FillH2CCmd8711B instructions. This file
 * replaces the IoT-only 11-byte power command with the public NIC7 format. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifndef RWK_ACTIVE_STA_H2C
#define RWK_ACTIVE_STA_H2C 0
#endif

extern uint8_t rtw_read8(void *,uint32_t);
extern void rtw_write32(void *,uint32_t,uint32_t);
extern void rtw_enter_critical_mutex(void *,void *);
extern void rtw_exit_critical_mutex(void *,void *);
extern void rtw_acquire_wakelock(void);
extern void rtw_release_wakelock(void);
extern void rtw_msleep_os(int);
extern void rwk_scan_h2c_observed(uint8_t id,uint32_t bytes,int allowed);
extern void rwk_scan_unsupported_h2c(uint32_t detail);

enum { ADAPTER_HAL=5864,ADAPTER_REMOVED=6108,ADAPTER_BUDDY=6280,
       ADAPTER_H2C_MUTEX=6288,ADAPTER_SECONDARY=6293,ADAPTER_SMART_PS=5017,
       HAL_LAST_HMEBOX=420 };

static void *pointer_at(const void *base,unsigned off) {
    void *value;memcpy(&value,(const uint8_t *)base+off,sizeof(value));return value;
}
static uint32_t word(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static int reviewed(uint8_t id,uint32_t length) {
    switch(id) {
        case 0x00:return length==5; /* reserved-page locations */
        case 0x01:return length==3; /* media status / MACID */
        case 0x20:return length==7; /* active power mode */
        case 0x21:return length==4; /* PS tuning */
        case 0x40:return length==7; /* MACID / RAID / bandwidth / rate bitmap */
        case 0x42:return length==3||length==4
#if RWK_ACTIVE_STA_H2C
            ||length==5 /* PHYDM: MACID,0,RSSI,flags,signed RA threshold */
#endif
            ;
        case 0x43:return length==2; /* two MACIDs for TX report */
        default:return 0;
    }
}

int FillH2CCmd8711B(void *adapter,uint8_t id,uint32_t length,uint8_t *payload) {
    uint8_t bytes[8]={0},*hal;void *mutex;unsigned retry,box;uint32_t ipsr,removed;int result=0;
    __asm volatile("mrs %0, ipsr":"=r"(ipsr));
    if(ipsr||!adapter||!payload||length>7||!reviewed(id,length)) {
        rwk_scan_h2c_observed(id,length,0);return 0;
    }
    if(((uint8_t *)adapter)[ADAPTER_SECONDARY]) {
        void *primary=pointer_at(adapter,ADAPTER_BUDDY);if(primary)adapter=primary;
    }
    hal=pointer_at(adapter,ADAPTER_HAL);mutex=pointer_at(adapter,ADAPTER_H2C_MUTEX);
    if(!hal||!mutex) { rwk_scan_h2c_observed(id,length,0);return 0; }
    rtw_acquire_wakelock();rtw_enter_critical_mutex(mutex,0);
    memcpy(&removed,(uint8_t *)adapter+ADAPTER_REMOVED,4);if(removed==1)goto done;
    box=hal[HAL_LAST_HMEBOX]&3;
    for(retry=0;retry<101;retry++) {
        if(!(rtw_read8(adapter,0x1cc)&(1u<<box)))break;
        rtw_msleep_os(1);
    }
    if(retry==101)goto done;
    bytes[0]=id;memcpy(bytes+1,payload,length);
    /* EXT must be written before the command word that hands ownership to FW. */
    rtw_write32(adapter,0x1f0+box*4,word(bytes+4));
    rtw_write32(adapter,0x1d0+box*4,word(bytes));
    hal[HAL_LAST_HMEBOX]=(uint8_t)((box+1)&3);result=1;
done:
    rtw_exit_critical_mutex(mutex,0);rtw_release_wakelock();
    rwk_scan_h2c_observed(id,length,result);return result;
}

void rtl8711b_set_FwPsTuneParam_cmd(void *adapter) {
    /* Matches rtl8710b_cmd.c: beacon10,DTIM5,PS20ms/adopt1,DTIMperiod3. */
    uint8_t payload[4]={0x0a,0x05,0x29,0x03};
    (void)FillH2CCmd8711B(adapter,0x21,sizeof(payload),payload);
}

void rtl8711b_set_FwPwrMode_cmd(void *adapter,uint8_t mode) {
    uint8_t smart=0,payload[7]={0,2,4,0,0x0c,0x40,0};
    /* This validation target explicitly disables IPS/LPS. Sending an IoT
     * power mode value to the NIC firmware would silently change its meaning. */
    if(mode!=0)rwk_scan_unsupported_h2c(0x20000000u|mode);
    if(adapter)smart=((uint8_t *)adapter)[ADAPTER_SMART_PS]&15;
    payload[1]|=(uint8_t)(smart<<4);
    (void)FillH2CCmd8711B(adapter,0x20,sizeof(payload),payload);
}

#if RWK_ACTIVE_STA_H2C
void rtl8711b_set_FwRsvdPage_cmd(void *adapter,const uint8_t *locations) {
    /* Preserve the captured SDK's normal00/5 packing exactly. Its additional
     * unconditional83/7 is AOAC/WoWLAN, not a rate command. This always-active
     * STA build has neither WoWLAN nor BT and intentionally omits that feature.
     * Unknown83 remains refused by FillH2CCmd8711B. Vendor rtl8710b_cmd.c
     * independently gates the AOAC constructor behind CONFIG_WOWLAN. */
    uint8_t payload[5]={0};
    if(!locations)return;
    payload[0]=locations[0];payload[1]=locations[1];payload[2]=locations[2];
    (void)FillH2CCmd8711B(adapter,0x00,sizeof(payload),payload);
}
#endif
