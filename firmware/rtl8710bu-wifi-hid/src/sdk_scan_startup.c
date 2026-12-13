/* Minimal Image2 entry. Original ROM1 SDK RTC/ADC/MAC-burning init is omitted.
 * Image1 already established the silicon/Flash state before this entry.
 * This is an offline validation target until its ROM2 imports and USB recovery
 * path are reconciled. It is not a replacement for the original boot loader. */
#include "ameba_soc.h"
#include "build_info.h"
extern void APP_Start(void);

void BOOT_Image2(void) {
    u32 length=(u32)(__bss_end__-__bss_start__);
    _memset((void *)__bss_start__,0,length);
    SystemCoreClockUpdate();
    APP_Start();
}

IMAGE2_VALID_PATTEN_SECTION
const u8 RAM_IMG2_VALID_PATTEN[20]={
    'R','T','K','W','i','n',0,0xff,
    FW_VERSION&0xff,(FW_VERSION>>8)&0xff,
    FW_SUBVERSION&0xff,(FW_SUBVERSION>>8)&0xff,
    FW_CHIP_ID&0xff,(FW_CHIP_ID>>8)&0xff,
    FW_CHIP_VER,FW_BUS_TYPE,0,0,0,0
};
IMAGE2_ENTRY_SECTION
RAM_START_FUNCTION gImage2EntryFun0={BOOT_Image2,BOOT_Image2};
