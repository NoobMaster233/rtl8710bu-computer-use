/* Link-audit entry only. This image is deliberately not packaged for flashing. */
#include "platform_opts.h"
#include "FreeRTOS.h"
#include "task.h"
#include "sdk_network.h"
int main(void) {
    if(rwk_network_start())for(;;);
    vTaskStartScheduler();for(;;);
}
void _init(void) { }
void _fini(void) { }
/* No UART settings partition is assumed on the observed adapter. */
void LOGUART_SetBaud_FromFlash(void) { }
