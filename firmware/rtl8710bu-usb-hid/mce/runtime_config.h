#ifndef MCE_RUNTIME_CONFIG_H
#define MCE_RUNTIME_CONFIG_H
#include <stdint.h>
/* Host fills only this private RAM envelope after the exact payload upload.
 * Neither the envelope nor the derived page image may enter diagnostic logs. */
extern volatile uint8_t mce_private_initial_provision[164];
typedef struct {
    uint32_t magic,version,phase,error,PP_started,PP_verified,last_page,commit_verified;
} mce_config_install_status;
extern volatile mce_config_install_status mce_config_status;
int mce_config_install_foreground(void);
#endif
