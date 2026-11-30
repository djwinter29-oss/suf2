#pragma once

#include "image_check.h"
#ifndef BOOTLOADER_BUILD
#include "receiver.h"
#endif

suf2_status_t boot_store_init(boot_store_t *, const boot_store_config_t *);
boot_staging_t boot_store_sink(boot_store_t *);
boot_reader_t boot_store_app_reader(boot_store_t *);
suf2_status_t boot_store_read_meta(boot_store_t *, uint8_t [SUF2_MAX_MANIFEST_SIZE], uint32_t *, boot_meta_state_t *);
/* Every commit re-verifies the installed bytes before making them eligible. */
suf2_status_t boot_store_commit(boot_store_t *, const uint8_t *, uint32_t,
                               const boot_policy_t *, const boot_target_t *);
suf2_status_t boot_store_install(boot_store_t *, const uint8_t *, uint32_t,
                                const boot_policy_t *, const boot_target_t *, const boot_reader_t *);
/* Keep the complete session, policy, and staged bytes unchanged for this call. */
#ifndef BOOTLOADER_BUILD
suf2_status_t boot_store_finish(boot_store_t *, boot_session_t *);
#endif
