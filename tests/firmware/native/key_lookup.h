#pragma once

#include "update_types.h"
#include "port/suf2_key_port.h"

typedef struct {
    const boot_signing_key_t *keys;
    size_t key_count;
    const boot_master_key_t *master_keys;
    size_t master_key_count;
} boot_test_keys_t;

suf2_status_t boot_key_config_check(const boot_test_keys_t *);
suf2_key_result_t boot_key_public(const boot_test_keys_t *, uint32_t, uint8_t *);
suf2_key_result_t boot_key_encryption(const boot_test_keys_t *, uint32_t, const uint8_t *, uint8_t *);
