#pragma once

#include "update_types.h"

suf2_key_result_t boot_validate_public_key(const uint8_t *);
suf2_key_result_t boot_key_public(const boot_policy_t *, uint32_t, uint8_t *);
suf2_key_result_t boot_key_encryption(const boot_policy_t *, uint32_t, const uint8_t *, uint8_t *);
