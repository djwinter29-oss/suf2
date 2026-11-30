#include <string.h>

#include "../key_validation.h"
#include "../update_helpers.h"
#include "suf2_keys.h"
#include "suf2_master_keys.h"

_Static_assert(SUF2_TRUSTED_KEY_COUNT == 1, "RP2 requires one signing public key");
_Static_assert(SUF2_MASTER_KEY_COUNT <= 1, "RP2 supports at most one master key");

suf2_key_result_t suf2_get_public_key(uint32_t id, uint8_t *key)
{
    if (!id || !key) return SUF2_KEY_INVALID_ARGUMENT;
    if (id != suf2_trusted_keys[0].id) return SUF2_KEY_NOT_FOUND;
    suf2_key_result_t result = boot_validate_public_key(suf2_trusted_keys[0].public_key);
    if (result == SUF2_KEY_OK) memcpy(key, suf2_trusted_keys[0].public_key, SUF2_PUBLIC_KEY_SIZE);
    return result;
}

suf2_key_result_t suf2_get_encryption_key(uint32_t id, const uint8_t *salt, uint8_t *key)
{
    if (!id || !salt || !key) return SUF2_KEY_INVALID_ARGUMENT;
#if SUF2_MASTER_KEY_COUNT == 0
    return SUF2_KEY_NOT_FOUND;
#else
    if (id != suf2_master_keys[0].id) return SUF2_KEY_NOT_FOUND;
    static const uint8_t info[] = "SUF2-PACKAGE-AEAD-v1";
    uint8_t derived[SUF2_AES_KEY_SIZE];
    suf2_status_t status = suf2_hkdf_sha256(salt, suf2_master_keys[0].key,
                                          info, sizeof info - 1u, derived);
    if (status == SUF2_OK) memcpy(key, derived, sizeof derived);
    boot_internal_erase(derived, sizeof derived);
    return status == SUF2_OK ? SUF2_KEY_OK : SUF2_KEY_BACKEND_FAILED;
#endif
}
