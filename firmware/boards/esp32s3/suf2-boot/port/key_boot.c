#include "uECC.h"
#include "suf2/suf2_key_port.h"

suf2_key_result_t boot_validate_public_key(const uint8_t *key)
{
    if (!key) return SUF2_KEY_INVALID_ARGUMENT;
    return key[0] == 4 && uECC_valid_public_key(key + 1, uECC_secp256r1()) ?
           SUF2_KEY_OK : SUF2_KEY_INVALID;
}
