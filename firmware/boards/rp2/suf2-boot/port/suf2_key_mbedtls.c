/* Point validation for the demos' software-backed key port. */
#include "mbedtls/ecp.h"
#include "suf2/suf2_key_port.h"

suf2_key_result_t boot_validate_public_key(const uint8_t *public_key)
{
    if (!public_key) return SUF2_KEY_INVALID_ARGUMENT;
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    suf2_key_result_t result = SUF2_KEY_BACKEND_FAILED;
    if (mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) == 0)
        result = public_key[0] == 4 &&
                 mbedtls_ecp_point_read_binary(&group, &point, public_key, SUF2_PUBLIC_KEY_SIZE) == 0 &&
                 mbedtls_ecp_check_pubkey(&group, &point) == 0 ? SUF2_KEY_OK : SUF2_KEY_INVALID;
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    return result;
}
