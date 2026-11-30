// SPDX-License-Identifier: BSD-3-Clause
#include "port/suf2_crypto_port.h"

/* Deliberately unavailable SHA provider: exercises layout without fake crypto. */
suf2_status_t suf2_sha256_start(suf2_sha256_t *ctx)
{
    ctx->u.bytes[sizeof ctx->u.bytes - 1] = 0x55;
    return SUF2_E_CRYPTO_BACKEND;
}
suf2_status_t suf2_sha256_update(suf2_sha256_t *ctx, const uint8_t *data, uint32_t size)
{
    (void)ctx; (void)data; (void)size;
    return SUF2_E_CRYPTO_BACKEND;
}
suf2_status_t suf2_sha256_finish(suf2_sha256_t *ctx, uint8_t *digest)
{
    (void)ctx; (void)digest;
    return SUF2_E_CRYPTO_BACKEND;
}
