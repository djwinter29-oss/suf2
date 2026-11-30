// SPDX-License-Identifier: BSD-3-Clause
#include "suf2/suf2_region.h"
#include "port/suf2_crypto_port.h"
#include <stdio.h>
#include <string.h>

#ifdef SUF2_MEASURE_ALLOCATIONS
void suf2_test_alloc_reset(void);
int suf2_test_alloc_report(const char *phase);
#endif

static int decode(const char *hex, uint8_t *out, size_t size)
{
    if (strlen(hex) != 2 * size) return 1;
    for (size_t i = 0; i < 2 * size; i++) {
        unsigned char c = (unsigned char)hex[i];
        int value = c >= '0' && c <= '9' ? c - '0' :
                    c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (value < 0) return 1;
        if (i % 2) out[i / 2] |= (uint8_t)value;
        else out[i / 2] = (uint8_t)(value << 4);
    }
    return 0;
}

static int report(const char *phase)
{
#ifdef SUF2_MEASURE_ALLOCATIONS
    int result = suf2_test_alloc_report(phase);
    suf2_test_alloc_reset();
    return result;
#else
    (void)phase;
    return 0;
#endif
}

int main(int argc, char **argv)
{
    uint8_t public_key[SUF2_PUBLIC_KEY_SIZE], hash[SUF2_DIGEST_SIZE], signature[SUF2_SIGNATURE_SIZE];
    if (argc != 4 || decode(argv[1], public_key, sizeof public_key) ||
        decode(argv[2], hash, sizeof hash) || decode(argv[3], signature, sizeof signature)) {
        fputs("usage: test_crypto_vectors PUBLIC_POINT_HEX HASH_HEX SIGNATURE_HEX\n", stderr);
        return 2;
    }
#ifdef SUF2_MEASURE_ALLOCATIONS
    suf2_test_alloc_reset();
#endif
    /* SHA-256's published "abc" known answer, through the public incremental API. */
    static const uint8_t expected_digest[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint8_t digest[32];
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    if (suf2_region_init(&region, 3) != SUF2_OK ||
        suf2_region_update(&region, (const uint8_t *)"a", 1) != SUF2_OK ||
        suf2_region_update(&region, (const uint8_t *)"bc", 2) != SUF2_OK ||
        suf2_region_finish(&region, digest) != SUF2_OK ||
        memcmp(digest, expected_digest, sizeof digest) || report("sha256")) {
        fputs("SHA-256 known-answer or cleanup failed\n", stderr);
        return 1;
    }
    /* AES-256-GCM: zero key, IV and plaintext; no AAD (published GCM vector). */
    static const uint8_t ciphertext[16] = {
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18
    };
    static const uint8_t tag[16] = {
        0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19
    };
    const uint8_t key[32] = {0}, nonce[12] = {0}, expected_plaintext[16] = {0};
    uint8_t output[32];
    uint32_t used = 0, written;
    suf2_gcm_t gcm;
    if (suf2_gcm_start(&gcm, key, nonce, NULL, 0) != SUF2_OK) {
        fputs("GCM known-answer start failed\n", stderr);
        return 1;
    }
    const uint32_t lengths[] = {1, 7, 8};
    uint32_t offset = 0;
    for (unsigned i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        if (suf2_gcm_update(&gcm, ciphertext + offset, lengths[i], output + used,
                            sizeof output - used, &written) != SUF2_OK || written > 16 - used) {
            uint8_t tail[16];
            (void)suf2_gcm_finish(&gcm, tag, tail, &written);
            fputs("GCM known-answer update failed\n", stderr);
            return 1;
        }
        used += written;
        offset += lengths[i];
    }
    if (suf2_gcm_finish(&gcm, tag, output + used, &written) != SUF2_OK ||
        written > 16 || used + written != sizeof expected_plaintext ||
        memcmp(output, expected_plaintext, sizeof expected_plaintext) || report("gcm")) {
        fputs("GCM known-answer, output length or cleanup failed\n", stderr);
        return 1;
    }
    if (suf2_p256_verify(public_key, hash, signature) != SUF2_OK) {
        fputs("Independent WebCrypto P-256 known answer failed\n", stderr);
        return 1;
    }
    hash[0] ^= 1;
    if (suf2_p256_verify(public_key, hash, signature) != SUF2_E_SIGNATURE || report("p256")) {
        fputs("P-256 changed-digest rejection or cleanup failed\n", stderr);
        return 1;
    }
    return 0;
}
