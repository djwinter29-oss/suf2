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

static int check_gcm(uint32_t length)
{
    /* Zero key/IV/plaintext, no AAD: published 16-byte and frozen WebCrypto 17-byte answers. */
    static const uint8_t ciphertext[17] = {
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18, 0x72
    };
    static const uint8_t tags[2][16] = {
        {0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19},
        {0xb9, 0x49, 0x1b, 0x96, 0xac, 0x77, 0x39, 0xad, 0x52, 0x6d, 0x5d, 0x09, 0x85, 0x0e, 0xb4, 0xe6}
    };
    const uint8_t *tag = tags[length == 16 ? 0 : 1];
    const uint8_t key[32] = {0}, nonce[12] = {0}, expected_plaintext[17] = {0};
    const uint32_t splits[] = {0, 1, 7, 8, 15, 16};
    suf2_gcm_t gcm;
    for (unsigned repeat = 0; repeat < 3; repeat++) {
        for (unsigned split = 0; split < sizeof splits / sizeof splits[0]; split++) {
            for (unsigned bad = 0; bad < 2; bad++) {
                uint8_t output[32], tail[16], expected_tag[16];
                uint32_t used = 0, written = 0, offset = 0;
                memcpy(expected_tag, tag, sizeof expected_tag);
                expected_tag[repeat] ^= (uint8_t)bad;
                if (suf2_gcm_start(&gcm, key, nonce, NULL, 0) != SUF2_OK) {
                    fputs("Repeated GCM start failed\n", stderr);
                    return 1;
                }
                const uint32_t lengths[] = {splits[split], length - splits[split]};
                for (unsigned i = 0; i < 2; i++) {
                    if (suf2_gcm_update(&gcm, ciphertext + offset, lengths[i], output + used,
                                        sizeof output - used, &written) != SUF2_OK || written > length - used) {
                        (void)suf2_gcm_finish(&gcm, tag, tail, &written);
                        fputs("Chunked GCM update failed\n", stderr);
                        return 1;
                    }
                    used += written;
                    offset += lengths[i];
                }
                suf2_status_t status = suf2_gcm_finish(&gcm, expected_tag, tail, &written);
                if (status != (bad ? SUF2_E_GCM_TAG : SUF2_OK) || written > sizeof tail ||
                    (!bad && used + written != length)) {
                    fputs("GCM tag or output-length contract failed\n", stderr);
                    return 1;
                }
                if (!bad) {
                    memcpy(output + used, tail, written);
                    if (memcmp(output, expected_plaintext, length)) {
                        fputs("Chunked GCM known answer failed\n", stderr);
                        return 1;
                    }
                }
                if (report("gcm")) return 1;
            }
        }
    }
    return 0;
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
    if (check_gcm(16) || check_gcm(17)) return 1;
    for (unsigned repeat = 0; repeat < 3; repeat++) {
        if (suf2_p256_verify(public_key, hash, signature) != SUF2_OK || report("p256")) {
            fputs("Repeated WebCrypto P-256 known answer or cleanup failed\n", stderr);
            return 1;
        }
        hash[0] ^= 1;
        suf2_status_t changed = suf2_p256_verify(public_key, hash, signature);
        hash[0] ^= 1;
        if (changed != SUF2_E_SIGNATURE || report("p256")) {
            fputs("P-256 changed-digest rejection or cleanup failed\n", stderr);
            return 1;
        }
        uint8_t invalid[SUF2_PUBLIC_KEY_SIZE];
        memcpy(invalid, public_key, sizeof invalid);
        invalid[0] = 0x02;
        if (suf2_p256_verify(invalid, hash, signature) != SUF2_E_CRYPTO_BACKEND || report("p256")) {
            fputs("Malformed P-256 point rejection or cleanup failed\n", stderr);
            return 1;
        }
        memset(invalid, 0, sizeof invalid);
        invalid[0] = 0x04; /* (0, 0) is not on P-256. */
        if (suf2_p256_verify(invalid, hash, signature) != SUF2_E_CRYPTO_BACKEND || report("p256")) {
            fputs("Off-curve P-256 point rejection or cleanup failed\n", stderr);
            return 1;
        }
    }
    return 0;
}
