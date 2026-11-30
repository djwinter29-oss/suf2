// SPDX-License-Identifier: BSD-3-Clause
#include "suf2/suf2.h"
#include <stdio.h>
#include <string.h>

static size_t text(void *ctx, char *buf, size_t size)
{
    size_t length = *(const size_t *)ctx;
    if (length >= size) return size;
    memset(buf, 'R', length);
    return length;
}

int main(void)
{
    struct {
        suf2_region_t region;
        uint64_t guard;
    } state = {SUF2_REGION_INITIALIZER, UINT64_C(0x123456789abcdef0)};
    suf2_disk_t disk;
    size_t length = sizeof disk.text - 1;
    suf2_disk_config_t config = {&length, text, text};
    uint8_t sector[SUF2_BLOCK_SIZE];
    if (sizeof state.region.hash.u.bytes != EXPECTED_SHA || sizeof disk.text != EXPECTED_TEXT ||
        suf2_region_init(&state.region, 3) != SUF2_E_CRYPTO_BACKEND ||
        state.guard != UINT64_C(0x123456789abcdef0) ||
        suf2_disk_init(&disk, &config) != SUF2_OK ||
        suf2_disk_read(&disk, 0, 0, sector, sizeof sector) != SUF2_OK ||
        memcmp(sector + 510, "\x55\xaa", 2) != 0) {
        fputs("Independent consumer configuration or API contract failed\n", stderr);
        return 1;
    }
    if (suf2_disk_read(&disk, 77, (uint32_t)length - 1, sector, 2) != SUF2_OK ||
        sector[0] != 'R' || sector[1] != 0) {
        fputs("Configured disk text boundary was not preserved\n", stderr);
        return 1;
    }
#ifdef SUF2_DISK_INFO_TEXT
    static const char expected[] = SUF2_DISK_INFO_TEXT;
    uint8_t content[sizeof expected];
    config.info_text = NULL;
    if (suf2_disk_init(&disk, &config) != SUF2_OK ||
        suf2_disk_read(&disk, 65, 0, sector, sizeof sector) != SUF2_OK) {
        fputs("Custom information still requires a renderer\n", stderr);
        return 1;
    }
    uint32_t file_size = (uint32_t)sector[92] | (uint32_t)sector[93] << 8 |
                         (uint32_t)sector[94] << 16 | (uint32_t)sector[95] << 24;
    if (file_size != sizeof expected - 1 ||
        suf2_disk_read(&disk, 69, 0, content, file_size ? file_size : 1) != SUF2_OK ||
        memcmp(content, expected, file_size ? file_size : 1) != 0) {
        fputs("Custom information contents or directory size did not match\n", stderr);
        return 1;
    }
#endif
    length++;
    if (suf2_disk_read(&disk, 77, 0, sector, sizeof sector) != SUF2_E_ARGUMENT) {
        fputs("Configured disk text truncation was accepted\n", stderr);
        return 1;
    }
#ifdef SUF2_DISK_INFO_TEXT
    config.info_text = text;
    if (suf2_disk_init(&disk, &config) != SUF2_OK ||
        suf2_disk_read(&disk, 69, 0, content, file_size ? file_size : 1) != SUF2_OK ||
        memcmp(content, expected, file_size ? file_size : 1) != 0) {
        fputs("Information renderer overrode the configured message\n", stderr);
        return 1;
    }
#endif
    printf("session=%zu region=%zu sha=%zu disk=%zu\n",
           sizeof(suf2_package_crypto_session_t), sizeof(suf2_region_t),
           sizeof(suf2_sha256_t), sizeof(suf2_disk_t));
    return 0;
}
