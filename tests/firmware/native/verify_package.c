// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/* Host-only package checking through public APIs; no install or boot simulation. */
#include <errno.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "suf2/suf2.h"
#include "key_port.h"

typedef struct {
    bool seen;
    suf2_block_metadata_t metadata;
    uint8_t plaintext[SUF2_BLOCK_PLAINTEXT_MAX];
} block_t;

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint32_t number(const char *text, const char **end)
{
    char *tail;
    errno = 0;
    unsigned long value = strtoul(text, &tail, 0);
    if (errno || tail == text || text[0] == '-' || value > UINT32_MAX || (!end && *tail)) {
        fprintf(stderr, "invalid unsigned integer: %s\n", text);
        exit(2);
    }
    if (end) *end = tail;
    return (uint32_t)value;
}

static const char *key_id(const char *text, uint32_t *id)
{
    const char *end;
    *id = number(text, &end);
    if (!*id || *end != ':' || !end[1]) {
        fprintf(stderr, "expected a nonzero key ID followed by :value\n");
        exit(2);
    }
    return end + 1;
}

static bool public_point(const char *hex, uint8_t *out)
{
    static const char digits[] = "0123456789abcdef";
    if (strlen(hex) != SUF2_PUBLIC_KEY_SIZE * 2) return false;
    for (size_t i = 0; i < SUF2_PUBLIC_KEY_SIZE; i++) {
        const char *high = strchr(digits, tolower((unsigned char)hex[2 * i]));
        const char *low = strchr(digits, tolower((unsigned char)hex[2 * i + 1]));
        if (!high || !low) return false;
        out[i] = (uint8_t)((high - digits) * 16 + low - digits);
    }
    return true;
}

static bool verify_images(const block_t *blocks, size_t count,
                          const suf2_manifest_region_view_t *regions, uint32_t region_count,
                          uint32_t base, uint32_t capacity, uint32_t *image_bytes)
{
    size_t next = 0;
    uint32_t total = 0;
    for (uint32_t r = 0; r < region_count; r++) {
        uint64_t address = read32(regions[r]);
        uint32_t remaining = read32(regions[r] + 4);
        if (address < base || address + remaining > (uint64_t)base + capacity) {
            fprintf(stderr, "region %u outside the requested image window\n", r);
            return false;
        }
        total += remaining;
        suf2_region_t region = SUF2_REGION_INITIALIZER;
        suf2_status_t status = suf2_region_init(&region, remaining);
        if (status != SUF2_OK) {
            fprintf(stderr, "region %u start: %s\n", r, suf2_status_name(status));
            return false;
        }
        while (remaining) {
            while (next < count && blocks[next].metadata.kind == SUF2_BLOCK_KIND_MANIFEST) next++;
            if (next == count) break;
            const block_t *block = &blocks[next++];
            uint32_t length = block->metadata.plaintext_length;
            if (block->metadata.location.image_address != address || length > remaining) {
                fprintf(stderr, "region %u has noncanonical or excess image bytes\n", r);
                status = suf2_region_finish(&region, NULL);
                if (status != SUF2_OK) fprintf(stderr, "hash cleanup: %s\n", suf2_status_name(status));
                return false;
            }
            status = suf2_region_update(&region, block->plaintext, length);
            if (status != SUF2_OK) {
                fprintf(stderr, "region %u update: %s\n", r, suf2_status_name(status));
                return false;
            }
            address += length;
            remaining -= length;
        }
        uint8_t digest[SUF2_DIGEST_SIZE];
        status = suf2_region_finish(&region, digest);
        if (status != SUF2_OK || memcmp(digest, regions[r] + 8, sizeof digest)) {
            fprintf(stderr, "region %u digest/coverage verification failed\n", r);
            return false;
        }
    }
    while (next < count && blocks[next].metadata.kind == SUF2_BLOCK_KIND_MANIFEST) next++;
    if (next != count) {
        fprintf(stderr, "image bytes outside the signed regions\n");
        return false;
    }
    *image_bytes = total;
    return true;
}

static bool verify(FILE *input, size_t count, const uint8_t *product,
                   uint32_t family, uint32_t base, uint32_t capacity, uint32_t max_regions)
{
    if (count > SIZE_MAX / sizeof(block_t)) {
        fprintf(stderr, "package too large for host memory\n");
        return false;
    }
    block_t *blocks = calloc(count, sizeof *blocks);
    if (!blocks) {
        fprintf(stderr, "cannot allocate package buffer\n");
        return false;
    }
    bool ok = false;
    suf2_package_crypto_session_t session = SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER;
    const suf2_block_policy_t policy = {
        .family_id = family, .max_blocks = (uint32_t)count,
        .max_manifest_size = SUF2_MAX_MANIFEST_SIZE,
        .image_capacity = SUF2_BLOCK_PLAINTEXT_MAX, .manifest_capacity = SUF2_BLOCK_PLAINTEXT_MAX
    };
    for (size_t i = 0; i < count; i++) {
        uint8_t packet[SUF2_BLOCK_SIZE], plaintext[SUF2_BLOCK_PLAINTEXT_MAX];
        suf2_block_metadata_t metadata;
        if (fread(packet, 1, sizeof packet, input) != sizeof packet) {
            fprintf(stderr, "cannot read package block %zu\n", i);
            goto done;
        }
        suf2_session_result_t result = suf2_session_process(&session, &policy, packet, plaintext, &metadata);
        if (result != SUF2_SESSION_PROCESS_READY) {
            fprintf(stderr, "package block %zu rejected: session result %d\n", i, result);
            goto done;
        }
        if (metadata.num_blocks != count || blocks[metadata.block_no].seen) {
            fprintf(stderr, "package has an inconsistent count or duplicate block index\n");
            goto done;
        }
        block_t *block = &blocks[metadata.block_no];
        block->seen = true;
        block->metadata = metadata;
        memcpy(block->plaintext, plaintext, metadata.plaintext_length);
    }
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE] = {0};
    bool covered[SUF2_MAX_MANIFEST_SIZE] = {false};
    uint32_t length = 0;
    for (size_t i = 0; i < count; i++) {
        const block_t *block = &blocks[i];
        if (block->metadata.kind != SUF2_BLOCK_KIND_MANIFEST) continue;
        uint32_t offset = block->metadata.location.manifest_offset;
        for (uint32_t j = 0; j < block->metadata.plaintext_length; j++) {
            if (covered[offset + j]) {
                fprintf(stderr, "overlapping manifest fragments in package file\n");
                goto done;
            }
            covered[offset + j] = true;
            manifest[offset + j] = block->plaintext[j];
        }
        if (offset + block->metadata.plaintext_length > length)
            length = offset + block->metadata.plaintext_length;
    }
    for (uint32_t i = 0; i < length; i++) {
        if (!covered[i]) {
            fprintf(stderr, "incomplete manifest coverage\n");
            goto done;
        }
    }
    const suf2_manifest_policy_t manifest_policy = {
        .family_id = family, .product_name = product, .max_regions = max_regions
    };
    const char *creator;
    const uint8_t *timestamp;
    const suf2_manifest_region_view_t *regions;
    uint32_t region_count;
    suf2_manifest_result_t result = suf2_manifest_verify(manifest, length, &manifest_policy,
                                                       &creator, &timestamp, &regions, &region_count);
    if (result != SUF2_MANIFEST_OK) {
        fprintf(stderr, "manifest rejected: result %d\n", result);
        goto done;
    }
    uint32_t image_bytes;
    if (!verify_images(blocks, count, regions, region_count, base, capacity, &image_bytes)) goto done;
    printf("{\"verify\":\"OK\",\"regions\":%u,\"image_bytes\":%u}\n", region_count, image_bytes);
    ok = true;
done:
    suf2_package_crypto_session_clear(&session);
    free(blocks);
    return ok;
}

int main(int argc, char **argv)
{
    native_keys_t keys = {0};
    const char *path = NULL, *master_path = NULL;
    uint8_t product[SUF2_PRODUCT_NAME_SIZE] = "suf2 test";
    uint32_t family = 0x12345678u, base = 0x10020000u, capacity = 65536, max_regions = SUF2_MAX_REGIONS;
    int exit_code = 2;
    FILE *input = NULL;
    for (int i = 1; i < argc; i += 2) {
        if (i + 1 == argc) goto arguments;
        const char *value = argv[i + 1];
        if (!strcmp(argv[i], "--stream")) path = value;
        else if (!strcmp(argv[i], "--key")) {
            if (keys.signing_id || !public_point(key_id(value, &keys.signing_id), keys.public_key)) goto arguments;
        } else if (!strcmp(argv[i], "--master-file")) {
            if (keys.master_id) goto arguments;
            master_path = key_id(value, &keys.master_id);
        } else if (!strcmp(argv[i], "--product")) {
            if (strlen(value) > sizeof product) goto arguments;
            memset(product, 0, sizeof product);
            memcpy(product, value, strlen(value));
        } else if (!strcmp(argv[i], "--family")) family = number(value, NULL);
        else if (!strcmp(argv[i], "--base")) base = number(value, NULL);
        else if (!strcmp(argv[i], "--max-size")) capacity = number(value, NULL);
        else if (!strcmp(argv[i], "--max-regions")) max_regions = number(value, NULL);
        else goto arguments;
    }
    if (!path || !keys.signing_id || !capacity || !max_regions || max_regions > SUF2_MAX_REGIONS ||
        (uint64_t)base + capacity > 0x100000000ull) goto arguments;
    if (master_path) {
        FILE *master = fopen(master_path, "rb");
        if (!master) {
            fprintf(stderr, "cannot open master-key file\n");
            goto done;
        }
        bool valid = fread(keys.master_key, 1, sizeof keys.master_key, master) == sizeof keys.master_key &&
                     fgetc(master) == EOF && !ferror(master);
        if (fclose(master) != 0) valid = false;
        if (!valid) {
            fprintf(stderr, "master-key file must contain exactly 32 bytes\n");
            goto done;
        }
    }
    input = fopen(path, "rb");
    if (!input || fseek(input, 0, SEEK_END) != 0) {
        fprintf(stderr, "cannot open/seek package file\n");
        goto done;
    }
    long size = ftell(input);
    if (size < 2 * SUF2_BLOCK_SIZE || (unsigned long)size > UINT32_MAX ||
        size % SUF2_BLOCK_SIZE || fseek(input, 0, SEEK_SET) != 0 ||
        (uint64_t)size / SUF2_BLOCK_SIZE > (uint64_t)capacity + SUF2_MAX_MANIFEST_SIZE) {
        fprintf(stderr, "invalid package file size\n");
        goto done;
    }
    native_keys_select(&keys);
    exit_code = verify(input, (size_t)size / SUF2_BLOCK_SIZE, product, family, base, capacity, max_regions) ? 0 : 1;
    goto done;
arguments:
    fprintf(stderr, "usage: suf2_verify_package --stream FILE --key ID:PUBLICHEX "
                    "[--master-file ID:FILE] [--product NAME] [--family N] "
                    "[--base N] [--max-size N] [--max-regions N]\n");
done:
    if (input && fclose(input) != 0) {
        fprintf(stderr, "cannot close package file\n");
        exit_code = 1;
    }
    native_keys_clear(&keys);
    return exit_code;
}
