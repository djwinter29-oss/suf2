// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_harness.c
 * @brief Native end-to-end harness for SUF2 package reception and storage.
 *
 * Native harness for the SUF2 core. Feeds a stream of 512-byte sectors into a
 * session over simulated NOR and checks the result with the reusable store.
 * Prints one JSON object.
 *
 *   suf2_harness --stream FILE --product NAME --family N --base ADDR
 *                --key ID:PUBHEX65 [--key ...] [--master-file ID:PATH ...]
 *                [--strategy flash|ram] [--capacity N] [--max-size N] [--bitmap-bytes N]
 *                [--max-regions N] [--alignment N] [--require-encryption]
 *                [--tamper-installed OFFSET] [--fail-after N] [--installed-out FILE]
 *
 * Strategies match the boards: "flash" programs the application slot as each
 * block arrives (RP2); "ram" fills a RAM buffer and installs it after
 * verification (ESP32-S3). Master-key files hold exactly the 32-byte K_master
 * so secrets never appear on a command line. --fail-after makes flash
 * mutations fail after N operations once reception ends, then retries.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "suf2/suf2.h"
#include "suf2/suf2_store.h"

typedef struct {
    uint8_t *data;
    uint32_t size;
} ram_t;

static long fail_after = -1;
static unsigned mutations;

static suf2_status_t flash_erase(void *ctx, uint32_t offset, uint32_t len)
{
    ram_t *r = ctx;
    if ((uint64_t)offset + len > r->size || offset % 4096 || len % 4096) return SUF2_E_STORAGE;
    if (fail_after >= 0 && mutations >= (unsigned long)fail_after) return SUF2_E_STORAGE;
    mutations++;
    memset(r->data + offset, 0xff, len);
    return SUF2_OK;
}

static suf2_status_t flash_program(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    ram_t *r = ctx;
    if ((uint64_t)offset + len > r->size || offset % 256 || len % 256) return SUF2_E_STORAGE;
    if (fail_after >= 0 && mutations >= (unsigned long)fail_after) return SUF2_E_STORAGE;
    mutations++;
    for (uint32_t i = 0; i < len; i++) {
        if ((r->data[offset + i] & data[i]) != data[i]) return SUF2_E_STORAGE;
        r->data[offset + i] &= data[i];
    }
    return SUF2_OK;
}

static suf2_status_t ram_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    ram_t *r = ctx;
    if ((uint64_t)offset + len > r->size) return SUF2_E_STORAGE;
    memcpy(buf, r->data + offset, len);
    return SUF2_OK;
}

static suf2_status_t ram_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    ram_t *r = ctx;
    if ((uint64_t)offset + len > r->size) return SUF2_E_STORAGE;
    memcpy(r->data + offset, data, len);
    return SUF2_OK;
}

static int hex_bytes(const char *hex, uint8_t *out, size_t n)
{
    if (strlen(hex) != n * 2) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void usage(void)
{
    fprintf(stderr, "bad arguments; see the comment at the top of suf2_harness.c\n");
    exit(2);
}

/* Parse "ID:rest" and return rest. */
static const char *split_id(const char *text, uint32_t *id)
{
    char *end;
    unsigned long value = strtoul(text, &end, 0);
    if (*end != ':' || value == 0 || value > UINT32_MAX) usage();
    *id = (uint32_t)value;
    return end + 1;
}

int main(int argc, char **argv)
{
    const char *stream_path = NULL, *installed_out = NULL;
    suf2_signing_key_t keys[4];
    suf2_master_key_t masters[4];
    suf2_policy_t policy = {0};
    uint32_t capacity = 64 * 1024, bitmap_bytes = 64;
    long tamper = -1, inject = -1;
    bool ram_strategy = false;
    policy.max_image_size = 64 * 1024;
    policy.max_regions = SUF2_MAX_REGIONS;
    policy.region_alignment = 4096;
    policy.keys = keys;
    policy.master_keys = masters;
    memcpy(policy.product_name, "suf2 test\0\0\0", SUF2_PRODUCT_NAME_SIZE);
    policy.family_id = 0x12345678;
    policy.execution_base = 0x10020000;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "--require-encryption")) {
            policy.require_encryption = true;
            continue;
        }
        if (!v) usage();
        i++;
        if (!strcmp(a, "--stream")) stream_path = v;
        else if (!strcmp(a, "--product")) {
            if (strlen(v) > SUF2_PRODUCT_NAME_SIZE) usage();
            memset(policy.product_name, 0, SUF2_PRODUCT_NAME_SIZE);
            memcpy(policy.product_name, v, strlen(v));
        } else if (!strcmp(a, "--family")) policy.family_id = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--base")) policy.execution_base = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--max-size")) policy.max_image_size = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--max-regions")) policy.max_regions = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--alignment")) policy.region_alignment = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--capacity")) capacity = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--bitmap-bytes")) bitmap_bytes = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--tamper-installed")) tamper = strtol(v, NULL, 0);
        else if (!strcmp(a, "--fail-after")) inject = strtol(v, NULL, 0);
        else if (!strcmp(a, "--installed-out")) installed_out = v;
        else if (!strcmp(a, "--strategy")) ram_strategy = !strcmp(v, "ram");
        else if (!strcmp(a, "--master-file")) {
            if (policy.master_key_count == 4) usage();
            suf2_master_key_t *k = &masters[policy.master_key_count];
            const char *path = split_id(v, &k->id);
            FILE *key_file = fopen(path, "rb");
            if (!key_file) { perror(path); return 2; }
            int valid = fread(k->key, 1, sizeof k->key, key_file) == sizeof k->key && fgetc(key_file) == EOF;
            fclose(key_file);
            if (!valid) usage();
            policy.master_key_count++;
        } else if (!strcmp(a, "--key")) {
            if (policy.key_count == 4) usage();
            suf2_signing_key_t *k = &keys[policy.key_count];
            if (hex_bytes(split_id(v, &k->id), k->public_key, SUF2_PUBLIC_KEY_SIZE)) usage();
            policy.key_count++;
        } else usage();
    }
    if (!stream_path || capacity % 4096) usage();

    FILE *f = fopen(stream_path, "rb");
    if (!f) { perror(stream_path); return 2; }

    ram_t flash = {malloc(4096 + capacity), 4096 + capacity};
    ram_t candidate = {malloc(capacity), capacity};
    uint32_t max_blocks = bitmap_bytes * 8;
    uint8_t *bitmap = calloc(1, bitmap_bytes);
    uint8_t *fingerprints = calloc(max_blocks, SUF2_DIGEST_SIZE);
    suf2_block_t *descriptors = calloc(max_blocks, sizeof *descriptors);
    uint32_t erased_bytes = (capacity / 4096 + 7) / 8;
    uint8_t *erased = calloc(1, erased_bytes);
    if (!flash.data || !candidate.data || !bitmap || !fingerprints || !descriptors || !erased) {
        fprintf(stderr, "allocation failed\n");
        return 2;
    }
    memset(flash.data, 0xff, flash.size);
    memset(candidate.data, 0xff, candidate.size);
    suf2_store_t store;
    const suf2_store_config_t store_cfg = {
        .ctx = &flash, .flash_size = flash.size, .meta_offset = 0, .app_offset = 4096, .slot_size = capacity,
        .read = ram_read, .erase = flash_erase, .program = flash_program,
        .erased_bitmap = erased, .erased_bitmap_size = erased_bytes,
    };
    if (suf2_store_init(&store, &store_cfg) != SUF2_OK) return 2;
    suf2_staging_t sink = suf2_store_sink(&store);
    if (ram_strategy) sink = (suf2_staging_t){.ctx = &candidate, .write = ram_write, .read = ram_read};
    suf2_session_config_t cfg = {
        .staging = &sink, .policy = &policy, .bitmap = bitmap, .bitmap_size = bitmap_bytes,
        .fingerprints = fingerprints, .fingerprints_size = max_blocks * SUF2_DIGEST_SIZE,
        .blocks = descriptors, .blocks_capacity = max_blocks,
    };
    suf2_session_t session;
    if (suf2_session_init(&session, &cfg) != SUF2_OK) return 2;

    /* One letter per sector: Ignored, Staged, Duplicate, Rejected. */
    char results[4096] = "";
    char reports[8192] = "";
    size_t nres = 0;
    uint8_t sector[SUF2_BLOCK_SIZE];
    while (fread(sector, 1, sizeof sector, f) == sizeof sector) {
        suf2_status_t st;
        suf2_sector_result_t r = suf2_session_write(&session, sector, &st);
        if (nres + 1 < sizeof results) results[nres++] = "ISDR"[r];
        if (r == SUF2_SECTOR_REJECTED && strlen(reports) + 40 < sizeof reports) {
            if (reports[0]) strcat(reports, ",");
            strcat(reports, "\"");
            strcat(reports, suf2_status_name(st));
            strcat(reports, "\"");
        }
    }
    fclose(f);
    unsigned reception_mutations = mutations;

    static const char *states[] = {"IDLE", "COLLECTING", "COMPLETE", "FAILED"};
    static const char *meta_names[] = {"EMPTY", "PENDING", "COMMITTED"};
    const char *verify = "-", *boot = "-", *install = "-", *retry = "-", *meta_name = "-";
    unsigned install_mutations = 0;
    suf2_session_info_t session_info;
    if (suf2_session_get_info(&session, &session_info) != SUF2_OK) {
        fprintf(stderr, "could not query receiver session\n");
        return 2;
    }
    if (session_info.state == SUF2_STATE_COMPLETE) {
        suf2_status_t st = suf2_verify_candidate(&session, &policy);
        verify = suf2_status_name(st);
        if (st == SUF2_OK) {
            uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
            uint32_t manifest_length;
            const uint8_t *session_manifest;
            st = suf2_session_get_manifest(&session, &session_manifest, &manifest_length);
            suf2_meta_state_t meta;
            suf2_reader_t candidate_reader = {&candidate, ram_read};
            mutations = 0;
            fail_after = inject;
            if (st == SUF2_OK) {
                if (!ram_strategy) {
                    st = suf2_store_commit(&store, session_manifest, manifest_length, &policy);
                } else {
                    st = suf2_store_install(&store, session_manifest, manifest_length, &policy,
                                            &candidate_reader);
                }
            }
            install = suf2_status_name(st);
            install_mutations = mutations;
            suf2_status_t read_meta = suf2_store_read_meta(&store, manifest, &manifest_length, &meta);
            meta_name = read_meta == SUF2_OK ? meta_names[meta] : suf2_status_name(read_meta);
            fail_after = -1;
            if (st != SUF2_OK && read_meta == SUF2_OK && meta == SUF2_META_PENDING) {
                st = suf2_store_commit(&store, manifest, manifest_length, &policy);
                retry = suf2_status_name(st);
            }
            if (st == SUF2_OK) {
                suf2_policy_t boot_policy = policy;
                boot_policy.master_keys = NULL;
                boot_policy.master_key_count = 0;
                if (tamper >= 0 && (uint32_t)tamper < capacity) flash.data[store_cfg.app_offset + tamper] ^= 0x01;
                read_meta = suf2_store_read_meta(&store, manifest, &manifest_length, &meta);
                suf2_reader_t reader = suf2_store_app_reader(&store);
                boot = read_meta == SUF2_OK && meta == SUF2_META_COMMITTED
                    ? suf2_status_name(suf2_verify_boot(manifest, manifest_length, &boot_policy, &reader, NULL))
                    : "NOT_COMMITTED";
                if (installed_out) {
                    FILE *out = fopen(installed_out, "wb");
                    if (!out) { perror(installed_out); return 2; }
                    bool saved = fwrite(flash.data + store_cfg.app_offset, 1, capacity, out) == capacity;
                    if (fclose(out) || !saved) { fprintf(stderr, "could not save installed image\n"); return 2; }
                }
            }
        }
    }
    {
        /* A failed or incomplete session must not leave an eligible image. */
        uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
        uint32_t manifest_length;
        suf2_meta_state_t meta;
        if (meta_name[0] == '-' && suf2_store_read_meta(&store, manifest, &manifest_length, &meta) == SUF2_OK)
            meta_name = meta_names[meta];
    }
    if (suf2_session_get_info(&session, &session_info) != SUF2_OK) {
        fprintf(stderr, "could not query receiver session\n");
        return 2;
    }
    printf("{\"results\":\"%s\",\"reports\":[%s],\"state\":\"%s\",\"error\":\"%s\","
           "\"verify\":\"%s\",\"boot\":\"%s\",\"install\":\"%s\",\"retry\":\"%s\","
           "\"meta\":\"%s\",\"mutations\":%u,\"reception_mutations\":%u}\n",
           results, reports, states[session_info.state], suf2_status_name(session_info.error), verify, boot,
           install, retry, meta_name, install_mutations, reception_mutations);
    free(flash.data);
    free(candidate.data);
    free(bitmap);
    free(fingerprints);
    free(descriptors);
    free(erased);
    return 0;
}
