// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_harness.c
 * @brief Native end-to-end harness for SUF2 package reception and storage.
 *
 * Native harness for the SUF2 core. Feeds a stream of 512-byte sectors into a
 * demo receiver over simulated NOR and checks the result with the private slot store.
 * Prints one JSON object.
 *
 *   suf2_harness --stream FILE --product NAME --family N --base ADDR
 *                --key ID:PUBHEX65 [--key ...] [--master-file ID:PATH ...]
 *                [--strategy flash|ram] [--capacity N] [--max-size N] [--bitmap-bytes N]
 *                [--max-regions N] [--alignment N] [--require-encryption]
 *                [--tamper-installed OFFSET] [--fail-after N] [--installed-out FILE]
 *                [--corrupt-program]
 *
 * Strategies match the boards: "flash" programs the application slot as each
 * block arrives (RP2); "ram" fills a RAM buffer and installs it after
 * verification (ESP32-S3). Master-key files hold exactly the 32-byte K_master
 * so secrets never appear on a command line. --fail-after makes flash
 * mutations fail after N operations once reception ends, then retries.
 * --corrupt-program silently corrupts one application write to check the
 * installed-image verification barrier.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "image_check.h"
#include "receiver.h"
#include "slot_store.h"
#include "key_lookup.h"

static const boot_test_keys_t *key_policy;
static unsigned public_key_lookups;

suf2_key_result_t suf2_get_public_key(uint32_t id, uint8_t *key)
{
    public_key_lookups++;
    return boot_key_public(key_policy, id, key);
}

suf2_key_result_t suf2_get_encryption_key(uint32_t id, const uint8_t *salt, uint8_t *key)
{
    return boot_key_encryption(key_policy, id, salt, key);
}

typedef struct {
    uint8_t *data;
    uint32_t size;
} ram_t;

static long fail_after = -1;
static unsigned mutations;
static bool corrupt_program;
static uint32_t app_offset;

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
    if (corrupt_program && offset >= app_offset && len) {
        r->data[offset] ^= 1;
        corrupt_program = false;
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
    boot_signing_key_t keys[4];
    boot_master_key_t masters[4];
    boot_policy_t policy = {0};
    boot_test_keys_t key_config = {.keys = keys, .master_keys = masters};
    boot_target_t target = {0};
    uint32_t capacity = 64 * 1024, bitmap_bytes = 64;
    long tamper = -1, inject = -1;
    bool ram_strategy = false;
    target.max_image_size = 64 * 1024;
    policy.max_regions = SUF2_MAX_REGIONS;
    memcpy(policy.product_name, "suf2 test\0\0\0", SUF2_PRODUCT_NAME_SIZE);
    policy.family_id = 0x12345678;
    target.execution_base = 0x10020000;
    target.region_alignment = 4096;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "--require-encryption")) {
            policy.require_encryption = true;
            continue;
        }
        if (!strcmp(a, "--corrupt-program")) {
            corrupt_program = true;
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
        else if (!strcmp(a, "--base")) target.execution_base = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--max-size")) target.max_image_size = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--max-regions")) policy.max_regions = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--alignment")) target.region_alignment = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--capacity")) capacity = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--bitmap-bytes")) bitmap_bytes = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--tamper-installed")) tamper = strtol(v, NULL, 0);
        else if (!strcmp(a, "--fail-after")) inject = strtol(v, NULL, 0);
        else if (!strcmp(a, "--installed-out")) installed_out = v;
        else if (!strcmp(a, "--strategy")) ram_strategy = !strcmp(v, "ram");
        else if (!strcmp(a, "--master-file")) {
            if (key_config.master_key_count == 4) usage();
            boot_master_key_t *k = &masters[key_config.master_key_count];
            const char *path = split_id(v, &k->id);
            FILE *key_file = fopen(path, "rb");
            if (!key_file) { perror(path); return 2; }
            int valid = fread(k->key, 1, sizeof k->key, key_file) == sizeof k->key && fgetc(key_file) == EOF;
            fclose(key_file);
            if (!valid) usage();
            key_config.master_key_count++;
        } else if (!strcmp(a, "--key")) {
            if (key_config.key_count == 4) usage();
            boot_signing_key_t *k = &keys[key_config.key_count];
            if (hex_bytes(split_id(v, &k->id), k->public_key, SUF2_PUBLIC_KEY_SIZE)) usage();
            key_config.key_count++;
        } else usage();
    }
    if (!stream_path || capacity % 4096) usage();
    if (boot_key_config_check(&key_config) != SUF2_OK) {
        fprintf(stderr, "invalid test key configuration\n");
        return 2;
    }
    key_policy = &key_config;
    policy.has_decryption_key = key_config.master_key_count != 0;

    FILE *f = fopen(stream_path, "rb");
    if (!f) { perror(stream_path); return 2; }

    ram_t flash = {malloc(4096 + capacity), 4096 + capacity};
    ram_t candidate = {malloc(capacity), capacity};
    uint32_t max_blocks = bitmap_bytes * 8;
    uint8_t *bitmap = calloc(1, bitmap_bytes);
    boot_block_t *descriptors = calloc(max_blocks, sizeof *descriptors);
    if (!flash.data || !candidate.data || !bitmap || !descriptors) {
        fprintf(stderr, "allocation failed\n");
        return 2;
    }
    memset(flash.data, 0xff, flash.size);
    memset(candidate.data, 0xff, candidate.size);
    boot_store_t store;
    const boot_store_config_t store_cfg = {
        .ctx = &flash, .flash_size = flash.size, .meta_offset = 0, .app_offset = 4096, .slot_size = capacity,
        .read = ram_read, .erase = flash_erase, .program = flash_program,
    };
    app_offset = store_cfg.app_offset;
    if (boot_store_init(&store, &store_cfg) != SUF2_OK) return 2;
    boot_staging_t sink = boot_store_sink(&store);
    if (ram_strategy) sink = (boot_staging_t){.ctx = &candidate, .write = ram_write, .read = ram_read};
    boot_session_config_t cfg = {
        .staging = &sink, .policy = &policy, .target = &target,
        .bitmap = bitmap, .bitmap_size = bitmap_bytes,
        .blocks = descriptors, .blocks_capacity = max_blocks,
    };
    boot_session_t session;
    if (boot_session_init(&session, &cfg) != SUF2_OK) return 2;

    /* One letter per sector: Ignored, Staged, Duplicate, Rejected. */
    char results[4096] = "";
    char reports[8192] = "";
    size_t nres = 0;
    uint8_t sector[SUF2_BLOCK_SIZE];
    while (fread(sector, 1, sizeof sector, f) == sizeof sector) {
        suf2_status_t st;
        boot_sector_result_t r = boot_session_write(&session, sector, &st);
        if (nres + 1 < sizeof results) results[nres++] = "ISDR"[r];
        if (r == BOOT_SECTOR_REJECTED && strlen(reports) + 40 < sizeof reports) {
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
    if (session.state == BOOT_STATE_COMPLETE) {
        mutations = 0;
        fail_after = inject;
        suf2_status_t st = boot_store_finish(&store, &session);
        install_mutations = mutations;
        verify = session.verified ? "OK" : suf2_status_name(st);
        if (session.verified) {
            uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
            uint32_t manifest_length;
            boot_meta_state_t meta;
            install = suf2_status_name(st);
            suf2_status_t read_meta = boot_store_read_meta(&store, manifest, &manifest_length, &meta);
            meta_name = read_meta == SUF2_OK ? meta_names[meta] : suf2_status_name(read_meta);
            fail_after = -1;
            if (st != SUF2_OK && read_meta == SUF2_OK && meta == BOOT_META_PENDING) {
                st = boot_store_commit(&store, manifest, manifest_length, &policy, &target);
                retry = suf2_status_name(st);
            }
            if (st == SUF2_OK) {
                boot_policy_t boot_policy = policy;
                boot_policy.has_decryption_key = false;
                if (tamper >= 0 && (uint32_t)tamper < capacity) flash.data[store_cfg.app_offset + tamper] ^= 0x01;
                read_meta = boot_store_read_meta(&store, manifest, &manifest_length, &meta);
                boot_reader_t reader = boot_store_app_reader(&store);
                boot = read_meta == SUF2_OK && meta == BOOT_META_COMMITTED
                    ? suf2_status_name(boot_verify_image(manifest, manifest_length, &boot_policy, &target,
                                                        &reader, NULL))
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
        boot_meta_state_t meta;
        if (meta_name[0] == '-' && boot_store_read_meta(&store, manifest, &manifest_length, &meta) == SUF2_OK)
            meta_name = meta_names[meta];
    }
    printf("{\"results\":\"%s\",\"reports\":[%s],\"state\":\"%s\",\"error\":\"%s\","
           "\"verify\":\"%s\",\"boot\":\"%s\",\"install\":\"%s\",\"retry\":\"%s\","
           "\"meta\":\"%s\",\"mutations\":%u,\"reception_mutations\":%u,\"public_key_lookups\":%u}\n",
           results, reports, states[session.state], suf2_status_name(session.error), verify, boot,
           install, retry, meta_name, install_mutations, reception_mutations, public_key_lookups);
    free(flash.data);
    free(candidate.data);
    free(bitmap);
    free(descriptors);
    return 0;
}
