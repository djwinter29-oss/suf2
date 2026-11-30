#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_system.h"
#include "flash_port.h"
#include "suf2_config.h"
#include "suf2_keys.h"
#include "suf2_master_keys.h"
#include "usb.h"

/* The whole package is cached in PSRAM, verified, then written to flash. */
#define PACKAGE_CHUNK_SIZE 256u /* chunk size the packers use */
#define MAX_BLOCKS (SUF2_SLOT_SIZE / PACKAGE_CHUNK_SIZE + SUF2_MAX_MANIFEST_SIZE / PACKAGE_CHUNK_SIZE + 2u)

static const char *TAG = "suf2";
static suf2_store_t store;
static suf2_session_t session;
static suf2_disk_t disk;
static suf2_staging_t staging;
static suf2_reader_t candidate;
static uint8_t erased[(SUF2_SLOT_SIZE / SUF2_STORE_SECTOR_SIZE + 7u) / 8u];
static uint8_t bitmap[(MAX_BLOCKS + 7u) / 8u];
static uint8_t *image;         /* PSRAM: SUF2_SLOT_SIZE bytes of plaintext */
static uint8_t *fingerprints;  /* PSRAM */
static suf2_block_t *blocks;   /* PSRAM */
static SemaphoreHandle_t lock;
static bool installing;
static suf2_status_t last_error;
/* Native-container profile: one region, the whole BIN at the execution window base. */
static const suf2_policy_t policy = {
    .product_name = SUF2_PRODUCT_NAME_INIT, .family_id = SUF2_FAMILY_ID,
    .execution_base = SUF2_EXECUTION_BASE, .max_image_size = SUF2_SLOT_SIZE,
    .region_alignment = SUF2_STORE_SECTOR_SIZE, .max_regions = 1,
    .keys = suf2_trusted_keys, .key_count = SUF2_TRUSTED_KEY_COUNT,
    .master_keys = suf2_master_keys, .master_key_count = SUF2_MASTER_KEY_COUNT,
};

static suf2_status_t ram_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    if (len > SUF2_SLOT_SIZE || offset > SUF2_SLOT_SIZE - len) return SUF2_E_STORAGE;
    memcpy(image + offset, data, len);
    return SUF2_OK;
}

static suf2_status_t ram_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (len > SUF2_SLOT_SIZE || offset > SUF2_SLOT_SIZE - len) return SUF2_E_STORAGE;
    memcpy(buf, image + offset, len);
    return SUF2_OK;
}

static void check(suf2_status_t status)
{
    if (status != SUF2_OK) {
        ESP_LOGE(TAG, "startup: %s", suf2_status_name(status));
        abort();
    }
}

static size_t info_text(void *ctx, char *buf, size_t size)
{
    (void)ctx;
    int n = snprintf(buf, size, "SUF2 ESP32-S3 development loader\r\n"
        "Product: %.12s\r\nFamily ID: 0x%08lx\r\nExecution window: 0x%08lx\r\nLargest image: %lu bytes\r\n"
        "Authenticated ESP-IDF BIN images, cached in PSRAM and verified before flashing; "
        "master keys: %u\r\n",
        (const char *)policy.product_name, (unsigned long)SUF2_FAMILY_ID, (unsigned long)SUF2_EXECUTION_BASE,
        (unsigned long)SUF2_SLOT_SIZE, (unsigned)policy.master_key_count);
    return n < 0 ? size : (size_t)n < size ? (size_t)n : size - 1;
}

static size_t status_text(void *ctx, char *buf, size_t size)
{
    (void)ctx;
    xSemaphoreTake(lock, portMAX_DELAY);
    suf2_session_info_t info;
    suf2_status_t status = suf2_session_get_info(&session, &info);
    int n;
    if (status != SUF2_OK) {
        n = snprintf(buf, size, "Session status unavailable: %s\r\n", suf2_status_name(status));
    } else {
        n = snprintf(buf, size, "State: %s\r\nReceived: %lu of %lu blocks\r\nLast error: %s\r\n"
            "After a failed copy, eject the drive and copy again\r\n",
            installing ? "installing" : info.state == SUF2_STATE_FAILED ? "failed" : "ready/receiving",
            (unsigned long)info.received, (unsigned long)info.num_blocks, suf2_status_name(last_error));
    }
    xSemaphoreGive(lock);
    return n < 0 ? size : (size_t)n < size ? (size_t)n : size - 1;
}

static void on_sector(void *ctx, const uint8_t sector[SUF2_BLOCK_SIZE])
{
    (void)ctx;
    xSemaphoreTake(lock, portMAX_DELAY);
    suf2_session_info_t info;
    suf2_status_t status = suf2_session_get_info(&session, &info);
    if (status != SUF2_OK) {
        last_error = status;
        ESP_LOGE(TAG, "session status: %s", suf2_status_name(status));
        xSemaphoreGive(lock);
        return;
    }
    bool idle = info.state == SUF2_STATE_IDLE;
    suf2_status_t write_status;
    suf2_sector_result_t result = suf2_session_write(&session, sector, &write_status);
    status = suf2_session_get_info(&session, &info);
    if (status != SUF2_OK) {
        last_error = status;
        ESP_LOGE(TAG, "session status: %s", suf2_status_name(status));
    } else {
        if (idle && result == SUF2_SECTOR_STAGED) last_error = SUF2_OK;
        if (result == SUF2_SECTOR_REJECTED && info.state == SUF2_STATE_FAILED) last_error = info.error;
    }
    if (result == SUF2_SECTOR_REJECTED) ESP_LOGW(TAG, "receiver: %s", suf2_status_name(write_status));
    xSemaphoreGive(lock);
}

static void on_unmount(void)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    if (!installing) {
        suf2_session_reset(&session);
    }
    xSemaphoreGive(lock);
}

/* The profile needs exactly one region that starts at the execution window base. */
static suf2_status_t check_profile(const uint8_t *manifest, uint32_t length)
{
    suf2_manifest_t info;
    suf2_status_t status = suf2_manifest_parse(manifest, length, &info);
    if (status != SUF2_OK) return status;
    return info.region_count == 1 && info.regions[0].start == SUF2_EXECUTION_BASE ? SUF2_OK
                                                                                    : SUF2_E_POLICY_ADDRESS;
}

void app_main(void)
{
    lock = xSemaphoreCreateMutex();
    if (!lock) { ESP_LOGE(TAG, "mutex allocation failed"); abort(); }
    image = heap_caps_calloc(1, SUF2_SLOT_SIZE, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    fingerprints = heap_caps_calloc(MAX_BLOCKS, SUF2_DIGEST_SIZE, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    blocks = heap_caps_calloc(MAX_BLOCKS, sizeof *blocks, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!image || !fingerprints || !blocks) { ESP_LOGE(TAG, "PSRAM allocation failed"); abort(); }
    check(suf2_esp32_store_init(&store, erased, sizeof erased));
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
    uint32_t length = 0;
    suf2_meta_state_t meta;
    suf2_status_t status = suf2_store_read_meta(&store, manifest, &length, &meta);
    if (status == SUF2_OK && meta == SUF2_META_PENDING) {
        /* Power was lost after the copy but before the commit record. */
        status = suf2_store_commit(&store, manifest, length, &policy);
        if (status == SUF2_OK) esp_restart();
    }
    if (status != SUF2_OK) {
        last_error = status;
        ESP_LOGE(TAG, "recovery: %s", suf2_status_name(status));
    }
    staging = (suf2_staging_t){.write = ram_write, .read = ram_read};
    candidate = (suf2_reader_t){.read = ram_read};
    const suf2_session_config_t config = {
        .staging = &staging, .bitmap = bitmap, .bitmap_size = sizeof bitmap, .policy = &policy,
        .fingerprints = fingerprints, .fingerprints_size = MAX_BLOCKS * SUF2_DIGEST_SIZE,
        .blocks = blocks, .blocks_capacity = MAX_BLOCKS,
    };
    check(suf2_session_init(&session, &config));
    const suf2_disk_config_t disk_config = {.info_text = info_text, .status_text = status_text, .on_sector = on_sector};
    check(suf2_disk_init(&disk, &disk_config));
    ESP_ERROR_CHECK(suf2_usb_start(&disk, on_unmount));
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(100));
        xSemaphoreTake(lock, portMAX_DELAY);
        suf2_session_info_t info;
        status = suf2_session_get_info(&session, &info);
        if (status != SUF2_OK) {
            last_error = status;
            ESP_LOGE(TAG, "session status: %s", suf2_status_name(status));
        } else if (info.state == SUF2_STATE_COMPLETE && last_error == SUF2_OK) {
            installing = true;
            /* Authenticate the whole cached package first; flash is untouched until it passes. */
            status = suf2_verify_candidate(&session, &policy);
            const uint8_t *manifest = NULL;
            uint32_t manifest_length = 0;
            if (status == SUF2_OK)
                status = suf2_session_get_manifest(&session, &manifest, &manifest_length);
            if (status == SUF2_OK) status = check_profile(manifest, manifest_length);
            if (status == SUF2_OK)
                status = suf2_store_install(&store, manifest, manifest_length, &policy, &candidate);
            if (status == SUF2_OK) esp_restart();
            last_error = status;
            if (status != SUF2_OK) {
                suf2_status_t abort_status = suf2_session_abort(&session, status);
                if (abort_status != SUF2_OK)
                    ESP_LOGE(TAG, "session abort: %s", suf2_status_name(abort_status));
            }
            installing = false;
            ESP_LOGE(TAG, "install: %s", suf2_status_name(status));
        }
        xSemaphoreGive(lock);
    }
}
