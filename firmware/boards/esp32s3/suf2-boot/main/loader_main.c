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
#include "key_lookup.h"
#include "receiver.h"

#define MAX_BLOCKS SUF2_MAX_PACKAGE_BLOCKS

static const char *TAG = "suf2";
static boot_store_t store;
static boot_session_t session;
static suf2_disk_t disk;
static boot_staging_t staging;
static uint8_t bitmap[BOOT_SESSION_BITMAP_BYTES(MAX_BLOCKS)];
static uint8_t *image;         /* PSRAM: SUF2_SLOT_SIZE bytes of plaintext */
static boot_block_t *blocks;   /* PSRAM */
static SemaphoreHandle_t lock;
static bool installing;
static suf2_status_t last_error;

static suf2_status_t check_profile(void *ctx, const boot_manifest_t *manifest,
                                   const boot_target_t *profile_target)
{
    (void)ctx;
    return manifest->region_count == 1 && boot_region_start(manifest, 0) == profile_target->execution_base
               ? SUF2_OK
               : SUF2_E_POLICY_ADDRESS;
}

/* Native-container profile: one region, the whole BIN at the execution window base. */
static const boot_policy_t policy = {
    .product_name = SUF2_PRODUCT_NAME_INIT, .family_id = SUF2_FAMILY_ID,
    .max_regions = 1,
    .keys = suf2_trusted_keys, .key_count = SUF2_TRUSTED_KEY_COUNT,
    .master_keys = suf2_master_keys, .master_key_count = SUF2_MASTER_KEY_COUNT,
    .profile_check = check_profile,
};
static const boot_target_t target = {
    .execution_base = SUF2_EXECUTION_BASE,
    .max_image_size = SUF2_SLOT_SIZE,
    .region_alignment = BOOT_STORE_SECTOR_SIZE,
};

suf2_key_result_t suf2_get_public_key(uint32_t id, uint8_t *key)
{
    return boot_key_public(&policy, id, key);
}

suf2_key_result_t suf2_get_encryption_key(uint32_t id, const uint8_t *salt, uint8_t *key)
{
    return boot_key_encryption(&policy, id, salt, key);
}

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
    int n = snprintf(buf, size, "State: %s\r\nReceived: %lu of %lu blocks\r\nLast error: %s\r\n"
        "After a failed copy, eject the drive and copy again\r\n",
        installing ? "installing" : session.state == BOOT_STATE_FAILED ? "failed" : "ready/receiving",
        (unsigned long)session.received, (unsigned long)session.num_blocks, suf2_status_name(last_error));
    xSemaphoreGive(lock);
    return n < 0 ? size : (size_t)n < size ? (size_t)n : size - 1;
}

static void on_sector(const uint8_t sector[SUF2_BLOCK_SIZE])
{
    xSemaphoreTake(lock, portMAX_DELAY);
    bool idle = session.state == BOOT_STATE_IDLE;
    suf2_status_t write_status;
    boot_sector_result_t result = boot_session_write(&session, sector, &write_status);
    if (idle && result == BOOT_SECTOR_STAGED) last_error = SUF2_OK;
    if (result == BOOT_SECTOR_REJECTED) last_error = session.error;
    if (result == BOOT_SECTOR_REJECTED) ESP_LOGW(TAG, "receiver: %s", suf2_status_name(write_status));
    xSemaphoreGive(lock);
}

static void on_unmount(void)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    if (!installing) {
        boot_session_reset(&session);
    }
    xSemaphoreGive(lock);
}

void app_main(void)
{
    lock = xSemaphoreCreateMutex();
    if (!lock) { ESP_LOGE(TAG, "mutex allocation failed"); abort(); }
    image = heap_caps_calloc(1, SUF2_SLOT_SIZE, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    blocks = heap_caps_calloc(MAX_BLOCKS, sizeof *blocks, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!image || !blocks) { ESP_LOGE(TAG, "PSRAM allocation failed"); abort(); }
    check(suf2_esp32_store_init(&store));
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
    uint32_t length = 0;
    boot_meta_state_t meta;
    suf2_status_t status = boot_store_read_meta(&store, manifest, &length, &meta);
    if (status == SUF2_OK && meta == BOOT_META_PENDING) {
        /* Power was lost after the copy but before the commit record. */
        status = boot_store_commit(&store, manifest, length, &policy, &target);
        if (status == SUF2_OK) esp_restart();
    }
    if (status != SUF2_OK) {
        last_error = status;
        ESP_LOGE(TAG, "recovery: %s", suf2_status_name(status));
    }
    staging = (boot_staging_t){.write = ram_write, .read = ram_read};
    const boot_session_config_t config = {
        .staging = &staging, .bitmap = bitmap, .bitmap_size = sizeof bitmap,
        .policy = &policy, .target = &target,
        .blocks = blocks, .blocks_capacity = MAX_BLOCKS,
    };
    check(boot_session_init(&session, &config));
    const suf2_disk_config_t disk_config = {.info_text = info_text, .status_text = status_text};
    check(suf2_disk_init(&disk, &disk_config));
    ESP_ERROR_CHECK(suf2_usb_start(&disk, on_sector, on_unmount));
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(100));
        xSemaphoreTake(lock, portMAX_DELAY);
        if (session.state == BOOT_STATE_COMPLETE && last_error == SUF2_OK) {
            installing = true;
            /* Authenticate the whole cached package first; flash is untouched until it passes. */
            status = boot_store_finish(&store, &session);
            if (status == SUF2_OK) esp_restart();
            last_error = status;
            if (status != SUF2_OK) {
                boot_session_abort(&session, status);
            }
            installing = false;
            ESP_LOGE(TAG, "install: %s", suf2_status_name(status));
        }
        xSemaphoreGive(lock);
    }
}
