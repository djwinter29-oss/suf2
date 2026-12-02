// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#include "bootloader_init.h"
#include "bootloader_utility.h"
#include "esp_log.h"
#include "storage/flash_store.h"
#include "boot/update_request.h"
#include "suf2_board_config.h"

static const char *TAG = "suf2_boot";

static const boot_policy_t policy = {
    .product_name = SUF2_PRODUCT_NAME_INIT, .family_id = SUF2_FAMILY_ID,
    .max_regions = 1,
};
static const boot_target_t target = {
    .execution_base = SUF2_EXECUTION_BASE,
    .max_image_size = SUF2_SLOT_SIZE,
    .region_alignment = BOOT_STORE_SECTOR_SIZE,
};

void __attribute__((noreturn)) call_start_cpu0(void)
{
    if (bootloader_init() != ESP_OK) bootloader_reset();
    bootloader_state_t partitions = {0};
    if (!bootloader_utility_load_partition_table(&partitions) ||
        partitions.factory.offset != SUF2_RECOVERY_OFFSET || partitions.factory.size != SUF2_RECOVERY_SIZE ||
        partitions.test.offset != SUF2_APP_OFFSET || partitions.test.size != SUF2_SLOT_SIZE) {
        ESP_LOGE(TAG, "partition layout does not match SUF2 policy");
        bootloader_reset();
    }
    bool requested = suf2_esp32_take_update_request();
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
    uint32_t length = 0;
    meta_state_t state = META_EMPTY;
    suf2_status_t status = flash_store_read_meta(manifest, &length, &state);
    bootloader_state_t allowed = {0};
    allowed.factory = partitions.factory;
    if (!requested && status == SUF2_OK && state == META_COMMITTED) {
        boot_reader_t app = flash_store_app_reader();
        boot_manifest_t info = {0};
        status = boot_verify_image(manifest, length, &policy, &target, &app, &info);
        if (status == SUF2_OK) {
            esp_image_metadata_t image = {0};
            esp_partition_pos_t candidate = {.offset = SUF2_APP_OFFSET, .size = boot_region_length(&info, 0)};
            if (esp_image_verify(ESP_IMAGE_VERIFY, &candidate, &image) == ESP_OK) {
                allowed.factory = candidate;
                ESP_LOGI(TAG, "authenticated application selected");
            } else {
                ESP_LOGE(TAG, "signed payload is not a valid ESP-IDF application");
            }
        }
    }
    if (status != SUF2_OK) ESP_LOGE(TAG, "SUF2 boot check: %s", suf2_status_name(status));
    /* Only one approved partition is visible to IDF's fallback search. */
    bootloader_utility_load_boot_image(&allowed, FACTORY_INDEX);
}
