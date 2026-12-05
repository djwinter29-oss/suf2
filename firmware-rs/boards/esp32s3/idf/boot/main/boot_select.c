// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
// ESP32-S3 second stage with a Rust boot decision: the crate firmware-rs/boards/esp32s3/boot
// makes the SUF2 boot decision. IDF still initializes the chip, parses the partition
// table, checks the image format and maps and starts the application.
#include <stdint.h>
#include <string.h>
#include "bootloader_init.h"
#include "bootloader_utility.h"
#include "esp_log.h"
#include "update_request.h"
#include "suf2_board_config.h"

#define NO_COMMITTED_IMAGE (-1)
#define SECTOR_SIZE 4096u

typedef struct {
    uint32_t meta_offset, app_offset, slot_size, flash_size;
    uint32_t execution_base, region_alignment, family_id;
    char product_name[12];
} suf2_rs_boot_config_t;

int32_t suf2_rs_boot_check(const suf2_rs_boot_config_t *config, uint32_t *image_length);

static const char *TAG = "suf2_boot";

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
    bootloader_state_t allowed = {0};
    allowed.factory = partitions.factory;
    if (!requested) {
        suf2_rs_boot_config_t config = {
            .meta_offset = SUF2_META_OFFSET, .app_offset = SUF2_APP_OFFSET, .slot_size = SUF2_SLOT_SIZE,
            .flash_size = SUF2_FLASH_SIZE, .execution_base = SUF2_EXECUTION_BASE,
            .region_alignment = SECTOR_SIZE, .family_id = SUF2_FAMILY_ID,
        };
        memcpy(config.product_name, SUF2_PRODUCT_NAME_INIT, sizeof(SUF2_PRODUCT_NAME_INIT) - 1);
        uint32_t length = 0;
        int32_t status = suf2_rs_boot_check(&config, &length);
        if (status == 0) {
            esp_image_metadata_t image = {0};
            esp_partition_pos_t candidate = {.offset = SUF2_APP_OFFSET, .size = length};
            if (esp_image_verify(ESP_IMAGE_VERIFY, &candidate, &image) == ESP_OK) {
                allowed.factory = candidate;
                ESP_LOGI(TAG, "authenticated application selected");
            } else {
                ESP_LOGE(TAG, "signed payload is not a valid ESP-IDF application");
            }
        } else if (status != NO_COMMITTED_IMAGE) {
            ESP_LOGE(TAG, "SUF2 boot check failed: status %d", (int)status);
        }
    }
    /* Only one approved partition is visible to IDF's fallback search. */
    bootloader_utility_load_boot_image(&allowed, FACTORY_INDEX);
}
