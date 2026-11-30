// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file test_suf2_disk.c
 * @brief Unit tests for the virtual FAT16 update drive.
 */
#include <string.h>

#include "unity.h"
#include "suf2/suf2_disk.h"

TEST_SOURCE_FILE("suf2_disk.c")

static suf2_disk_t disk;
static bool render_failure;

static size_t text(void *ctx, char *buf, size_t size)
{
    (void)ctx;
    if (render_failure) return size;
    memcpy(buf, "Ready\r\n", 7);
    return 7;
}

void setUp(void)
{
    render_failure = false;
    const suf2_disk_config_t cfg = {.info_text = text, .status_text = text};
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_init(&disk, &cfg));
}

void tearDown(void) {}

void test_disk_reads_generated_fat16_without_a_write_handler(void)
{
    uint8_t data[SUF2_BLOCK_SIZE];
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 0, 0, data, sizeof data));
    TEST_ASSERT_EQUAL_MEMORY("FAT16   ", data + 54, 8);
    TEST_ASSERT_EQUAL_HEX8(0x55, data[510]);
    TEST_ASSERT_EQUAL_HEX8(0xaa, data[511]);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 65, 0, data, sizeof data));
    TEST_ASSERT_EQUAL_MEMORY("SUF2INFOTXT", data + 32, 11);
    TEST_ASSERT_EQUAL_MEMORY("STATUS  TXT", data + 64, 11);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 69, 0, data, sizeof data));
    TEST_ASSERT_EQUAL_MEMORY("Ready\r\n", data, 7);
}

void test_disk_rejects_out_of_range_and_overflowing_transfers(void)
{
    uint8_t data[SUF2_BLOCK_SIZE] = {0};
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_read(&disk, SUF2_DISK_SECTOR_COUNT, 0, data, sizeof data));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_read(&disk, SUF2_DISK_SECTOR_COUNT - 1, 1, data, sizeof data));
}

void test_disk_init_requires_both_text_renderers(void)
{
    suf2_disk_config_t cfg = {.info_text = text};
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_init(&disk, &cfg));
    cfg.info_text = NULL;
    cfg.status_text = text;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_init(&disk, &cfg));
}

void test_failed_text_renderer_is_not_reported_as_a_successful_read(void)
{
    uint8_t data[SUF2_BLOCK_SIZE];
    render_failure = true;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_read(&disk, 65, 0, data, sizeof data));
}
