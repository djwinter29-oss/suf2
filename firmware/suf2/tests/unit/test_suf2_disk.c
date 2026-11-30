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
static size_t text_length;
static unsigned render_calls;
static unsigned fail_on_call;
static char rendered[SUF2_DISK_TEXT_SIZE];

static size_t text(void *ctx, char *buf, size_t size)
{
    (void)ctx;
    render_calls++;
    if (render_failure || (fail_on_call && render_calls == fail_on_call) || text_length >= size)
        return size;
    memcpy(buf, rendered, text_length);
    return text_length;
}

void setUp(void)
{
    render_failure = false;
    render_calls = fail_on_call = 0;
    text_length = 7;
    memcpy(rendered, "Ready\r\n", text_length);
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

void test_disk_text_crosses_sectors_and_partial_reads_preserve_the_exact_slice(void)
{
    uint8_t data[700];
    text_length = 900;
    for (size_t i = 0; i < text_length; i++) rendered[i] = (char)('A' + i % 26);
    memset(data, 0xa5, sizeof data);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 69, 400, data, sizeof data));
    TEST_ASSERT_EQUAL_MEMORY(rendered + 400, data, text_length - 400);
    for (size_t i = text_length - 400; i < sizeof data; i++)
        TEST_ASSERT_EQUAL_HEX8(0, data[i]);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 69, 700, data, 40));
    TEST_ASSERT_EQUAL_MEMORY(rendered + 700, data, 40);
}

void test_disk_accepts_the_maximum_text_length_and_rejects_truncation(void)
{
    uint8_t data[SUF2_BLOCK_SIZE];
    text_length = sizeof rendered - 1;
    memset(rendered, 'Z', text_length);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 69, (uint32_t)text_length - 1, data, 2));
    TEST_ASSERT_EQUAL_HEX8('Z', data[0]);
    TEST_ASSERT_EQUAL_HEX8(0, data[1]);
    text_length = sizeof rendered;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_read(&disk, 69, 0, data, sizeof data));
}

void test_disk_renderer_failure_keeps_prior_sectors_but_does_not_publish_the_failed_sector(void)
{
    uint8_t data[2 * SUF2_BLOCK_SIZE];
    text_length = sizeof data;
    memset(rendered, 'Q', text_length);
    fail_on_call = 2;
    memset(data, 0xa5, sizeof data);
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_read(&disk, 69, 0, data, sizeof data));
    TEST_ASSERT_EQUAL_MEMORY(rendered, data, SUF2_BLOCK_SIZE);
    for (size_t i = SUF2_BLOCK_SIZE; i < sizeof data; i++)
        TEST_ASSERT_EQUAL_HEX8(0xa5, data[i]);
}
