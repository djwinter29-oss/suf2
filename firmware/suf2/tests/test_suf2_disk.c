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
    TEST_ASSERT_EQUAL_MEMORY("INFO_S~1TXT", data + 64, 11);
    TEST_ASSERT_EQUAL_MEMORY("STATUS  TXT", data + 96, 11);
    TEST_ASSERT_EQUAL_MEMORY("INDEX   HTM", data + 128, 11);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 69, 0, data, sizeof data));
    TEST_ASSERT_EQUAL_MEMORY("Ready\r\n", data, 7);
}

void test_disk_information_file_has_a_valid_vfat_long_name(void)
{
    uint8_t data[SUF2_BLOCK_SIZE];
    const uint8_t expected[] = {
        0x41, 'I', 0, 'N', 0, 'F', 0, 'O', 0, '_', 0, 0x0f, 0, 0x77,
        'S', 0, 'U', 0, 'F', 0, '2', 0, '.', 0, 'T', 0, 0, 0, 'X', 0, 'T', 0
    };
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 65, 0, data, sizeof data));
    TEST_ASSERT_EQUAL_MEMORY(expected, data + 32, sizeof expected);
    TEST_ASSERT_EQUAL_HEX8(0x01, data[64 + 11]);
    TEST_ASSERT_EQUAL_HEX8(2, data[64 + 26]);
    TEST_ASSERT_EQUAL_HEX8(7, data[64 + 28]);
}

void test_disk_index_redirect_and_fallback_match_directory_size_without_text_rendering(void)
{
    uint8_t data[SUF2_BLOCK_SIZE], slice[32];
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 65, 0, data, sizeof data));
    uint32_t size = (uint32_t)data[156] | (uint32_t)data[157] << 8 |
                    (uint32_t)data[158] << 16 | (uint32_t)data[159] << 24;
    TEST_ASSERT_GREATER_THAN(0, size);
    TEST_ASSERT_LESS_THAN(sizeof data, size);
    TEST_ASSERT_EQUAL_HEX8(4, data[128 + 26]);
    render_calls = 0;
    render_failure = true;
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 85, 0, data, sizeof data));
    TEST_ASSERT_NOT_NULL(strstr((const char *)data,
        "http-equiv=\"refresh\" content=\"0;url=https://github.com/djwinter29-oss/suf2\""));
    TEST_ASSERT_NOT_NULL(strstr((const char *)data,
        "href=\"https://github.com/djwinter29-oss/suf2\""));
    TEST_ASSERT_EQUAL_UINT32(size, strlen((const char *)data));
    for (size_t i = size; i < sizeof data; i++) TEST_ASSERT_EQUAL_HEX8(0, data[i]);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 85, 23, slice, sizeof slice));
    TEST_ASSERT_EQUAL_MEMORY(data + 23, slice, sizeof slice);
    TEST_ASSERT_EQUAL_UINT32(0, render_calls);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 1, 0, data, sizeof data));
    TEST_ASSERT_EQUAL_HEX8(0xff, data[8]);
    TEST_ASSERT_EQUAL_HEX8(0xff, data[9]);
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
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_init(NULL, &cfg));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_init(&disk, NULL));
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

static size_t status_text(void *ctx, char *buf, size_t size)
{
    const char *status = ctx;
    size_t length = strlen(status);
    TEST_ASSERT_LESS_THAN(size, length);
    memcpy(buf, status, length);
    return length;
}

void test_disk_routes_each_text_file_and_directory_length_to_its_configured_renderer(void)
{
    char status[] = "Installing\r\n";
    const suf2_disk_config_t cfg = {.info_text = text, .status_text = status_text, .ctx = status};
    uint8_t data[SUF2_BLOCK_SIZE];
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_init(&disk, &cfg));
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 65, 0, data, sizeof data));
    const uint8_t info_size[4] = {7}, status_size[4] = {12};
    TEST_ASSERT_EQUAL_MEMORY(info_size, data + 92, sizeof info_size);
    TEST_ASSERT_EQUAL_MEMORY(status_size, data + 124, sizeof status_size);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 69, 0, data, sizeof data));
    TEST_ASSERT_EQUAL_MEMORY(rendered, data, text_length);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 77, 0, data, sizeof data));
    TEST_ASSERT_EQUAL_MEMORY(status, data, sizeof status - 1);
    for (size_t i = sizeof status - 1; i < sizeof data; i++) TEST_ASSERT_EQUAL_HEX8(0, data[i]);
}

void test_disk_zero_length_and_invalid_reads_do_not_invoke_renderers_or_modify_output(void)
{
    uint8_t data[8];
    memset(data, 0xa5, sizeof data);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 69, 0, NULL, 0));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_read(NULL, 69, 0, data, sizeof data));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_read(&disk, 69, 0, NULL, 1));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_disk_read(&disk, 69, UINT32_MAX, data, sizeof data));
    TEST_ASSERT_EQUAL_UINT32(0, render_calls);
    for (unsigned i = 0; i < sizeof data; i++) TEST_ASSERT_EQUAL_HEX8(0xa5, data[i]);
}

void test_disk_mirrors_fat_and_zero_fills_unused_sectors_without_rendering_text(void)
{
    uint8_t first[SUF2_BLOCK_SIZE], second[SUF2_BLOCK_SIZE];
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 1, 0, first, sizeof first));
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, 33, 0, second, sizeof second));
    TEST_ASSERT_EQUAL_MEMORY(first, second, sizeof first);
    const uint32_t unused[] = {2, 34, 66, 86, 93, SUF2_DISK_SECTOR_COUNT - 1};
    for (unsigned i = 0; i < sizeof unused / sizeof unused[0]; i++) {
        memset(first, 0xa5, sizeof first);
        TEST_ASSERT_EQUAL(SUF2_OK, suf2_disk_read(&disk, unused[i], 0, first, sizeof first));
        for (unsigned j = 0; j < sizeof first; j++) TEST_ASSERT_EQUAL_HEX8(0, first[j]);
    }
    TEST_ASSERT_EQUAL_UINT32(0, render_calls);
}
