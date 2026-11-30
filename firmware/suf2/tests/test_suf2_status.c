// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include "unity.h"
#include "suf2/suf2_types.h"

TEST_SOURCE_FILE("suf2_status.c")

void setUp(void) {}
void tearDown(void) {}

void test_status_diagnostics_distinguish_success_authentication_and_backend_errors(void)
{
    TEST_ASSERT_EQUAL_STRING("OK", suf2_status_name(SUF2_OK));
    TEST_ASSERT_EQUAL_STRING("SIGNATURE", suf2_status_name(SUF2_E_SIGNATURE));
    TEST_ASSERT_EQUAL_STRING("GCM_TAG", suf2_status_name(SUF2_E_GCM_TAG));
    TEST_ASSERT_EQUAL_STRING("CRYPTO_BACKEND", suf2_status_name(SUF2_E_CRYPTO_BACKEND));
    TEST_ASSERT_EQUAL_STRING("STORAGE", suf2_status_name(SUF2_E_STORAGE));
}

void test_status_unknown_values_have_a_safe_diagnostic_name(void)
{
    TEST_ASSERT_EQUAL_STRING("UNKNOWN", suf2_status_name((suf2_status_t)-1));
    TEST_ASSERT_EQUAL_STRING("UNKNOWN", suf2_status_name((suf2_status_t)(SUF2_E_ARGUMENT + 1)));
}
