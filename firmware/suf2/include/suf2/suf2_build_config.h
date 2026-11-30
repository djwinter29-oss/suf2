// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
/**
 * @file suf2_build_config.h
 * @brief Public build-time storage capacities and implementation limits.
 *
 * CMake consumers inherit these settings from suf2_build_options. Other builds
 * must supply identical definitions to the library, providers and callers.
 * Different configurations are source-compatible, not binary-compatible.
 */
#ifndef SUF2_BUILD_CONFIG_H
#define SUF2_BUILD_CONFIG_H

#ifndef SUF2_SHA256_CTX_SIZE
#define SUF2_SHA256_CTX_SIZE 128u
#endif
#ifndef SUF2_GCM_CTX_SIZE
#define SUF2_GCM_CTX_SIZE 512u
#endif
#ifndef SUF2_MAX_REGIONS
#define SUF2_MAX_REGIONS 4u
#endif
#ifndef SUF2_DISK_TEXT_SIZE
#define SUF2_DISK_TEXT_SIZE 4096u
#endif

#if SUF2_SHA256_CTX_SIZE < 1 || SUF2_GCM_CTX_SIZE < 1
#error "SUF2 provider storage capacities must be positive"
#endif
#if SUF2_MAX_REGIONS < 1 || SUF2_MAX_REGIONS > 107374179u
#error "SUF2 region limit must permit a u32 manifest length"
#endif
#if SUF2_DISK_TEXT_SIZE < 1 || SUF2_DISK_TEXT_SIZE > 4096u
#error "SUF2 disk text storage must fit one FAT cluster"
#endif
#endif
