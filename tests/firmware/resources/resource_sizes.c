// SPDX-License-Identifier: BSD-3-Clause
/* Object symbol sizes expose target layouts without executing target firmware. */
#include "suf2/suf2.h"
#include "port/suf2_crypto_port.h"
const uint8_t suf2_resource_session[sizeof(suf2_package_crypto_session_t)] = {0};
const uint8_t suf2_resource_region[sizeof(suf2_region_t)] = {0};
const uint8_t suf2_resource_sha[sizeof(suf2_sha256_t)] = {0};
const uint8_t suf2_resource_gcm[sizeof(suf2_gcm_t)] = {0};
const uint8_t suf2_resource_disk[sizeof(suf2_disk_t)] = {0};
