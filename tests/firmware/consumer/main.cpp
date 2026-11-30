// SPDX-License-Identifier: BSD-3-Clause
#include "suf2/suf2.h"
#include <cstdio>

int main()
{
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    if (sizeof region.hash.u.bytes != EXPECTED_SHA ||
        suf2_region_init(&region, 3) != SUF2_E_CRYPTO_BACKEND ||
        suf2_region_finish(&region, nullptr) != SUF2_E_CRYPTO_BACKEND) {
        std::fputs("C++ consumer configuration or linkage failed\n", stderr);
        return 1;
    }
    return 0;
}
