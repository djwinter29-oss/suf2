cmake_minimum_required(VERSION 3.16)
# Experimental ESP32-S3 second stage whose SUF2 boot decision is made by the Rust
# crate in ../boot. Builds only bootloader.bin and the partition table; the C
# recovery application is built separately by tools/firmware/build.sh.
get_filename_component(SUF2_REPO_DIR "${CMAKE_CURRENT_LIST_DIR}/../../../.." REALPATH)
set(SDKCONFIG "${CMAKE_BINARY_DIR}/sdkconfig" CACHE FILEPATH "Generated ESP-IDF configuration")
set(SDKCONFIG_DEFAULTS "${CMAKE_CURRENT_LIST_DIR}/config/sdkconfig.defaults" CACHE STRING "ESP-IDF defaults")
set(SUF2_PRODUCT_NAME "SUF2ESP32S3" CACHE STRING "Product name, 1 to 12 printable ASCII characters")
set(SUF2_FAMILY_ID 0xc47e5767 CACHE STRING "UF2 family ID the loader accepts (default: ESP32-S3)")
set(SUF2_TRUSTED_KEYS "" CACHE STRING "Trusted signing key as ID:PATH (public key or certificate); default is the published test key")
option(SUF2_PRODUCTION "Reject example keys and the development product name" OFF)

string(LENGTH "${SUF2_PRODUCT_NAME}" _length)
if (_length LESS 1 OR _length GREATER 12 OR NOT SUF2_PRODUCT_NAME MATCHES "^[ -~]+$" OR
    SUF2_PRODUCT_NAME MATCHES "[\\\"]")
    message(FATAL_ERROR "SUF2_PRODUCT_NAME must be 1 to 12 printable ASCII characters without quotes or backslashes")
endif()
if (SUF2_PRODUCTION AND (NOT SUF2_TRUSTED_KEYS OR SUF2_PRODUCT_NAME STREQUAL "SUF2ESP32S3"))
    message(FATAL_ERROR "SUF2_PRODUCTION requires SUF2_TRUSTED_KEYS and your own product name")
endif()
list(LENGTH SUF2_TRUSTED_KEYS _key_count)
if (_key_count GREATER 1)
    message(FATAL_ERROR "The Rust boot check trusts one signing key")
endif()
configure_file("${CMAKE_CURRENT_LIST_DIR}/suf2_board_config.h.in" "${CMAKE_BINARY_DIR}/generated/suf2_board_config.h")

if (NOT DEFINED ENV{IDF_PATH})
    set(ENV{IDF_PATH} "${SUF2_REPO_DIR}/firmware/lib/esp-idf")
endif()
if (NOT EXISTS "$ENV{IDF_PATH}/tools/cmake/project.cmake")
    message(FATAL_ERROR "ESP-IDF is missing; see firmware-rs/boards/README.md")
endif()
set(IDF_TARGET esp32s3 CACHE STRING "ESP-IDF target")
set(COMPONENTS main)
include("$ENV{IDF_PATH}/tools/cmake/project.cmake")
idf_build_set_property(MINIMAL_BUILD ON)
idf_build_set_property(BOOTLOADER_EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/boot")
foreach (setting SUF2_TRUSTED_KEYS SUF2_PRODUCTION)
    if (DEFINED ${setting})
        idf_build_set_property(EXTRA_CMAKE_ARGS "-D${setting}=${${setting}}" APPEND)
    endif()
endforeach()
project(suf2_boot_rust)

if (CONFIG_SECURE_BOOT OR CONFIG_SECURE_FLASH_ENC_ENABLED OR
    CONFIG_BOOTLOADER_SKIP_VALIDATE_IN_DEEP_SLEEP OR CONFIG_BOOTLOADER_SKIP_VALIDATE_ALWAYS OR
    CONFIG_BOOTLOADER_SKIP_VALIDATE_ON_POWER_ON OR CONFIG_BOOTLOADER_APP_TEST)
    message(FATAL_ERROR "This demo does not support automatic eFuse provisioning or boot-validation bypasses")
endif()
if (NOT CONFIG_BOOTLOADER_CUSTOM_RESERVE_RTC OR NOT CONFIG_BOOTLOADER_CUSTOM_RESERVE_RTC_SIZE EQUAL 8 OR
    CONFIG_BOOTLOADER_CUSTOM_RESERVE_RTC_IN_CRC)
    message(FATAL_ERROR "This demo requires the shared 8-byte custom RTC region with CRC exclusion")
endif()
