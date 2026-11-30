cmake_minimum_required(VERSION 3.16)
include(../suf2_esp32s3.cmake)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/main")
# Minimal builds only configure listed components; PSRAM needs its Kconfig.
set(COMPONENTS main esp_psram)
include(../esp_idf_import.cmake)
idf_build_set_property(MINIMAL_BUILD ON)
idf_build_set_property(BOOTLOADER_EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/bootloader_components")
project(suf2_boot)

suf2_esp32_validate_config()
