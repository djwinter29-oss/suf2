cmake_minimum_required(VERSION 3.16)
include(../suf2_esp32s3.cmake)
# Minimal builds only configure listed components; PSRAM needs its Kconfig.
set(COMPONENTS main esp_psram)
include(../esp_idf_import.cmake)
idf_build_set_property(MINIMAL_BUILD ON)
project(suf2_boot)

suf2_esp32_validate_config()
