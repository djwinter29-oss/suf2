cmake_minimum_required(VERSION 3.16)
include(../suf2_esp32s3.cmake)
include(../esp_idf_import.cmake)
list(APPEND EXTRA_COMPONENT_DIRS
    "${SUF2_REPO_DIR}/firmware/lib/tinyusb/hw/bsp/espressif/components/led_strip")
idf_build_set_property(MINIMAL_BUILD ON)
project(blink)
suf2_esp32_validate_config()

set(package "${CMAKE_BINARY_DIR}/../blink.suf2")
if (SUF2_SIGNING_KEY)
    add_custom_target(blink_suf2
        COMMAND ${CMAKE_COMMAND} -E rm -f "${package}"
        COMMAND ${CMAKE_COMMAND} -E env "PYTHONPATH=${SUF2_REPO_DIR}/host/python/src"
            ${Python3_EXECUTABLE} -m suf2 pack
            --input "${CMAKE_BINARY_DIR}/blink.bin" --base "${SUF2_EXECUTION_BASE}"
            --output "${package}" --key "${SUF2_SIGNING_KEY}" --key-id "${SUF2_SIGNING_KEY_ID}"
            --product "${SUF2_PRODUCT_NAME}" --family "${SUF2_FAMILY_ID}" --creator suf2-firmware
        DEPENDS gen_project_binary
        BYPRODUCTS "${package}"
        COMMENT "Packing blink.suf2"
        VERBATIM)
    add_dependencies(app blink_suf2)
else()
    file(REMOVE "${package}")
endif()
