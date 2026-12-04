# Download the pinned pico-sdk on demand unless the caller points PICO_SDK_PATH elsewhere.
# Must be included before project().

if (DEFINED ENV{PICO_SDK_PATH} AND NOT PICO_SDK_PATH)
    set(PICO_SDK_PATH $ENV{PICO_SDK_PATH})
endif()
if (NOT PICO_SDK_PATH)
    get_filename_component(PICO_SDK_PATH "${CMAKE_CURRENT_LIST_DIR}/../../lib/pico-sdk" REALPATH)
endif()
set(PICO_SDK_PATH "${PICO_SDK_PATH}" CACHE PATH "Path to the Raspberry Pi Pico SDK")

include("${CMAKE_CURRENT_LIST_DIR}/../cmake/suf2_dependencies.cmake")
if (PICO_SDK_PATH STREQUAL SUF2_DEPENDENCIES_ROOT/pico-sdk)
    suf2_fetch_dependency(pico-sdk)
endif()
if (NOT EXISTS "${PICO_SDK_PATH}/pico_sdk_init.cmake")
    message(FATAL_ERROR "pico-sdk not found at ${PICO_SDK_PATH}")
endif()
if (NOT EXISTS "${PICO_SDK_PATH}/lib/tinyusb/src/tusb.h")
    message(FATAL_ERROR "TinyUSB is missing from ${PICO_SDK_PATH}/lib/tinyusb")
endif()

include(${PICO_SDK_PATH}/pico_sdk_init.cmake)
